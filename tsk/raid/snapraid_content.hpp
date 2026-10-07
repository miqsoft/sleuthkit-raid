/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * SnapRAID content-file parser: a port of dissect/snapraid/content.py + stream.py (dissect.snapraid),
 * which mirrors upstream state.c state_read_content() tag for tag.
 *
 *   - header: one of SNAPCNT1..4 + "\n\3\0\0";
 *   - varints with the INVERTED continuation bit (high bit set marks the LAST byte);
 *   - strings: u64 length + raw bytes (length >= 65536 is an error);
 *   - tags f i h d s a r c C z y x m M P Q N, anything else is an error;
 *   - the trailing 'N' tag's CRC32C covers every byte before the 4 CRC bytes (the 'N' included).
 *
 * Strict: every error the Python raises is raised here, with the same message (Python reprs of
 * bytes / characters are reproduced by py_repr_*). Two deliberate differences, both on input the
 * Python cannot finish either:
 *   (1) a zero run count in an 'i' or 'h' record makes the Python loop forever (v_pos never
 *       advances); here it raises InvalidContentFileError (upstream state.c rejects it too);
 *   (2) a varint whose value does not fit 64 bits (the Python keeps an arbitrary-precision int)
 *       raises InvalidContentFileError here.
 * Strings are kept as their raw bytes (the Python decodes UTF-8 with surrogateescape, which round
 * trips to the same bytes).
 */
#ifndef TSK_RAID_SNAPRAID_CONTENT_HPP
#define TSK_RAID_SNAPRAID_CONTENT_HPP

#include "snapraid_hash.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace tsk_raid {
namespace snapraid {

/* exceptions.py */
class SnapraidError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};
class InvalidContentFileError : public SnapraidError {
  public:
    using SnapraidError::SnapraidError;
};
class ContentFileCrcMismatchError : public SnapraidError {
  public:
    using SnapraidError::SnapraidError;
};
class ParityError : public SnapraidError {
  public:
    using SnapraidError::SnapraidError;
};
class RecoveryError : public SnapraidError {
  public:
    using SnapraidError::SnapraidError;
};

/* ---- Python repr() helpers, for error messages worded as the Python words them ---------- */

/* repr(bytes) */
inline std::string py_repr_bytes(const uint8_t *p, size_t n) {
    bool has_sq = false, has_dq = false;
    for (size_t i = 0; i < n; ++i) {
        has_sq |= p[i] == '\'';
        has_dq |= p[i] == '"';
    }
    char q = (has_sq && !has_dq) ? '"' : '\'';
    std::string s = "b";
    s += q;
    static const char *hex = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = p[i];
        if (c == q || c == '\\') {
            s += '\\';
            s += static_cast<char>(c);
        } else if (c == '\t') {
            s += "\\t";
        } else if (c == '\n') {
            s += "\\n";
        } else if (c == '\r') {
            s += "\\r";
        } else if (c < 32 || c >= 127) {
            s += "\\x";
            s += hex[c >> 4];
            s += hex[c & 15];
        } else {
            s += static_cast<char>(c);
        }
    }
    s += q;
    return s;
}

/* repr(chr(c)) for c in 0..255 (UTF-8 output) */
inline std::string py_repr_chr(uint8_t c) {
    static const char *hex = "0123456789abcdef";
    std::string body;
    char q = '\'';
    if (c == '\'') {
        q = '"';
        body = "'";
    } else if (c == '\\') {
        body = "\\\\";
    } else if (c == '\t') {
        body = "\\t";
    } else if (c == '\n') {
        body = "\\n";
    } else if (c == '\r') {
        body = "\\r";
    } else if (c < 32 || (c >= 0x7f && c <= 0xa0) || c == 0xad) {
        body = std::string("\\x") + hex[c >> 4] + hex[c & 15];
    } else if (c < 0x80) {
        body = std::string(1, static_cast<char>(c));
    } else {
        body += static_cast<char>(0xC0 | (c >> 6));
        body += static_cast<char>(0x80 | (c & 0x3F));
    }
    return std::string(1, q) + body + std::string(1, q);
}

/* repr(str) for the short ASCII names used in messages ('blk', 'metro', ...) */
inline std::string py_repr_str(const std::string &s) {
    bool has_sq = s.find('\'') != std::string::npos, has_dq = s.find('"') != std::string::npos;
    char q = (has_sq && !has_dq) ? '"' : '\'';
    std::string o(1, q);
    for (char c : s) {
        if (c == q || c == '\\')
            o += '\\';
        o += c;
    }
    o += q;
    return o;
}

/* ---- the decoded content file (content.py dataclasses) ---------------------------------- */

struct Block {
    uint64_t position;
    std::string state; /* "blk" "new" "chg" "rep" */
    std::optional<std::vector<uint8_t>> hash; /* none for "new" */
};

struct FileEntry {
    uint64_t disk_index; /* the 'f' record's mapping value */
    std::string path;
    uint64_t size;
    uint64_t mtime_sec;
    std::optional<uint64_t> mtime_nsec;
    uint64_t inode;
    std::vector<Block> blocks;
};

struct DiskMapping {
    std::string name;
    std::string uuid;
    uint64_t mapping_index;
    uint64_t total_blocks = 0;
    uint64_t free_blocks = 0;
};

struct ParitySplit {
    std::string path, uuid;
    uint64_t size;
};

struct ParityLevel {
    uint64_t level, total_blocks, free_blocks;
    std::vector<ParitySplit> splits;
};

struct LinkEntry {
    uint64_t disk_index;
    std::string path, target;
};

struct DirEntry {
    uint64_t disk_index;
    std::string path;
};

struct ContentFile {
    std::string version;
    uint64_t block_size = 0;
    uint64_t hash_size = 16; /* DEFAULT_HASH_SIZE (HASH_MAX) */
    std::optional<std::string> hash_algo;
    uint64_t blockmax = 0;
    std::vector<DiskMapping> disks;
    std::vector<FileEntry> files;
    std::vector<DirEntry> dirs;
    std::vector<LinkEntry> symlinks, hardlinks;
    std::map<uint64_t, ParityLevel> parity_levels;
    bool crc_ok = false;
    std::optional<std::vector<uint8_t>> hash_seed;
    std::vector<std::pair<uint64_t, uint64_t>> deleted_blocks; /* (mapping index, position) */

    const DiskMapping *disk_by_name(const std::string &name) const {
        for (const auto &d : disks)
            if (d.name == name)
                return &d;
        return nullptr;
    }
    std::vector<const FileEntry *> files_for_disk(const std::string &name) const {
        std::vector<const FileEntry *> v;
        const DiskMapping *d = disk_by_name(name);
        if (!d)
            return v;
        for (const auto &f : files)
            if (f.disk_index == d->mapping_index)
                v.push_back(&f);
        return v;
    }
    const FileEntry *get_file(const std::string &disk_name, const std::string &path) const {
        const DiskMapping *d = disk_by_name(disk_name);
        if (!d)
            return nullptr;
        for (const auto &f : files)
            if (f.disk_index == d->mapping_index && f.path == path)
                return &f;
        return nullptr;
    }
};

/* ---- stream.py ContentStream ----------------------------------------------------------- */

class ContentStream {
  public:
    ContentStream(const uint8_t *p, size_t n) : m_p(p), m_n(n) {}

    std::vector<uint8_t> read(uint64_t size) {
        uint64_t avail = m_n - m_pos;
        if (size > avail)
            throw InvalidContentFileError("Unexpected EOF: wanted " + std::to_string(size) + " bytes, got " +
                                          std::to_string(avail));
        std::vector<uint8_t> v(m_p + m_pos, m_p + m_pos + size);
        m_crc = crc32c_update(m_crc, v.data(), v.size());
        m_pos += size;
        return v;
    }
    void skip(uint64_t size) { (void)read(size); }
    int peek_byte() const { return m_pos < m_n ? m_p[m_pos] : -1; }
    uint8_t read_byte() { return read(1)[0]; }

    uint64_t read_varint(int max_bits) {
        unsigned __int128 value = 0;
        int shift = 0;
        while (true) {
            uint8_t b = read_byte();
            if ((b & 0x80) == 0) {
                value |= static_cast<unsigned __int128>(b) << shift;
                shift += 7;
                if (shift >= max_bits)
                    throw InvalidContentFileError("Varint exceeds " + std::to_string(max_bits) + " bits");
                continue;
            }
            value |= static_cast<unsigned __int128>(b & 0x7F) << shift;
            if (value > static_cast<unsigned __int128>(UINT64_MAX)) /* deliberate difference (2) */
                throw InvalidContentFileError("Varint value does not fit 64 bits");
            return static_cast<uint64_t>(value);
        }
    }
    uint64_t read_u32() { return read_varint(32); }
    uint64_t read_u64() { return read_varint(64); }
    uint32_t read_le32() {
        auto d = read(4);
        return uint32_t(d[0]) | (uint32_t(d[1]) << 8) | (uint32_t(d[2]) << 16) | (uint32_t(d[3]) << 24);
    }
    std::string read_string(uint64_t max_size = 65536) {
        uint64_t length = read_u64();
        if (length >= max_size)
            throw InvalidContentFileError("String length " + std::to_string(length) + " exceeds max " +
                                          std::to_string(max_size));
        auto d = read(length);
        return std::string(d.begin(), d.end());
    }
    uint32_t crc_before_trailer() const { return m_crc ^ CRC_IV; }

  private:
    const uint8_t *m_p;
    size_t m_n;
    size_t m_pos = 0;
    uint32_t m_crc = CRC_IV;
};

/* ---- content.py parse() ----------------------------------------------------------------- */

namespace detail {

inline const char *block_state_by_tag(uint8_t t) {
    switch (t) {
    case 'b': return "blk";
    case 'n': return "new";
    case 'g': return "chg";
    case 'p': return "rep";
    default: return nullptr;
    }
}

inline DiskMapping read_mapping(ContentStream &s, uint8_t tag) {
    DiskMapping d;
    d.name = s.read_string();
    d.mapping_index = s.read_u32();
    if (tag == 'M') {
        d.total_blocks = s.read_u64();
        d.free_blocks = s.read_u64();
    }
    d.uuid = s.read_string();
    return d;
}

inline void read_file(ContentStream &s, ContentFile &c, const std::vector<DiskMapping> &mapping_disks) {
    uint64_t mapping = s.read_u32();
    if (mapping >= mapping_disks.size())
        throw InvalidContentFileError("File mapping index " + std::to_string(mapping) + " out of range");
    FileEntry e;
    e.disk_index = mapping;
    e.size = s.read_u64();
    e.mtime_sec = s.read_u64();
    uint64_t nsec_raw = s.read_u32();
    /* STAT_NSEC_INVALID is encoded as 0 on disk; a real value v is stored as v+1 */
    if (nsec_raw != 0)
        e.mtime_nsec = nsec_raw - 1;
    e.inode = s.read_u64();
    e.path = s.read_string();
    if (e.path.empty())
        throw InvalidContentFileError("Empty file path in content file");
    if (c.block_size == 0)
        throw InvalidContentFileError("File entry before block size ('z' tag) was seen");
    uint64_t blockmax = e.size ? (e.size + c.block_size - 1) / c.block_size : 0;
    uint64_t v_idx = 0;
    while (v_idx < blockmax) {
        uint8_t subtag = s.read_byte();
        const char *state = block_state_by_tag(subtag);
        if (!state)
            throw InvalidContentFileError("Invalid block type tag in file '" + e.path + "': " + py_repr_chr(subtag));
        uint64_t v_pos = s.read_u64();
        uint64_t v_count = s.read_u64();
        if (v_count == 0 || v_idx + v_count > blockmax || v_idx + v_count < v_idx)
            throw InvalidContentFileError("Block run out of range in file '" + e.path + "'");
        for (uint64_t k = 0; k < v_count; ++k) {
            Block b;
            b.position = v_pos;
            b.state = state;
            if (std::string(state) != "new")
                b.hash = s.read(c.hash_size);
            e.blocks.push_back(std::move(b));
            ++v_idx;
            ++v_pos;
        }
    }
    c.files.push_back(std::move(e));
}

inline void read_info(ContentStream &s, uint64_t blockmax) {
    s.read_u64(); /* v_oldest */
    uint64_t v_pos = 0;
    while (v_pos < blockmax) {
        uint64_t v_count = s.read_u64();
        uint64_t flag = s.read_u32();
        if (flag & 1)
            s.read_u64(); /* relative timestamp */
        if (v_count == 0) /* deliberate difference (1): the Python loops forever here */
            throw InvalidContentFileError("Info run with zero count");
        v_pos += v_count;
    }
}

inline void read_hole(ContentStream &s, uint64_t blockmax, uint64_t hash_size,
                      std::vector<std::pair<uint64_t, uint64_t>> &deleted) {
    uint64_t mapping = s.read_u32();
    uint64_t v_pos = 0;
    while (v_pos < blockmax) {
        uint64_t v_count = s.read_u64();
        uint8_t subtag = s.read_byte();
        if (subtag == 'o') { /* deleted: parity still holds the old data (hash of it follows) */
            for (uint64_t i = 0; i < v_count; ++i) {
                s.skip(hash_size);
                deleted.emplace_back(mapping, v_pos + i);
            }
        } else if (subtag != 'O') {
            throw InvalidContentFileError("Invalid hole type tag: " + py_repr_chr(subtag));
        }
        if (v_count == 0) /* deliberate difference (1) */
            throw InvalidContentFileError("Hole run with zero count");
        v_pos += v_count;
    }
}

inline void read_dealloc(ContentStream &s, const ContentFile &c) {
    s.read_u32(); /* mapping index */
    uint64_t count = s.read_u64();
    for (uint64_t k = 0; k < count; ++k) {
        std::string sub = s.read_string();
        if (sub.empty())
            throw InvalidContentFileError("Empty dealloc path");
        uint64_t size = s.read_u64();
        s.read_u64(); /* mtime_sec */
        s.read_u32(); /* mtime_nsec */
        if (size && c.block_size == 0) /* the Python divides by zero here (ZeroDivisionError) */
            throw InvalidContentFileError("integer division or modulo by zero");
        uint64_t blockmax = size ? (size + c.block_size - 1) / c.block_size : 0;
        for (uint64_t b = 0; b < blockmax; ++b)
            s.skip(c.hash_size);
    }
}

inline LinkEntry read_link(ContentStream &s, const std::vector<DiskMapping> &mapping_disks) {
    LinkEntry l;
    l.disk_index = s.read_u32();
    if (l.disk_index >= mapping_disks.size())
        throw InvalidContentFileError("Link mapping index " + std::to_string(l.disk_index) + " out of range");
    l.path = s.read_string();
    l.target = s.read_string();
    if (l.path.empty())
        throw InvalidContentFileError("Empty link path");
    return l;
}

inline DirEntry read_dir(ContentStream &s, const std::vector<DiskMapping> &mapping_disks) {
    DirEntry d;
    d.disk_index = s.read_u32();
    if (d.disk_index >= mapping_disks.size())
        throw InvalidContentFileError("Dir mapping index " + std::to_string(d.disk_index) + " out of range");
    d.path = s.read_string();
    if (d.path.empty())
        throw InvalidContentFileError("Empty dir path");
    return d;
}

inline void read_parity_p(ContentStream &s, ContentFile &c) {
    ParityLevel l;
    l.level = s.read_u32();
    l.total_blocks = s.read_u64();
    l.free_blocks = s.read_u64();
    std::string uuid = s.read_string();
    l.splits.push_back(ParitySplit{"", uuid, 0});
    c.parity_levels[l.level] = l;
}

inline void read_parity_q(ContentStream &s, ContentFile &c) {
    ParityLevel l;
    l.level = s.read_u32();
    l.total_blocks = s.read_u64();
    l.free_blocks = s.read_u64();
    uint64_t n = s.read_u32();
    for (uint64_t k = 0; k < n; ++k) {
        ParitySplit sp;
        sp.path = s.read_string();
        sp.uuid = s.read_string();
        sp.size = s.read_u64();
        l.splits.push_back(sp);
    }
    c.parity_levels[l.level] = l;
}

} // namespace detail

inline ContentFile parse_content(const uint8_t *p, size_t n) {
    ContentStream s(p, n);
    auto header = s.read(12);
    bool ok = false;
    for (char v = '1'; v <= '4'; ++v) {
        std::string m = std::string("SNAPCNT") + v + "\n\x03";
        m.push_back('\0');
        m.push_back('\0');
        if (std::equal(header.begin(), header.end(), m.begin()))
            ok = true;
    }
    if (!ok) {
        if (std::string(header.begin(), header.begin() + 7) != "SNAPCNT")
            throw InvalidContentFileError("Invalid content file header: " + py_repr_bytes(header.data(), 12));
        throw InvalidContentFileError("Unrecognized/newer content file version: " + py_repr_bytes(header.data(), 12));
    }
    ContentFile c;
    c.version = std::string(header.begin(), header.begin() + 8);
    std::vector<DiskMapping> mapping_disks;

    while (true) {
        if (s.peek_byte() < 0)
            break;
        uint8_t tag = s.read_byte();
        switch (tag) {
        case 'f': detail::read_file(s, c, mapping_disks); break;
        case 'i': detail::read_info(s, c.blockmax); break;
        case 'h': detail::read_hole(s, c.blockmax, c.hash_size, c.deleted_blocks); break;
        case 'd': detail::read_dealloc(s, c); break;
        case 's': c.symlinks.push_back(detail::read_link(s, mapping_disks)); break;
        case 'a': c.hardlinks.push_back(detail::read_link(s, mapping_disks)); break;
        case 'r': c.dirs.push_back(detail::read_dir(s, mapping_disks)); break;
        case 'c': {
            uint8_t algo_tag = s.read_byte();
            switch (algo_tag) {
            case 'u': c.hash_algo = "murmur3"; break;
            case 'k': c.hash_algo = "spooky2"; break;
            case 'm': c.hash_algo = "metro"; break;
            default: c.hash_algo.reset(); break;
            }
            c.hash_seed = s.read(16);
            break;
        }
        case 'C':
            s.read_byte();
            s.skip(16);
            break;
        case 'z': c.block_size = s.read_u32(); break;
        case 'y': c.hash_size = s.read_u64(); break;
        case 'x': c.blockmax = s.read_u64(); break;
        case 'm':
        case 'M': mapping_disks.push_back(detail::read_mapping(s, tag)); break;
        case 'P': detail::read_parity_p(s, c); break;
        case 'Q': detail::read_parity_q(s, c); break;
        case 'N': {
            uint32_t computed = s.crc_before_trailer();
            uint32_t stored = s.read_le32();
            if (stored != computed) {
                /* Python: f"{stored:#010x}" == "0x" + 8 zero-padded hex digits */
                char buf[96];
                snprintf(buf, sizeof(buf), "Content file CRC32C mismatch: stored=0x%08x computed=0x%08x", stored,
                         computed);
                throw ContentFileCrcMismatchError(buf);
            }
            c.crc_ok = true;
            break;
        }
        default: {
            char hx[8];
            snprintf(hx, sizeof(hx), "0x%x", tag); /* Python f"{tag:#x}" */
            throw InvalidContentFileError("Unknown content file tag: " + py_repr_chr(tag) + " (" + hx + ")");
        }
        }
    }
    if (!c.crc_ok)
        throw InvalidContentFileError("Reached EOF without finding the trailing 'N' CRC tag -- truncated file");
    c.disks = mapping_disks;
    return c;
}

inline ContentFile parse_content(const std::vector<uint8_t> &v) { return parse_content(v.data(), v.size()); }

} // namespace snapraid
} // namespace tsk_raid

#endif
