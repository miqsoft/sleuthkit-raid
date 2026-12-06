/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * zfs_walk.cpp: the evidence-only ZFS file-tree walks. See zfs_walk.hpp for an
 * overview. Decisions, reason strings and output keys are fixed, so runs compare byte for
 * byte; implementation details worth knowing are marked "NOTE".
 *
 * CLI: tsk_raidread --format zfs --images D... [--mapfiles M|- ...] --opt walk=all_files [opts]
 *      --out-data BLOB --out-meta META
 * --opt keys (anything else is a Refusal, stage "arguments"):
 *   walk=all_files          required; selects this module
 *   column_partial=1        the column-granular partial for an unrecovered uncompressed 1-DVA L0
 *   ditto_union=0           disable the ditto-copy union (default on)
 *   orphans=0               disable the name-free dnode-array enumeration (default on)
 *   block_map=1             per-L0 block map of the first DVA (scorer side)
 *   indirect_prefix=lz4     LZ4-prefix leg: partial_l1_recovery() for an unreadable indirect block
 *   e3b_counters=2acb668|af84876   (default 2acb668; af84876 in the parse form)
 *                           af84876: checksum rejections of the union fold into
 *                           union_failed and union_checksum_rejected/union_decompress_failed are
 *                           absent (the older counter convention); default 2acb668
 *   -- the parse form (per-file output to walk_out), selected by any of the following --
 *   block_reader=raidz|raidz_e2|draid  raidz: the DittoReader (union per ditto_union); raidz_e2:
 *                           every member through its mapfile, rows by the RAID-Z
 *                           read_row_tolerant (raidz.cpp), then fletcher4
 *                           (on a pool whose top-level vdev is a mirror, raidz is the
 *                           MirrorReader: one verified copy per block)
 *                           draid: the DraidReader:
 *                           a DraidStream (draid.cpp) per DVA over the held children,
 *                           geometry off every placed member's own label, then fletcher4
 *   e2_raidz=tolerant|base  raidz_e2 rows: read_row_tolerant (default) or the base arm
 *                           (read_row, else read_row_partial)
 *   walk_out=P              the parse.jsonl (one compact JSON line per file)
 *   dump_blkptrs=P          raw L0 blkptrs per file (reference runs)
 *   probe=IN probe_out=OUT  scorer-side probe: read the listed blkptrs and report verified ones
 *
 * Outputs: the blob is FileResult.pr.data (walk form: every file's (maxblkid+1)*datablksz span,
 * zero where not recovered; parse form: every file's first `size` bytes back to back). The walk's
 * meta keys are FileResult.stats; the CLI's own file-mode keys that do not apply here
 * (failures, recovered_bytes, evidence_file_size, ...) are set to null (not measured in this
 * form; "recovered" stays the CLI's [] -- the walk's per-file failures are in files[] / the
 * parse.jsonl). Keys an early exit does not reach (route_totals, ...) are null.
 *
 * NOTE (reads): raw member reads are read-only reads of the image (a read past the image end is
 * short). raidz::read_row reports a read past the end as ReadError, not as a
 * "Short read on child vdev" RAIDZError; it is mapped to a RAIDZError with its own
 * text (no corpus read reaches an image end). Errors the walk does not catch (an
 * LZ4BlockError, a parse error outside the decompressor, a RAIDZError from bp.columns) are
 * re-raised here as std::runtime_error: the run fails (CLI exit 1).
 */
#include "zfs_walk.hpp"

#include "draid.hpp"
#include "member.hpp"
#include "partial.hpp"
#include "raidz.hpp"
#include "tsk/pool/lz4.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <tuple>

namespace tsk_raid {

using Bytes = std::vector<uint8_t>;
using raidz::RaidzColumn;
using raidz::RaidzMap;
using raidz::RAIDZError;

namespace zfswalk {

/* ---------------------------------------------------------------- error types and small helpers */

/* a decompression failure (invalid data, an unsupported compression, a truncated stream),
 * caught around decompress(). The text is the error message. */
class DecompressError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};
/* a truncated or malformed structure inside the DMU parse: caught by the scans,
 * fatal elsewhere */
class ParseError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

std::string py_list(const std::vector<int> &v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); i++)
        s += (i ? ", " : "") + std::to_string(v[i]);
    return s + "]";
}
std::string py_list_u(const std::vector<uint64_t> &v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); i++)
        s += (i ? ", " : "") + std::to_string(v[i]);
    return s + "]";
}
std::string hex(uint64_t v) {
    char b[32];
    std::snprintf(b, sizeof b, "%llx", (unsigned long long)v);
    return b;
}
std::string head(const std::string &s, size_t n) { return s.size() > n ? s.substr(0, n) : s; }

uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int k = 7; k >= 0; k--)
        v = v << 8 | p[k];
    return v;
}
uint32_t le32(const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
uint16_t le16(const uint8_t *p) { return uint16_t(p[0] | p[1] << 8); }
uint64_t shl1(uint64_t s) { return s >= 63 ? (uint64_t(1) << 63) : (uint64_t(1) << s); } /* saturating 1 << s */
uint64_t shr(uint64_t v, uint64_t s) { return s >= 64 ? 0 : v >> s; }

std::string utf8_replace(const std::string &raw) {
    /* UTF-8 decoding with replacement: each maximal invalid subpart becomes one U+FFFD */
    static const std::string R = "\xEF\xBF\xBD";
    std::string out;
    const auto *s = reinterpret_cast<const unsigned char *>(raw.data());
    size_t n = raw.size(), i = 0;
    while (i < n) {
        unsigned c = s[i];
        if (c < 0x80) {
            out += char(c);
            i++;
            continue;
        }
        int need;
        unsigned lo = 0x80, hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF)
            need = 1;
        else if (c >= 0xE0 && c <= 0xEF) {
            need = 2;
            if (c == 0xE0)
                lo = 0xA0;
            if (c == 0xED)
                hi = 0x9F;
        } else if (c >= 0xF0 && c <= 0xF4) {
            need = 3;
            if (c == 0xF0)
                lo = 0x90;
            if (c == 0xF4)
                hi = 0x8F;
        } else {
            out += R;
            i++;
            continue;
        }
        size_t j = i + 1;
        int got = 0;
        bool bad = false;
        while (got < need) {
            if (j >= n) {
                bad = true;
                break;
            }
            unsigned d = s[j];
            unsigned l = got == 0 ? lo : 0x80, h = got == 0 ? hi : 0xBF;
            if (d < l || d > h) {
                bad = true;
                break;
            }
            j++;
            got++;
        }
        if (bad) {
            out += R;
            i = j;
            continue;
        }
        out.append(raw, i, j - i);
        i = j;
    }
    return out;
}

/* ---------------------------------------------------------------- block pointers */

struct DVA {
    uint64_t vdev, offset, asize;
    bool gang;
    int index;
};

struct BP {
    uint64_t lsize = 0, psize = 0;
    int compress = 0;
    int checksum = -1; /* -1 for an embedded block (no checksum) */
    int type = 0, level = 0;
    uint64_t birth = 0, fill = 0;
    bool embedded = false;
    int embedded_type = -1;
    std::vector<DVA> dvas;
    Bytes payload;
    bool has_cksum = false;
    raidz::CksumWords cksum{};
    std::array<uint64_t, 16> words{};
    std::array<uint8_t, 128> raw{};
    bool is_hole() const { return !embedded && dvas.empty(); }
};

uint64_t bf(uint64_t w, int low, int len) { return (w >> low) & ((len >= 64) ? ~uint64_t(0) : ((uint64_t(1) << len) - 1)); }

BP parse_bp(const uint8_t *p, size_t n) {
    if (n < 128)
        throw ParseError("blkptr needs 128 bytes, got " + std::to_string(n));
    BP b;
    std::memcpy(b.raw.data(), p, 128);
    for (int i = 0; i < 16; i++)
        b.words[size_t(i)] = le64(p + 8 * i);
    const uint64_t prop = b.words[6];
    if (bf(prop, 39, 1)) {
        for (int w = 0; w < 16; w++)
            if (w != 6 && w != 10)
                b.payload.insert(b.payload.end(), p + 8 * w, p + 8 * w + 8);
        b.lsize = bf(prop, 0, 25) + 1;
        b.psize = bf(prop, 25, 7) + 1;
        b.compress = int(bf(prop, 32, 7));
        b.type = int(bf(prop, 48, 8));
        b.level = int(bf(prop, 56, 5));
        b.birth = b.words[10];
        b.fill = 1;
        b.embedded = true;
        b.embedded_type = int(bf(prop, 40, 8));
        return b;
    }
    for (int i = 0; i < 3; i++) {
        const uint64_t w0 = b.words[size_t(2 * i)], w1 = b.words[size_t(2 * i + 1)];
        DVA d{bf(w0, 32, 24), bf(w1, 0, 63) << 9, bf(w0, 0, 24) << 9, bool(bf(w1, 63, 1)), i};
        if (!(d.asize == 0 && d.offset == 0))
            b.dvas.push_back(d);
    }
    b.lsize = (bf(prop, 0, 16) + 1) << 9;
    b.psize = (bf(prop, 16, 16) + 1) << 9;
    b.compress = int(bf(prop, 32, 7));
    b.checksum = int(bf(prop, 40, 8));
    b.type = int(bf(prop, 48, 8));
    b.level = int(bf(prop, 56, 5));
    b.birth = b.words[10];
    b.fill = b.words[11];
    b.has_cksum = true;
    for (int i = 0; i < 4; i++)
        b.cksum[size_t(i)] = b.words[size_t(12 + i)];
    return b;
}

std::string compress_name(int c) {
    switch (c) {
    case 0: return "inherit";
    case 1: return "on";
    case 2: return "off";
    case 3: return "lzjb";
    case 4: return "empty";
    case 14: return "zle";
    case 15: return "lz4";
    case 16: return "zstd";
    default:
        if (c >= 5 && c <= 13)
            return "gzip-" + std::to_string(c - 4);
        return "unknown-" + std::to_string(c);
    }
}

constexpr int ZIO_COMPRESS_OFF = 2, ZIO_COMPRESS_EMPTY = 4, ZIO_COMPRESS_ZLE = 14, ZIO_COMPRESS_LZ4 = 15;
constexpr int ZIO_CHECKSUM_FLETCHER_4 = 7;
constexpr int DMU_OT_PLAIN_FILE_CONTENTS = 19, DMU_OT_DIRECTORY_CONTENTS = 20, DMU_OT_DSL_DATASET = 16;
constexpr int DMU_OT_ZNODE = 17, DMU_OT_SA = 44;
constexpr uint64_t VDEV_LABEL_START_SIZE = 4 * 1024 * 1024;

uint64_t aligned_psize(const BP &b, int ashift) {
    const uint64_t sector = uint64_t(1) << ashift;
    return (b.psize + sector - 1) / sector * sector;
}

RaidzMap columns(const BP &b, const DVA &d, int ashift, int dcols, int nparity) {
    if (b.embedded)
        throw std::runtime_error("Error: an embedded blkptr has no DVA and no RAIDZ columns; read `payload`");
    try {
        return raidz::compute_row_map(d.offset, aligned_psize(b, ashift), ashift, dcols, nparity);
    } catch (const RAIDZError &e) {
        /* no caller catches it: fatal */
        throw std::runtime_error(std::string("RAIDZError: ") + e.what());
    }
}

bool parity_mirrors_data(const BP &b, int ashift, int dcols, int nparity) {
    if (b.embedded)
        return false;
    const uint64_t s = aligned_psize(b, ashift) >> ashift;
    return s <= uint64_t(dcols - nparity) && s == 1;
}

/* ---------------------------------------------------------------- decompression */

Bytes zle_decompress(const Bytes &src, size_t dlen, int level) {
    Bytes out;
    size_t i = 0;
    while (i < src.size() && out.size() < dlen) {
        const unsigned run = 1u + src[i];
        i++;
        if (run <= unsigned(level)) {
            const size_t e = std::min(src.size(), i + run);
            out.insert(out.end(), src.begin() + long(i), src.begin() + long(e));
            i += run;
        } else {
            out.insert(out.end(), run - unsigned(level), 0);
        }
    }
    if (out.size() > dlen)
        out.resize(dlen);
    return out;
}

uint32_t be32_hdr(const Bytes &src) {
    if (src.size() < 4)
        throw DecompressError("unpack_from requires a buffer of at least 4 bytes for unpacking 4 bytes at offset 0 "
                              "(actual buffer size is " + std::to_string(src.size()) + ")");
    return uint32_t(src[0]) << 24 | uint32_t(src[1]) << 16 | uint32_t(src[2]) << 8 | uint32_t(src[3]);
}

Bytes lz4_decompress(const Bytes &src, size_t dlen) {
    const uint32_t csize = be32_hdr(src);
    const size_t n = std::min<size_t>(src.size() - 4, csize);
    Bytes out(dlen);
    /* LZ4 block decompression with a known output size: LZ4_decompress_safe into a
     * dlen-byte buffer, the result trimmed to what was written; a negative return throws
     * an "LZ4BlockError: ..." error, which no caller catches (NOTE: the bundled lz4 1.7.0 accepts exactly
     * the valid streams). */
    const int r = LZ4_decompress_safe(reinterpret_cast<const char *>(src.data() + 4), reinterpret_cast<char *>(out.data()),
                                      int(n), int(dlen));
    if (r < 0)
        throw std::runtime_error("LZ4BlockError: Decompression failed: corrupt input or insufficient space in "
                                 "destination buffer. Error code: " + std::to_string(-r));
    out.resize(size_t(r));
    return out;
}

std::pair<Bytes, std::string> lz4_decompress_truncated(const Bytes &src, size_t dlen) {
    const uint32_t csize = be32_hdr(src);
    const size_t end = std::min<size_t>(src.size(), size_t(4) + csize);
    const uint8_t *s = src.data() + 4;
    const size_t L = end - 4;
    Bytes out;
    size_t i = 0;
    while (i < L) {
        const unsigned token = s[i++];
        size_t lit = token >> 4;
        if (lit == 15) {
            while (true) {
                if (i >= L)
                    return {out, "truncated inside a literal length"};
                const unsigned b = s[i++];
                lit += b;
                if (b != 255)
                    break;
            }
        }
        if (i + lit > L) {
            out.insert(out.end(), s + i, s + L);
            return {out, "truncated mid-literal"};
        }
        out.insert(out.end(), s + i, s + i + lit);
        i += lit;
        if (i + 2 > L)
            return {out, "truncated before a match offset"};
        const size_t off = le16(s + i);
        i += 2;
        size_t match = token & 0xF;
        if (match == 15) {
            while (true) {
                if (i >= L)
                    return {out, "truncated inside a match length"};
                const unsigned b = s[i++];
                match += b;
                if (b != 255)
                    break;
            }
        }
        match += 4;
        if (off > out.size())
            return {out, "match refers to output before the start of the stream"};
        const size_t start = out.size() - off;
        for (size_t j = 0; j < match; j++) {
            if (start + j >= out.size()) /* offset 0: an "IndexError" error that no caller catches */
                throw std::runtime_error("IndexError: bytearray index out of range");
            out.push_back(out[start + j]);
        }
        if (out.size() >= dlen)
            break;
    }
    if (out.size() > dlen)
        out.resize(dlen);
    return {out, "clean end of stream"};
}

Bytes decompress(const BP &b, const Bytes &raw) {
    if (b.compress == ZIO_COMPRESS_OFF || b.compress == ZIO_COMPRESS_EMPTY || b.psize == b.lsize)
        return Bytes(raw.begin(), raw.begin() + long(std::min<uint64_t>(raw.size(), b.lsize)));
    if (b.compress == ZIO_COMPRESS_ZLE)
        return zle_decompress(raw, size_t(b.lsize));
    if (b.compress == ZIO_COMPRESS_LZ4)
        return lz4_decompress(raw, size_t(b.lsize));
    throw DecompressError("compression " + std::to_string(b.compress) + " (" + compress_name(b.compress) +
                          ") not implemented");
}

bool fl4_eq(const Bytes &raw, const raidz::CksumWords &ck) {
    if (raw.size() % 4) /* a length that is not a multiple of 4: a "ValueError" error that no caller catches */
        throw std::runtime_error("ValueError: buffer size must be a multiple of element size");
    return raidz::fletcher4(raw.data(), raw.size()) == ck;
}

/* ---------------------------------------------------------------- sources */

/* known bytes as a Source: data at [base, base+len) */
class StaticSource : public Source {
  public:
    StaticSource(Bytes d, uint64_t base) : m_d(std::move(d)), m_base(base) {}
    uint64_t size() const override { return m_base + m_d.size(); }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr;
        pr.data.assign(len, 0);
        for (size_t k = 0; k < len; k++) {
            const uint64_t o = off + k;
            if (o >= m_base && o - m_base < m_d.size())
                pr.data[k] = m_d[size_t(o - m_base)];
            else {
                pr.failures.push_back(Gap{o, len - k, "beyond the static column"});
                break;
            }
        }
        return pr;
    }

  private:
    Bytes m_d;
    uint64_t m_base;
};

/* an "rb" read: short at the first unreadable byte (EOF; a raw image has no other gap) */
Bytes short_read(Source &s, uint64_t off, uint64_t n) {
    if (n == 0 || off >= s.size())
        return {};
    n = std::min<uint64_t>(n, s.size() - off);
    PartialRead pr = s.read_partial(off, size_t(n));
    uint64_t good = n;
    for (const auto &g : pr.failures)
        good = std::min(good, g.off - off);
    pr.data.resize(size_t(good));
    return std::move(pr.data);
}

Bytes read_row_c(const RaidzMap &rm, const raidz::Children &ch) {
    try {
        return raidz::read_row(rm, ch);
    } catch (const raidz::ReadError &e) {
        throw RAIDZError(e.what()); /* NOTE: see the header comment */
    }
}

/* ---------------------------------------------------------------- readers */

struct ReadResult {
    bool ok = false;
    Bytes data;
    std::string read_via, reason;
    std::optional<bool> checksum_ok;
};

struct Member {
    std::shared_ptr<MemberSource> raw; /* the raw image, "rb", no mapfile */
    uint64_t base;                     /* partition offset */
};

class Reader {
  public:
    Reader(int survivor, std::map<int, Member> handles, int ashift, int dcols, int nparity)
        : survivor(survivor), handles(std::move(handles)), ashift(ashift), dcols(dcols), nparity(nparity) {
        for (const auto &h : this->handles)
            allowed.insert(h.first);
    }
    virtual ~Reader() = default;
    virtual ReadResult read(const BP &bp) { return survivor_read(bp); }

    int survivor;
    std::map<int, Member> handles;
    int ashift, dcols, nparity;
    std::set<int> allowed;
    uint64_t cache_hits = 0;

    Bytes read_column(const RaidzColumn &c) {
        const Member &m = handles.at(c.devidx);
        return short_read(*m.raw, m.base + VDEV_LABEL_START_SIZE + c.offset, c.size);
    }
    raidz::Children children() {
        raidz::Children ch;
        for (const auto &h : handles) {
            const uint64_t b = h.second.base + VDEV_LABEL_START_SIZE;
            const uint64_t sz = h.second.raw->size() > b ? h.second.raw->size() - b : 0;
            ch[h.first] = std::make_shared<OffsetSource>(h.second.raw, b, sz);
        }
        return ch;
    }
    std::string held() const {
        if (allowed.size() == 1)
            return "member " + std::to_string(survivor);
        return "members " + py_list(std::vector<int>(allowed.begin(), allowed.end()));
    }

    /* one block pointer's data, read from the surviving children */
    ReadResult survivor_read(const BP &bp);
};

ReadResult Reader::survivor_read(const BP &bp) {
    ReadResult r;
    if (bp.embedded) {
        try {
            Bytes pl(bp.payload.begin(), bp.payload.begin() + long(std::min<uint64_t>(bp.payload.size(), bp.psize)));
            r.data = decompress(bp, pl);
            r.ok = true;
            r.read_via = "embedded_in_blkptr";
        } catch (const DecompressError &e) {
            r.reason = std::string("embedded payload did not decompress: ") + e.what();
        }
        return r;
    }
    if (bp.is_hole()) {
        r.reason = "hole: the blkptr names no DVA";
        return r;
    }
    struct PD {
        int idx;
        size_t need, on_data, on_par;
        std::vector<int> ddevs, pdevs;
    };
    std::vector<PD> per;
    for (const auto &d : bp.dvas) {
        RaidzMap rm = columns(bp, d, ashift, dcols, nparity);
        PD p{d.index, 0, 0, 0, {}, {}};
        for (const auto &c : rm.data_columns()) {
            p.ddevs.push_back(c.devidx);
            p.on_data += allowed.count(c.devidx);
        }
        for (const auto &c : rm.parity_columns()) {
            p.pdevs.push_back(c.devidx);
            p.on_par += allowed.count(c.devidx);
        }
        p.need = p.ddevs.size();
        per.push_back(p);
    }
    const bool mirrors = parity_mirrors_data(bp, ashift, dcols, nparity);
    std::vector<std::string> rejected;
    for (const auto &d : bp.dvas) {
        RaidzMap rm = columns(bp, d, ashift, dcols, nparity);
        const auto dc = rm.data_columns();
        const auto pc = rm.parity_columns();
        bool all = true, anyp = false, anyc = false;
        for (const auto &c : dc)
            all = all && allowed.count(c.devidx);
        for (const auto &c : pc)
            anyp = anyp || allowed.count(c.devidx);
        for (const auto &c : rm.columns)
            anyc = anyc || allowed.count(c.devidx);
        Bytes raw;
        std::string via;
        bool pq = false;
        std::vector<int> pqm;
        if (all) {
            for (const auto &c : dc) {
                Bytes b = read_column(c);
                raw.insert(raw.end(), b.begin(), b.end());
            }
            if (raw.size() > bp.psize)
                raw.resize(size_t(bp.psize));
            via = "data_columns";
        } else if (mirrors && anyp) {
            for (const auto &c : pc)
                if (allowed.count(c.devidx)) {
                    raw = read_column(c);
                    if (raw.size() > bp.psize)
                        raw.resize(size_t(bp.psize));
                    via = "parity_mirror(map_index=" + std::to_string(c.map_index) + ")";
                    break;
                }
        } else if (anyc) {
            pqm.assign(allowed.begin(), allowed.end());
            try {
                raw = read_row_c(rm, children());
            } catch (const RAIDZError &e) {
                rejected.push_back("dva" + std::to_string(d.index) + " (0x" + hex(d.offset) +
                                   "): PQ row reconstruction attempted over held members " + py_list(pqm) +
                                   " and was NOT possible: " + e.what());
                continue;
            }
            if (raw.size() > bp.psize)
                raw.resize(size_t(bp.psize));
            pq = true;
            via = "pq_reconstructed(members=" + py_list(pqm) + ")";
        } else {
            continue;
        }
        std::optional<bool> ck;
        if (bp.checksum == ZIO_CHECKSUM_FLETCHER_4 && bp.has_cksum) {
            ck = fl4_eq(raw, bp.cksum);
            if (!*ck) {
                if (!pq)
                    rejected.push_back("dva" + std::to_string(d.index) + " (0x" + hex(d.offset) + ") read via " + via +
                                       " but its fletcher4 does not match the blkptr's -- the space has been "
                                       "reallocated since this blkptr was written");
                else
                    rejected.push_back("dva" + std::to_string(d.index) + " (0x" + hex(d.offset) +
                                       ") PQ-reconstructed over members " + py_list(pqm) +
                                       " but its fletcher4 does NOT match the blkptr's -- REJECTED as a failed "
                                       "reconstruction, not returned as a success");
                continue;
            }
        }
        try {
            r.data = decompress(bp, raw);
        } catch (const DecompressError &e) {
            rejected.push_back("dva" + std::to_string(d.index) + " passed its checksum but did not decompress: " + e.what());
            continue;
        }
        r.ok = true;
        r.read_via = via;
        r.checksum_ok = ck;
        return r;
    }
    if (!rejected.empty()) {
        std::string j;
        for (size_t k = 0; k < rejected.size(); k++)
            j += (k ? "; " : "") + rejected[k];
        r.checksum_ok = false;
        r.reason = "every readable ditto copy failed verification: " + j;
        return r;
    }
    const size_t need = per.empty() ? 0 : per[0].need;
    std::string detail;
    bool touches = false;
    size_t maxon = 0;
    for (size_t k = 0; k < per.size(); k++) {
        const PD &p = per[k];
        detail += (k ? "; " : "") + ("dva" + std::to_string(p.idx) + " needs data columns on devs " + py_list(p.ddevs) +
                                     ", parity on " + py_list(p.pdevs) + " (member holds " + std::to_string(p.on_data) +
                                     " of " + std::to_string(p.need) + " data, plus " + std::to_string(p.on_par) +
                                     " parity)");
        touches = touches || p.on_data || p.on_par;
        maxon = std::max(maxon, p.on_data);
    }
    std::string why;
    if (!touches)
        why = held() + " holds no column at all of any of the " + std::to_string(bp.dvas.size()) +
              " ditto copies: every copy's row lands on the other members";
    else if (need == 1)
        why = held() + " holds no column of any ditto copy of this single-data-column block (where a parity column "
                       "would have served as a mirror)";
    else
        why = "this block needs " + std::to_string(need) + " data columns and " + held() + " holds " +
              std::to_string(maxon) + " of them; with more than one data column P and Q are no longer copies of the "
              "data, so the held column(s) cannot reconstruct the missing one(s) from this member alone";
    r.reason = why + ". " + detail;
    return r;
}

using CacheKey = std::array<uint64_t, 16>;

/* DittoReader: per-copy survivor reads with the ditto-copy union (CachingReader when union is off) */
class DittoReader : public Reader {
  public:
    DittoReader(int s, std::map<int, Member> h, int a, int d, int n, bool union_, bool fold_af84876)
        : Reader(s, std::move(h), a, d, n), m_union(union_), m_fold(fold_af84876) {}
    ReadResult read(const BP &bp) override {
        if (bp.embedded || bp.is_hole() || (bp.level == 0 && bp.type == DMU_OT_PLAIN_FILE_CONTENTS))
            return read_u(bp);
        auto it = m_cache.find(bp.words);
        if (it != m_cache.end()) {
            cache_hits++;
            return it->second;
        }
        ReadResult r = read_u(bp);
        m_cache[bp.words] = r;
        return r;
    }
    Json union_rescues = Json::object(), union_failed = Json::object(), union_checksum_rejected = Json::object(),
         union_decompress_failed = Json::object(), first_rescue;
    bool fold() const { return m_fold; }

  private:
    static void inc(Json &j, const std::string &k) { j[k] = Json(j.has(k) ? j.at(k).as_int() + 1 : 1); }
    ReadResult read_u(const BP &bp);
    bool m_union, m_fold;
    std::map<CacheKey, ReadResult> m_cache;
};

ReadResult DittoReader::read_u(const BP &bp) {
    ReadResult res = survivor_read(bp);
    if (res.ok || !m_union || bp.embedded || bp.is_hole() || bp.dvas.size() < 2)
        return res;
    const std::string kind = "L" + std::to_string(bp.level) + "/type" + std::to_string(bp.type);
    std::vector<RaidzMap> rmaps;
    for (const auto &d : bp.dvas)
        rmaps.push_back(columns(bp, d, ashift, dcols, nparity));
    const std::string nd = std::to_string(bp.dvas.size());
    /* raidz.ditto_symbol_sources + read_row_ditto over every held child */
    std::vector<std::optional<std::pair<size_t, RaidzColumn>>> srcs;
    Bytes raw;
    try {
        const RaidzMap &first = rmaps[0];
        /* the RAID-Z1 refusal ("ditto-copy symbol union is not offered for RAIDZ1: OpenZFS
         * swaps the P and first data column of RAIDZ1 rows at odd 1 MiB offsets, which
         * compute_row_map does not model, ...") is lifted:
         * compute_row_map models the swap now, and it moves placement only, so map
         * position m holds the same symbol in every copy, swapped or not. */
        auto sizes = [](const RaidzMap &m) {
            std::vector<uint64_t> v;
            for (const auto &c : m.columns)
                v.push_back(c.size);
            return v;
        };
        for (size_t i = 1; i < rmaps.size(); i++) {
            const RaidzMap &o = rmaps[i];
            bool same = o.nparity == first.nparity && o.dcols == first.dcols && o.columns.size() == first.columns.size();
            for (size_t m = 0; same && m < o.columns.size(); m++)
                same = o.columns[m].map_index == first.columns[m].map_index && o.columns[m].size == first.columns[m].size;
            if (!same)
                throw RAIDZError("ditto copy " + std::to_string(i) + " does not share copy 0's row shape (" +
                                 py_list_u(sizes(o)) + " vs " + py_list_u(sizes(first)) +
                                 "); copies of different shape are not one codeword and cannot be combined");
        }
        for (size_t m = 0; m < first.columns.size(); m++) {
            std::optional<std::pair<size_t, RaidzColumn>> s;
            for (size_t i = 0; i < rmaps.size(); i++)
                if (allowed.count(rmaps[i].columns[m].devidx)) {
                    s = std::make_pair(i, rmaps[i].columns[m]);
                    break;
                }
            srcs.push_back(s);
        }
        std::vector<int> unknown;
        for (size_t m = 0; m < srcs.size(); m++)
            if (!srcs[m])
                unknown.push_back(int(m));
        if (unknown.size() > size_t(first.nparity))
            throw RAIDZError(std::to_string(unknown.size()) + " of " + std::to_string(srcs.size()) +
                             " symbols (map positions " + py_list(unknown) +
                             ") are on unavailable children in every one of the " + std::to_string(rmaps.size()) +
                             " ditto copies, exceeding nparity (" + std::to_string(first.nparity) +
                             ") -- unrecoverable by any combination of the copies");
        RaidzMap vmap;
        vmap.dcols = first.dcols;
        vmap.nparity = first.nparity;
        raidz::Children vch;
        for (size_t m = 0; m < first.columns.size(); m++) {
            vmap.columns.push_back(RaidzColumn{int(m), int(m), 0, first.columns[m].size});
            if (!srcs[m])
                continue;
            const RaidzColumn &c = srcs[m]->second;
            Bytes chunk = read_column(c);
            if (chunk.size() != c.size)
                throw RAIDZError("Short read on child vdev " + std::to_string(c.devidx) + ": wanted " +
                                 std::to_string(c.size) + ", got " + std::to_string(chunk.size()));
            vch[int(m)] = std::make_shared<StaticSource>(std::move(chunk), 0);
        }
        raw = read_row_c(vmap, vch);
        if (raw.size() > bp.psize)
            raw.resize(size_t(bp.psize));
    } catch (const RAIDZError &e) {
        inc(union_failed, kind);
        res.reason = res.reason + " || ditto union over " + nd + " copies: " + e.what();
        return res;
    }
    std::vector<int> unknown;
    for (size_t m = 0; m < srcs.size(); m++)
        if (!srcs[m])
            unknown.push_back(int(m));
    if (bp.checksum != ZIO_CHECKSUM_FLETCHER_4 || !bp.has_cksum || !fl4_eq(raw, bp.cksum)) {
        inc(m_fold ? union_failed : union_checksum_rejected, kind);
        res.reason = res.reason + " || ditto union over " + nd +
                     " copies decoded but its fletcher4 does NOT match the blkptr's -- REJECTED";
        return res;
    }
    Bytes data;
    try {
        data = decompress(bp, raw);
    } catch (const DecompressError &e) {
        if (!m_fold)
            inc(union_decompress_failed, kind);
        res.reason = res.reason + " || ditto union passed its checksum but did not decompress: " + e.what();
        return res;
    }
    inc(union_rescues, kind);
    if (first_rescue.is_null()) {
        first_rescue = Json::object();
        first_rescue["block"] = kind;
        first_rescue["lsize"] = bp.lsize;
        first_rescue["psize"] = bp.psize;
        first_rescue["ndva"] = uint64_t(bp.dvas.size());
        Json u = Json::array();
        for (int x : unknown)
            u.push_back(x);
        first_rescue["unknown_symbols"] = u;
        first_rescue["per_copy_refusal"] = head(res.reason, 600);
    }
    std::string sl = "[";
    for (size_t m = 0; m < srcs.size(); m++)
        sl += (m ? ", " : "") + (srcs[m] ? std::to_string(srcs[m]->first) : std::string("None"));
    sl += "]";
    ReadResult out;
    out.ok = true;
    out.data = std::move(data);
    out.read_via = "ditto_union(copies=" + nd + ",unknown_symbols=" + py_list(unknown) + ",sources=" + sl + ")";
    out.checksum_ok = true;
    return out;
}

/* elimination check: ElimEvidenceReader, the DittoReader that also checks the
 * member placed BY ELIMINATION (devidx elim_dev): every distinct block pointer the walk reads is inspected
 * once, before the normal read. For each ditto copy whose data columns include elim_dev (non-empty column)
 * and are all held, the data columns are read literally and compared with the blkptr's fletcher4. A block
 * is contributed if any copy carries data on elim_dev, checked if one such copy was readable with a
 * fletcher4 to compare, failed if any checked copy mismatches, else verified. Reads only; what read()
 * returns is DittoReader's. */
class ElimDittoReader : public DittoReader {
  public:
    ElimDittoReader(int s, std::map<int, Member> h, int a, int d, int n, bool union_, bool fold_af84876, int elim)
        : DittoReader(s, std::move(h), a, d, n, union_, fold_af84876), elim_dev(elim) {}
    ReadResult read(const BP &bp) override {
        observe(bp);
        return DittoReader::read(bp);
    }
    Json evidence() const {
        Json e = Json::object();
        e["child"] = elim_dev;
        e["n_blocks"] = n_blocks;
        e["contributed"] = contributed;
        e["checked"] = checked;
        e["verified"] = verified;
        e["failed"] = failed;
        e["unchecked"] = contributed - checked;
        e["verdict"] = std::string(failed ? "failed" : verified ? "verified" : "unverifiable");
        Json fb = Json::array();
        for (const auto &x : failed_blocks)
            fb.push_back(x);
        e["failed_blocks_first"] = fb;
        e["checksum_source"] = std::string("the block pointers' fletcher4, as the walk reads them (no oracle input)");
        return e;
    }
    int elim_dev;
    uint64_t n_blocks = 0, contributed = 0, checked = 0, verified = 0, failed = 0;
    std::vector<std::string> failed_blocks;

  private:
    void observe(const BP &bp) {
        if (bp.embedded || bp.is_hole() || m_seen.count(bp.words))
            return;
        m_seen.insert(bp.words);
        n_blocks++;
        bool carries = false, checkable = false, bad = false;
        for (const auto &d : bp.dvas) {
            const RaidzMap rm = columns(bp, d, ashift, dcols, nparity);
            const auto dc = rm.data_columns();
            bool on = false, all_held = true;
            for (const auto &c : dc) {
                on = on || (c.devidx == elim_dev && c.size > 0);
                all_held = all_held && allowed.count(c.devidx);
            }
            if (!on)
                continue;
            carries = true;
            if (bp.checksum != ZIO_CHECKSUM_FLETCHER_4 || !bp.has_cksum)
                continue;
            if (!all_held)
                continue;
            Bytes raw;
            for (const auto &c : dc) {
                Bytes col = read_column(c);
                raw.insert(raw.end(), col.begin(), col.end());
            }
            if (raw.size() > bp.psize)
                raw.resize(size_t(bp.psize));
            checkable = true;
            if (!fl4_eq(raw, bp.cksum))
                bad = true;
        }
        if (!carries)
            return;
        contributed++;
        if (!checkable)
            return;
        checked++;
        if (bad) {
            failed++;
            if (failed_blocks.size() < 64)
                failed_blocks.push_back("L" + std::to_string(bp.level) + "/type" + std::to_string(bp.type) +
                                        "@dva0=0x" + hex(bp.dvas[0].offset));
        } else {
            verified++;
        }
    }
    std::set<CacheKey> m_seen;
};

/* read_row_tolerant(rmap, children, sector): a RAID-Z row read rebuilt sector by sector */
struct TolerantResult {
    Bytes data;
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> failures;
    std::optional<std::string> detail;
};

TolerantResult read_row_tolerant_c3eb222(const RaidzMap &rmap, const raidz::Children &children, uint64_t sector) {
    auto present = [&](const raidz::Children &ch, int d) {
        auto it = ch.find(d);
        return it != ch.end() && it->second;
    };
    auto try_read = [](const SourcePtr &s, uint64_t off, uint64_t n) -> std::optional<Bytes> {
        if (n == 0)
            return Bytes();
        PartialRead pr = s->read_partial(off, size_t(n));
        if (!pr.failures.empty())
            return std::nullopt; /* a read failure (or short at EOF) */
        return std::move(pr.data);
    };
    const auto dcs = rmap.data_columns();
    std::vector<int> missing_data;
    for (const auto &c : dcs)
        if (!present(children, c.devidx))
            missing_data.push_back(c.devidx);
    TolerantResult t;
    try {
        t.data = raidz::read_row(rmap, children);
        if (!missing_data.empty()) {
            std::sort(missing_data.begin(), missing_data.end());
            t.detail = "reconstructed (missing data devidx " + py_list(missing_data) + ")";
        }
        return t;
    } catch (const RAIDZError &) {
    } catch (const raidz::ReadError &) {
    }
    raidz::Children live = children;
    std::vector<int> failed;
    for (const auto &c : rmap.columns) {
        if (!present(live, c.devidx))
            continue;
        auto got = try_read(live[c.devidx], c.offset, c.size);
        if (!got || got->size() != c.size) {
            live[c.devidx] = nullptr;
            failed.push_back(c.devidx);
        }
    }
    if (!failed.empty()) {
        try {
            t.data = raidz::read_row(rmap, live);
            std::sort(failed.begin(), failed.end());
            t.detail = "columns on devidx " + py_list(failed) + " failed to read; reconstructed around them";
            return t;
        } catch (const RAIDZError &) {
        } catch (const raidz::ReadError &) {
        }
    }
    std::vector<uint64_t> positions;
    uint64_t pos = 0;
    for (const auto &c : dcs) {
        positions.push_back(pos);
        pos += c.size;
    }
    Bytes out(pos, 0);
    std::map<size_t, std::vector<std::tuple<uint64_t, uint64_t, std::string>>> by_col;
    uint64_t maxsz = 0;
    for (const auto &c : rmap.columns)
        maxsz = std::max(maxsz, c.size);
    const uint64_t nsec = maxsz / sector;
    uint64_t solved = 0;
    for (uint64_t k = 0; k < nsec; k++) {
        RaidzMap sub;
        sub.dcols = rmap.dcols;
        sub.nparity = rmap.nparity;
        raidz::Children sch;
        std::map<int, Bytes> held;
        for (const auto &c : rmap.columns) {
            RaidzColumn s{c.map_index, c.devidx, c.offset + k * sector, c.size > k * sector ? sector : 0};
            sub.columns.push_back(s);
            if (!present(children, c.devidx)) {
                sch[c.devidx] = nullptr;
                continue;
            }
            auto got = try_read(children.at(c.devidx), s.offset, s.size);
            if (got && got->size() == s.size) {
                held[c.devidx] = *got;
                sch[c.devidx] = std::make_shared<StaticSource>(*got, s.offset);
            } else {
                sch[c.devidx] = nullptr;
            }
        }
        std::vector<RaidzColumn> sdc;
        for (const auto &c : sub.columns)
            if (c.map_index >= rmap.nparity)
                sdc.push_back(c);
        Bytes sb;
        try {
            sb = raidz::read_row(sub, sch);
        } catch (const std::exception &exc) { /* RAIDZError or a read error */
            for (size_t i = 0; i < sdc.size(); i++) {
                const RaidzColumn &c = sdc[i];
                if (c.size == 0)
                    continue;
                const uint64_t rel = positions[i] + k * sector;
                auto h = held.find(c.devidx);
                if (sch[c.devidx] && h != held.end()) {
                    std::copy(h->second.begin(), h->second.end(), out.begin() + long(rel));
                    continue;
                }
                auto &runs = by_col[i];
                if (!runs.empty() && std::get<0>(runs.back()) + std::get<1>(runs.back()) == rel)
                    std::get<1>(runs.back()) += c.size;
                else
                    runs.emplace_back(rel, c.size, "sector " + std::to_string(k) + "+ of data column devidx " +
                                                       std::to_string(c.devidx) + ": " + exc.what());
            }
            continue;
        }
        solved++;
        uint64_t cur = 0;
        for (size_t i = 0; i < sdc.size(); i++) {
            const RaidzColumn &c = sdc[i];
            if (c.size) {
                const uint64_t rel = positions[i] + k * sector;
                std::copy(sb.begin() + long(cur), sb.begin() + long(cur + c.size), out.begin() + long(rel));
                cur += c.size;
            }
        }
    }
    for (auto &kv : by_col)
        for (auto &r : kv.second)
            t.failures.push_back(r);
    std::sort(t.failures.begin(), t.failures.end());
    t.data = std::move(out);
    t.detail = "sector-granular reconstruction (" + std::to_string(solved) + " of " + std::to_string(nsec) +
               " sector positions solved)";
    return t;
}

/* the tolerant-row RAID-Z reader (block_reader=raidz_e2) */
class E2Reader : public Reader {
  public:
    E2Reader(int s, std::map<int, Member> h, int a, int d, int n, raidz::Children mch, bool base)
        : Reader(s, std::move(h), a, d, n), m_ch(std::move(mch)), m_base(base) {}
    ReadResult read(const BP &bp) override {
        if (bp.embedded || bp.is_hole())
            return survivor_read(bp);
        const bool meta = bp.level > 0 || bp.type != DMU_OT_PLAIN_FILE_CONTENTS;
        if (meta) {
            auto it = m_cache.find(bp.words);
            if (it != m_cache.end())
                return it->second;
        }
        ReadResult r = read_e2(bp);
        if (meta)
            m_cache[bp.words] = r;
        return r;
    }

  private:
    ReadResult read_e2(const BP &bp);
    raidz::Children m_ch;
    bool m_base;
    std::map<CacheKey, ReadResult> m_cache;
};

ReadResult E2Reader::read_e2(const BP &bp) {
    std::vector<std::string> rejected;
    for (const auto &d : bp.dvas) {
        const uint64_t sec = uint64_t(1) << ashift;
        const uint64_t asz = (bp.psize + sec - 1) / sec * sec;
        RaidzMap rm;
        try {
            rm = raidz::compute_row_map(d.offset, asz, ashift, dcols, nparity);
        } catch (const RAIDZError &e) {
            throw std::runtime_error(std::string("RAIDZError: ") + e.what());
        }
        TolerantResult t;
        if (!m_base) {
            t = read_row_tolerant_c3eb222(rm, m_ch, sec);
        } else {
            /* read_row, else read_row_partial */
            try {
                t.data = raidz::read_row(rm, m_ch);
                bool miss = false;
                for (const auto &c : rm.data_columns())
                    miss = miss || !m_ch.count(c.devidx) || !m_ch.at(c.devidx);
                if (miss)
                    t.detail = "reconstructed";
            } catch (const std::exception &exc) {
                auto pm = raidz::read_row_partial(rm, m_ch);
                uint64_t pos = 0;
                for (const auto &c : rm.data_columns())
                    pos += c.size;
                t.data.assign(pos, 0);
                pos = 0;
                for (const auto &c : rm.data_columns()) {
                    auto it = pm.first.find(c.devidx);
                    if (it != pm.first.end())
                        std::copy(it->second.begin(), it->second.end(), t.data.begin() + long(pos));
                    else
                        t.failures.emplace_back(pos, c.size, "data column devidx " + std::to_string(c.devidx) +
                                                                 " unrecoverable (" + exc.what() + ")");
                    pos += c.size;
                }
            }
        }
        if (!t.failures.empty()) {
            rejected.push_back("dva" + std::to_string(d.index) + ": " + std::to_string(t.failures.size()) +
                               " unrecoverable span(s): " + head(std::get<2>(t.failures[0]), 160));
            continue;
        }
        Bytes raw(t.data.begin(), t.data.begin() + long(std::min<uint64_t>(t.data.size(), bp.psize)));
        std::optional<bool> ck;
        if (bp.checksum == ZIO_CHECKSUM_FLETCHER_4 && bp.has_cksum) {
            ck = fl4_eq(raw, bp.cksum);
            if (!*ck) {
                rejected.push_back("dva" + std::to_string(d.index) + ": read via " +
                                   (m_base ? "read_row (base)" : "read_row_tolerant") + " but fletcher4 mismatch");
                continue;
            }
        }
        ReadResult r;
        try {
            r.data = decompress(bp, raw);
        } catch (const std::exception &e) { /* `except Exception` here */
            rejected.push_back("dva" + std::to_string(d.index) + ": checksum ok but did not decompress: " + e.what());
            continue;
        }
        r.ok = true;
        r.read_via = t.detail ? "tolerant:" + *t.detail : "data_columns";
        r.checksum_ok = ck;
        return r;
    }
    ReadResult r;
    std::string j;
    for (size_t k = 0; k < rejected.size(); k++)
        j += (k ? "; " : "") + rejected[k];
    r.reason = j.empty() ? "no DVA" : j;
    if (!rejected.empty())
        r.checksum_ok = false;
    return r;
}

/* MirrorReader: the block reader for a mirror top-level vdev.
 * A mirror vdev has no column map: every child holds the whole block
 * at dva.offset (vdev_mirror_map_init). Copies are tried DVA-major, child by child in devidx order;
 * the first copy whose fletcher-4 matches the blkptr serves the block (vdev_mirror_io_done retries
 * the other children on a checksum failure). A block fails only when no held child serves a
 * verified copy. No metadata cache. */
class MirrorReader : public Reader {
  public:
    MirrorReader(int s, std::map<int, Member> h, int a, int nchildren)
        : Reader(s, std::move(h), a, nchildren, 0), nchildren(nchildren) {}
    ReadResult read(const BP &bp) override;
    int nchildren;
    std::map<int, uint64_t> served_by_child;
    uint64_t rejected_copies = 0;
};

ReadResult MirrorReader::read(const BP &bp) {
    if (bp.embedded || bp.is_hole())
        return survivor_read(bp);
    /* a mirror read: each DVA, child by child, until a copy is accepted */
    const bool verifiable = bp.checksum == ZIO_CHECKSUM_FLETCHER_4 && bp.has_cksum;
    const uint64_t size = aligned_psize(bp, ashift);
    std::vector<std::string> rejected;
    std::set<int> missing;
    bool readable_seen = false, found = false;
    Bytes raw;
    int dva_i = -1, dev = -1;
    std::optional<bool> ck;
    for (const auto &d : bp.dvas) {
        for (int child = 0; child < nchildren && !found; child++) {
            const std::string at = "dva" + std::to_string(d.index) + " child " + std::to_string(child) + " (0x" +
                                   hex(d.offset) + ")";
            if (d.gang) {
                rejected.push_back("dva" + std::to_string(d.index) + ": gang block, not supported");
                continue;
            }
            auto it = handles.find(child);
            if (it == handles.end()) {
                missing.insert(child);
                continue;
            }
            Bytes got = short_read(*it->second.raw, it->second.base + VDEV_LABEL_START_SIZE + d.offset, size);
            if (got.size() < bp.psize) {
                rejected.push_back(at + ": short read " + std::to_string(got.size()) + " < " + std::to_string(bp.psize));
                continue;
            }
            got.resize(size_t(bp.psize));
            readable_seen = true;
            if (!verifiable) {
                found = true;
                ck = std::nullopt;
            } else if (fl4_eq(got, bp.cksum)) {
                found = true;
                ck = true;
            } else {
                rejected.push_back(at + ": fletcher4 does not match the blkptr");
                continue;
            }
            raw = std::move(got);
            dva_i = d.index;
            dev = child;
        }
        if (found)
            break;
    }
    rejected_copies += rejected.size();
    ReadResult r;
    if (!found) {
        std::string why;
        for (size_t k = 0; k < rejected.size(); k++)
            why += (k ? "; " : "") + rejected[k];
        if (why.empty())
            why = "no held child";
        if (!missing.empty())
            why += "; copies on missing children: " + py_list(std::vector<int>(missing.begin(), missing.end()));
        r.reason = "mirror: no verified copy (" + why + ")";
        if (readable_seen)
            r.checksum_ok = false;
        return r;
    }
    try {
        r.data = decompress(bp, raw);
    } catch (const std::exception &e) { /* any error: the copy fails with its reason */
        r.reason = "mirror: dva" + std::to_string(dva_i) + " child " + std::to_string(dev) +
                   " verified but did not decompress: " + e.what();
        r.checksum_ok = ck;
        return r;
    }
    served_by_child[dev]++;
    r.ok = true;
    r.read_via = "mirror_child(" + std::to_string(dev) + ")";
    r.checksum_ok = ck;
    return r;
}

/* DraidReader (block_reader=draid, no e2_raidz): per
 * DVA, a DraidStream of that one block (offset = the DVA's dRAID logical offset, psize rounded up
 * to whole sectors) over the held children, read_partial; any failure span rejects the copy; the
 * first copy whose fletcher-4 matches the blkptr serves the block. Metadata blocks cached. */
class DraidReader : public Reader {
  public:
    DraidReader(int s, std::map<int, Member> h, int a, draid::DraidConfig cfg, raidz::Children ch,
                std::shared_ptr<const draid::Perms> perms)
        : Reader(s, std::move(h), a, cfg.children, cfg.nparity), m_cfg(std::move(cfg)), m_ch(std::move(ch)),
          m_perms(std::move(perms)) {}
    ReadResult read(const BP &bp) override {
        if (bp.embedded || bp.is_hole())
            return survivor_read(bp);
        const bool meta = bp.level > 0 || bp.type != DMU_OT_PLAIN_FILE_CONTENTS;
        if (meta) {
            auto it = m_cache.find(bp.words);
            if (it != m_cache.end())
                return it->second;
        }
        ReadResult r = read_d(bp);
        if (meta)
            m_cache[bp.words] = r;
        return r;
    }

  private:
    ReadResult read_d(const BP &bp);
    draid::DraidConfig m_cfg;
    raidz::Children m_ch;
    std::shared_ptr<const draid::Perms> m_perms;
    std::map<CacheKey, ReadResult> m_cache;
};

ReadResult DraidReader::read_d(const BP &bp) {
    std::vector<std::string> rejected;
    for (const auto &d : bp.dvas) {
        const std::string dv = "dva" + std::to_string(d.index);
        const uint64_t asz = aligned_psize(bp, ashift);
        std::unique_ptr<draid::DraidStream> s;
        try {
            s.reset(new draid::DraidStream(m_cfg, m_ch, {draid::DraidBlock{d.offset, asz}}, m_perms));
        } catch (const std::exception &e) {
            rejected.push_back(dv + ": row map failed: " + draid::py_exc_text(e));
            continue;
        }
        PartialRead pr = s->read_partial_py(0, asz);
        if (!pr.failures.empty()) {
            rejected.push_back(dv + ": " + std::to_string(pr.failures.size()) +
                               " unrecoverable span(s): " + head(pr.failures[0].reason, 160));
            continue;
        }
        Bytes raw(pr.data.begin(), pr.data.begin() + long(std::min<uint64_t>(pr.data.size(), bp.psize)));
        const std::string via = pr.recovered.empty() ? "draid_direct" : "draid_reconstructed";
        std::optional<bool> ck;
        if (bp.checksum == ZIO_CHECKSUM_FLETCHER_4 && bp.has_cksum) {
            ck = fl4_eq(raw, bp.cksum);
            if (!*ck) {
                rejected.push_back(dv + ": fletcher4 mismatch");
                continue;
            }
        }
        ReadResult r;
        try {
            r.data = decompress(bp, raw);
        } catch (const std::exception &e) { /* `except Exception` here */
            rejected.push_back(dv + ": checksum ok but did not decompress: " + e.what());
            continue;
        }
        r.ok = true;
        r.read_via = via;
        r.checksum_ok = ck;
        return r;
    }
    ReadResult r;
    std::string j;
    for (size_t k = 0; k < rejected.size(); k++)
        j += (k ? "; " : "") + rejected[k];
    r.reason = j.empty() ? "no DVA" : j;
    if (!rejected.empty())
        r.checksum_ok = false;
    return r;
}

/* ---------------------------------------------------------------- the DMU layer */

struct Dnode {
    int type = 0, indblkshift = 0, nlevels = 0, nblkptr = 0, bonustype = 0;
    uint64_t datablksz = 0, bonuslen = 0, maxblkid = 0, used = 0;
    std::vector<BP> bps;
    Bytes bonus;
};

Dnode parse_dnode(const Bytes &buf, size_t off) {
    auto need = [&](size_t end, const char *fmt, size_t sz, size_t at) {
        if (end > buf.size())
            throw ParseError(std::string("unpack_from requires a buffer of at least ") + std::to_string(end) +
                             " bytes for unpacking " + std::to_string(sz) + " bytes at offset " + std::to_string(at) +
                             " (actual buffer size is " + std::to_string(buf.size()) + ")" + (fmt ? "" : ""));
    };
    need(off + 8, "<8B", 8, off);
    need(off + 13, "<HHB", 5, off + 8);
    need(off + 32, "<QQ", 16, off + 16);
    const uint8_t *p = buf.data() + off;
    Dnode d;
    d.type = p[0];
    d.indblkshift = p[1];
    d.nlevels = p[2];
    d.nblkptr = p[3];
    d.bonustype = p[4];
    d.datablksz = uint64_t(le16(p + 8)) * 512;
    d.bonuslen = le16(p + 10);
    d.maxblkid = le64(p + 16);
    d.used = le64(p + 24);
    for (int i = 0; i < d.nblkptr; i++) {
        const size_t o = off + 64 + size_t(128 * i);
        const size_t n = o < buf.size() ? std::min<size_t>(128, buf.size() - o) : 0;
        d.bps.push_back(parse_bp(buf.data() + std::min(o, buf.size()), n));
    }
    const size_t b = off + 64 + size_t(128) * size_t(d.nblkptr);
    if (b < buf.size())
        d.bonus.assign(buf.begin() + long(b), buf.begin() + long(std::min<size_t>(buf.size(), b + d.bonuslen)));
    return d;
}

struct Walk; /* forward */

/* resolve_blkptr(dn, blkid, reader) */
std::pair<std::optional<BP>, std::string> resolve_blkptr(const Dnode &dn, uint64_t blkid, Reader &rd) {
    if (dn.indblkshift < 7 || dn.nlevels < 1)
        throw std::runtime_error("ValueError: negative shift count");
    const uint64_t per = uint64_t(dn.indblkshift - 7);
    const uint64_t top = shr(blkid, uint64_t(dn.nlevels - 1) * per);
    if (top >= uint64_t(dn.nblkptr))
        return {std::nullopt, "blkid " + std::to_string(blkid) + " is beyond this dnode's " + std::to_string(dn.nblkptr) +
                                  " top-level blkptrs"};
    BP bp = dn.bps[size_t(top)];
    for (int level = dn.nlevels - 1; level > 0; level--) {
        if (bp.is_hole() && !bp.embedded)
            return {std::nullopt, "hole at L" + std::to_string(level)};
        ReadResult r = rd.read(bp);
        if (!r.ok)
            return {std::nullopt, "L" + std::to_string(level) + " indirect block: " + r.reason};
        const uint64_t idx = shr(blkid, uint64_t(level - 1) * per) & (shl1(per) - 1);
        const size_t o = size_t(idx * 128);
        bp = parse_bp(r.data.data() + std::min(o, r.data.size()), o < r.data.size() ? std::min<size_t>(128, r.data.size() - o) : 0);
    }
    return {bp, ""};
}

std::pair<std::optional<Bytes>, std::string> read_dnode_block(const Dnode &dn, uint64_t blkid, Reader &rd) {
    auto rb = resolve_blkptr(dn, blkid, rd);
    if (!rb.first)
        return {std::nullopt, rb.second};
    if (rb.first->is_hole() && !rb.first->embedded)
        return {std::nullopt, "hole at L0"};
    ReadResult r = rd.read(*rb.first);
    if (!r.ok)
        return {std::nullopt, r.reason};
    return {std::move(r.data), r.read_via};
}

std::pair<std::optional<Dnode>, std::string> get_object(const Dnode &meta, uint64_t objnum, Reader &rd) {
    const uint64_t per_block = meta.datablksz / 512;
    if (per_block == 0)
        throw std::runtime_error("ZeroDivisionError: integer division or modulo by zero");
    auto b = read_dnode_block(meta, objnum / per_block, rd);
    if (!b.first)
        return {std::nullopt, b.second};
    return {parse_dnode(*b.first, size_t((objnum % per_block) * 512)), b.second};
}

/* a ZAP value: an int, or raw bytes (fat ZAP, non-8-byte values) */
struct ZapVal {
    bool is_int;
    uint64_t v;
};
using Zap = std::map<std::string, ZapVal>;

std::optional<Zap> micro_zap(const Bytes &blk) {
    if (blk.size() < 64 || le64(blk.data()) != ((uint64_t(1) << 63) + 3))
        return std::nullopt;
    Zap out;
    for (size_t off = 64; off + 64 <= blk.size(); off += 64) {
        const uint64_t value = le64(blk.data() + off);
        const char *n = reinterpret_cast<const char *>(blk.data() + off + 14);
        size_t len = 0;
        while (len < 50 && n[len])
            len++;
        if (len)
            out[utf8_replace(std::string(n, len))] = ZapVal{true, value};
    }
    return out;
}

Zap fat_zap_leaf(const Bytes &leaf, int bs) {
    const uint64_t n_hash = uint64_t(1) << (bs - 5);
    const uint64_t chunk_base = 48 + 2 * n_hash;
    const int64_t n_chunks = int64_t(((uint64_t(1) << bs) - 2 * n_hash) / 24) - 2;
    auto chunk = [&](uint64_t i) -> std::pair<const uint8_t *, size_t> {
        const uint64_t a = chunk_base + i * 24;
        if (a >= leaf.size())
            return {nullptr, 0};
        return {leaf.data() + a, size_t(std::min<uint64_t>(24, leaf.size() - a))};
    };
    auto short_chunk = [](size_t n) {
        throw ParseError("unpack_from requires a buffer of at least 24 bytes (actual buffer size is " +
                         std::to_string(n) + ")");
    };
    auto array = [&](uint64_t first, uint64_t nbytes) {
        Bytes out;
        uint64_t c = first;
        while (c != 0xFFFF && out.size() < nbytes) {
            auto k = chunk(c);
            if (!k.second || k.first[0] != 251)
                break;
            const size_t e = std::min<size_t>(22, k.second);
            if (e > 1)
                out.insert(out.end(), k.first + 1, k.first + e);
            if (k.second < 24)
                short_chunk(k.second);
            c = le16(k.first + 22);
        }
        if (out.size() > nbytes)
            out.resize(size_t(nbytes));
        return out;
    };
    Zap out;
    for (int64_t i = 0; i < n_chunks; i++) {
        auto k = chunk(uint64_t(i));
        if (!k.second || k.first[0] != 252)
            continue;
        if (k.second < 12)
            short_chunk(k.second);
        const unsigned intlen = k.first[1];
        const uint16_t name_chunk = le16(k.first + 4), name_n = le16(k.first + 6), val_chunk = le16(k.first + 8),
                       val_n = le16(k.first + 10);
        Bytes nm = array(name_chunk, name_n);
        size_t z = 0;
        while (z < nm.size() && nm[z])
            z++;
        const std::string name = utf8_replace(std::string(nm.begin(), nm.begin() + long(z)));
        Bytes raw = array(val_chunk, uint64_t(val_n) * intlen);
        if (intlen == 8 && val_n >= 1) {
            uint64_t v = 0;
            for (size_t q = 0; q < std::min<size_t>(8, raw.size()); q++)
                v = v << 8 | raw[q];
            out[name] = ZapVal{true, v};
        } else {
            out[name] = ZapVal{false, 0};
        }
    }
    return out;
}

std::pair<std::optional<Zap>, std::string> read_zap(const Dnode &dn, Reader &rd) {
    auto b0 = read_dnode_block(dn, 0, rd);
    if (!b0.first)
        return {std::nullopt, "ZAP block 0 unreadable: " + b0.second};
    const Bytes &blk = *b0.first;
    if (auto m = micro_zap(blk))
        return {m, "micro-ZAP via " + b0.second + " (" + std::to_string(m->size()) + " entries)"};
    if (blk.size() < 16)
        throw std::runtime_error("struct.error: unpack_from requires a buffer of at least 16 bytes");
    const uint64_t block_type = le64(blk.data()), magic = le64(blk.data() + 8);
    if (block_type != (uint64_t(1) << 63) + 1 || magic != 0x2F52AB2ABULL)
        return {std::nullopt, "not a ZAP: block_type=0x" + hex(block_type)};
    int bs = -1;
    for (uint64_t x = dn.datablksz; x; x >>= 1)
        bs++;
    if (blk.size() < 80)
        throw std::runtime_error("struct.error: unpack_from requires a buffer of at least 80 bytes");
    const uint64_t zt_blk = le64(blk.data() + 16), zt_numblks = le64(blk.data() + 24), zt_shift = le64(blk.data() + 32);
    const uint64_t n_entries = le64(blk.data() + 72);
    std::vector<uint64_t> table;
    if (zt_blk == 0) {
        const uint64_t base = (uint64_t(1) << (bs - 4)) * 8;
        for (uint64_t i = 0; i < shl1(zt_shift); i++) {
            if (base + i * 8 + 8 > blk.size())
                throw std::runtime_error("struct.error: unpack_from requires a buffer of at least " +
                                         std::to_string(base + i * 8 + 8) + " bytes");
            table.push_back(le64(blk.data() + base + i * 8));
        }
    } else {
        for (uint64_t i = 0; i < zt_numblks; i++) {
            auto pb = read_dnode_block(dn, zt_blk + i, rd);
            if (!pb.first)
                return {std::nullopt, "ZAP pointer-table block " + std::to_string(zt_blk + i) + " unreadable: " + pb.second};
            for (size_t j = 0; j + 8 <= pb.first->size(); j += 8)
                table.push_back(le64(pb.first->data() + j));
        }
    }
    std::set<uint64_t> leaves;
    for (uint64_t b : table)
        if (b)
            leaves.insert(b);
    Zap entries;
    for (uint64_t lb : leaves) {
        auto leaf = read_dnode_block(dn, lb, rd);
        if (!leaf.first)
            return {std::nullopt, "ZAP leaf block " + std::to_string(lb) + " unreadable: " + leaf.second};
        if (leaf.first->size() < 8)
            throw std::runtime_error("struct.error: unpack_from requires a buffer of at least 8 bytes");
        if (le64(leaf.first->data()) != (uint64_t(1) << 63))
            continue;
        for (auto &kv : fat_zap_leaf(*leaf.first, bs))
            entries[kv.first] = kv.second;
    }
    return {entries, "fat-ZAP (" + std::to_string(entries.size()) + " of " + std::to_string(n_entries) + " entries over " +
                         std::to_string(leaves.size()) + " leaves)"};
}

/* iter_l0_blkptrs (and the LZ4-prefix variant), as a visitor in the generator's consumption
 * order: visit(blkid, bp | nullopt, reason) */
using L0Visit = std::function<void(uint64_t, const std::optional<BP> &, const std::string &)>;

struct PrefixCtx {
    bool on = false;
    Json log = Json::array();
};

Json partial_l1_recovery(const BP &bp, Reader &rd, Bytes &blob_out);

void iter_l0_blkptrs(const Dnode &dn, Reader &rd, const L0Visit &visit, PrefixCtx *px) {
    if (dn.indblkshift < 7 || dn.nlevels < 1)
        throw std::runtime_error("ValueError: negative shift count");
    const uint64_t per = uint64_t(dn.indblkshift - 7);
    const uint64_t n = dn.maxblkid + 1;
    auto lost = [&](uint64_t lo, uint64_t hi, const std::string &why) {
        for (uint64_t b = lo; b < std::min(hi, n); b++)
            visit(b, std::nullopt, why);
    };
    std::function<void(const BP &, int, uint64_t)> descend = [&](const BP &bp, int level, uint64_t base) {
        if (level == 0) {
            visit(base, bp, "");
            return;
        }
        const uint64_t span = shl1(uint64_t(level) * per);
        const uint64_t hi = span > UINT64_MAX - base ? UINT64_MAX : base + span;
        if (bp.is_hole() && !bp.embedded) {
            lost(base, hi, "hole at L" + std::to_string(level));
            return;
        }
        ReadResult res = rd.read(bp);
        Bytes data;
        const uint64_t step = shl1(uint64_t(level - 1) * per);
        if (!px || !px->on) {
            if (!res.ok) {
                lost(base, hi, "L" + std::to_string(level) + " indirect block unreadable: " + res.reason);
                return;
            }
            for (size_t i = 0; i < res.data.size() / 128; i++) {
                const uint64_t cb = base + i * step;
                if (cb >= n)
                    break;
                descend(parse_bp(res.data.data() + i * 128, 128), level - 1, cb);
            }
            return;
        }
        /* LZ4-prefix leg (indirect_prefix=lz4): an indirect block that did not read is recovered in part */
        if (!res.ok) {
            Bytes blob;
            Json pr = partial_l1_recovery(bp, rd, blob);
            Json ent = Json::object();
            ent["dnode_type"] = dn.type;
            ent["dnode_nlevels"] = dn.nlevels;
            ent["level"] = level;
            ent["base_blkid"] = base;
            ent["lsize"] = bp.lsize;
            ent["psize"] = bp.psize;
            ent["compress"] = compress_name(bp.compress);
            ent["ndva"] = uint64_t(bp.dvas.size());
            for (const char *k : {"route", "n_data_columns", "data_columns_held", "ditto_copies_used", "checksum_verified", "stop"})
                ent[k] = pr.at(k);
            ent["decoded_bytes"] = uint64_t(blob.size());
            const std::string route = pr.at("route").as_string();
            const Json &cv = pr.at("checksum_verified");
            const bool usable = route == "prefix" ||
                                (route == "splice" && cv.type() == Json::Type::Bool && cv.as_bool());
            if (!usable || blob.empty()) {
                ent["whole_blkptrs"] = 0;
                px->log.push_back(ent);
                lost(base, hi, "L" + std::to_string(level) + " indirect block unreadable: " + res.reason +
                                   " || prefix route: " + route + ": " + pr.at("stop").as_string());
                return;
            }
            data = std::move(blob);
            ent["whole_blkptrs"] = uint64_t(data.size() / 128);
            px->log.push_back(ent);
        } else {
            data = std::move(res.data);
        }
        const uint64_t nch = bp.lsize / 128;
        for (uint64_t i = 0; i < nch; i++) {
            const uint64_t cb = base + i * step;
            if (cb >= n)
                break;
            if ((i + 1) * 128 > data.size()) {
                lost(cb, hi, "L" + std::to_string(level) + " indirect block: blkptr " + std::to_string(i) +
                                 " lies beyond the " + std::to_string(data.size()) + "-byte decoded LZ4 prefix");
                return;
            }
            descend(parse_bp(data.data() + i * 128, 128), level - 1, cb);
        }
    };
    const uint64_t top = shl1(uint64_t(dn.nlevels - 1) * per);
    for (int t = 0; t < dn.nblkptr; t++) {
        const uint64_t base = uint64_t(t) * top;
        if (top && base / top != uint64_t(t))
            break; /* overflow: beyond n */
        if (base >= n)
            break;
        descend(dn.bps[size_t(t)], dn.nlevels - 1, base);
    }
}

/* partial_l1_recovery: the result record, and the recovered blob separately */
Json partial_l1_recovery(const BP &bp, Reader &rd, Bytes &blob) {
    const size_t ndata = columns(bp, bp.dvas.at(0), rd.ashift, rd.dcols, rd.nparity).data_columns().size();
    std::map<int, std::pair<Bytes, int>> held;
    for (const auto &d : bp.dvas) {
        RaidzMap rm = columns(bp, d, rd.ashift, rd.dcols, rd.nparity);
        for (const auto &c : rm.data_columns())
            if (rd.allowed.count(c.devidx)) {
                Bytes b = rd.read_column(c);
                held.emplace(c.map_index - rd.nparity, std::make_pair(std::move(b), d.index));
            }
    }
    std::vector<int> have;
    for (const auto &h : held)
        have.push_back(h.first);
    std::string dch, dcu;
    for (size_t k = 0; k < have.size(); k++) {
        dch += (k ? " " : "") + std::to_string(have[k]);
        dcu += (k ? " " : "") + std::to_string(held[have[k]].second);
    }
    Json o = Json::object();
    o["route"] = "none";
    o["n_data_columns"] = uint64_t(ndata);
    o["data_columns_held"] = dch;
    o["ditto_copies_used"] = dcu;
    o["checksum_verified"] = "";
    o["stop"] = "";
    blob.clear();
    if (have.empty()) {
        o["stop"] = "member holds no data column of any ditto copy";
        return o;
    }
    bool prefix = true;
    for (size_t k = 0; k < have.size(); k++)
        prefix = prefix && have[k] == int(k);
    if (!prefix) {
        o["route"] = "suffix_only";
        o["stop"] = "member holds data columns " + py_list(have) +
                    ", not a prefix of the stream; LZ4 has no restart points so a non-leading fragment determines no "
                    "output at all";
        return o;
    }
    Bytes raw;
    for (int k : have)
        raw.insert(raw.end(), held[k].first.begin(), held[k].first.end());
    if (raw.size() > bp.psize)
        raw.resize(size_t(bp.psize));
    if (have.size() == ndata) {
        Json ok = bp.checksum == ZIO_CHECKSUM_FLETCHER_4 ? Json(bp.has_cksum && fl4_eq(raw, bp.cksum)) : Json("");
        try {
            blob = decompress(bp, raw);
        } catch (const DecompressError &e) { /* not caught: fatal */
            throw std::runtime_error(std::string("partial_l1_recovery splice: ") + e.what());
        }
        o["route"] = "splice";
        o["checksum_verified"] = ok;
        return o;
    }
    if (bp.compress != ZIO_COMPRESS_LZ4) {
        o["route"] = "prefix_unsupported";
        o["stop"] = "partial decode of " + compress_name(bp.compress) + " is not implemented";
        return o;
    }
    try {
        auto r = lz4_decompress_truncated(raw, size_t(bp.lsize));
        blob = std::move(r.first);
        o["route"] = "prefix";
        o["stop"] = r.second;
        o["checksum_verified"] = false;
    } catch (const DecompressError &e) {
        throw std::runtime_error(std::string("struct.error: ") + e.what());
    }
    return o;
}

/* ---------------------------------------------------------------- pool -> files */

constexpr size_t DSL_DIR_HEAD_DATASET_OBJ = 8, DSL_DATASET_BP = 128, OBJSET_TYPE_OFFSET = 704;

struct FsOpen {
    std::optional<Dnode> fs_meta;
    std::optional<uint64_t> root;
    std::string why;
    std::optional<uint64_t> head;
    std::optional<Dnode> mos;
};

/* open_filesystem_h (walk form) / open_filesystem (parse form: fs_meta dropped when the ZPL master node fails) */
FsOpen open_filesystem_h(const Bytes &ubraw, Reader &rd) {
    FsOpen f;
    BP root = parse_bp(ubraw.data() + 40, 128);
    ReadResult r = rd.read(root);
    if (!r.ok) {
        f.why = "MOS root block unreadable: " + r.reason;
        return f;
    }
    Dnode mos = parse_dnode(r.data, 0);
    f.mos = mos;
    auto od = get_object(mos, 1, rd);
    if (!od.first || od.first->nblkptr == 0) {
        f.why = "MOS object directory unreadable: " + od.second;
        return f;
    }
    auto ents = read_zap(*od.first, rd);
    if (!ents.first || ents.first->empty() || !ents.first->count("root_dataset")) {
        f.why = "MOS object directory has no root_dataset: " + ents.second;
        return f;
    }
    const ZapVal rds = ents.first->at("root_dataset");
    if (!rds.is_int)
        throw std::runtime_error("TypeError: root_dataset is not an int");
    auto dd = get_object(mos, rds.v, rd);
    if (!dd.first || dd.first->bonus.size() < DSL_DIR_HEAD_DATASET_OBJ + 8) {
        f.why = "DSL directory unreadable: " + dd.second;
        return f;
    }
    const uint64_t head = le64(dd.first->bonus.data() + DSL_DIR_HEAD_DATASET_OBJ);
    f.head = head;
    auto ds = get_object(mos, head, rd);
    if (!ds.first || ds.first->bonus.size() < DSL_DATASET_BP + 128) {
        f.why = "head dataset " + std::to_string(head) + " unreadable: " + ds.second;
        return f;
    }
    ReadResult fs = rd.read(parse_bp(ds.first->bonus.data() + DSL_DATASET_BP, 128));
    if (!fs.ok) {
        f.why = "filesystem objset unreadable: " + fs.reason;
        return f;
    }
    Dnode fsm = parse_dnode(fs.data, 0);
    f.fs_meta = fsm;
    auto master = get_object(fsm, 1, rd);
    if (!master.first || master.first->nblkptr == 0) {
        f.why = "ZPL master node unreadable: " + master.second;
        return f;
    }
    auto ment = read_zap(*master.first, rd);
    if (!ment.first || ment.first->empty() || !ment.first->count("ROOT")) {
        f.why = "ZPL master node has no ROOT: " + ment.second;
        return f;
    }
    if (!ment.first->at("ROOT").is_int)
        throw std::runtime_error("TypeError: ROOT is not an int");
    f.root = ment.first->at("ROOT").v;
    return f;
}

struct NamedFile {
    std::string path;
    uint64_t obj;
    Dnode dn;
};

std::pair<std::vector<NamedFile>, std::vector<std::string>> enumerate_files(const Dnode &fs_meta, uint64_t root_obj,
                                                                            Reader &rd, int max_depth) {
    std::vector<NamedFile> out;
    std::vector<std::string> problems;
    struct Item {
        std::string prefix;
        uint64_t obj;
        int depth;
    };
    std::vector<Item> stack{{"", root_obj, 0}};
    std::set<uint64_t> seen;
    while (!stack.empty()) {
        Item it = stack.back();
        stack.pop_back();
        if (seen.count(it.obj) || it.depth > max_depth)
            continue;
        seen.insert(it.obj);
        const std::string shown = it.prefix.empty() ? "/" : it.prefix;
        auto dn = get_object(fs_meta, it.obj, rd);
        if (!dn.first) {
            problems.push_back(shown + ": directory dnode " + std::to_string(it.obj) + " unreadable (" + dn.second + ")");
            continue;
        }
        auto ents = read_zap(*dn.first, rd);
        if (!ents.first) {
            problems.push_back(shown + ": directory ZAP unreadable (" + ents.second + ")");
            continue;
        }
        for (const auto &kv : *ents.first) { /* std::map: sorted by name (UTF-8 byte order = code point order) */
            if (!kv.second.is_int)
                continue;
            const uint64_t child = kv.second.v & ((uint64_t(1) << 48) - 1);
            auto cdn = get_object(fs_meta, child, rd);
            std::string path = it.prefix + "/" + kv.first;
            size_t s = 0;
            while (s < path.size() && path[s] == '/')
                s++;
            path = path.substr(s);
            if (!cdn.first) {
                problems.push_back(path + ": dnode " + std::to_string(child) + " unreadable (" + cdn.second + ")");
                continue;
            }
            if (cdn.first->type == DMU_OT_DIRECTORY_CONTENTS)
                stack.push_back({it.prefix + "/" + kv.first, child, it.depth + 1});
            else if (cdn.first->type == DMU_OT_PLAIN_FILE_CONTENTS)
                out.push_back({path, child, *cdn.first});
        }
    }
    std::sort(out.begin(), out.end(), [](const NamedFile &a, const NamedFile &b) {
        return a.path != b.path ? a.path < b.path : a.obj < b.obj;
    });
    return {out, problems};
}

std::pair<std::vector<std::pair<uint64_t, Dnode>>, uint64_t> scan_plain_files(const Dnode &fs_meta, Reader &rd,
                                                                               const std::set<uint64_t> &skip,
                                                                               PrefixCtx *px) {
    const uint64_t per_blk = fs_meta.datablksz / 512;
    std::vector<std::pair<uint64_t, Dnode>> out;
    uint64_t bad = 0;
    iter_l0_blkptrs(
        fs_meta, rd,
        [&](uint64_t blkid, const std::optional<BP> &bp, const std::string &) {
            if (!bp) {
                bad++;
                return;
            }
            if (bp->is_hole() && !bp->embedded)
                return;
            ReadResult r = rd.read(*bp);
            if (!r.ok) {
                bad++;
                return;
            }
            for (size_t s = 0; s < r.data.size() / 512; s++) {
                const uint64_t obj = blkid * per_blk + s;
                if (skip.count(obj) || obj == 0)
                    continue;
                try {
                    Dnode dn = parse_dnode(r.data, s * 512);
                    if (dn.type == DMU_OT_PLAIN_FILE_CONTENTS && dn.nblkptr)
                        out.emplace_back(obj, std::move(dn));
                } catch (const ParseError &) {
                }
            }
        },
        px);
    return {out, bad};
}

std::vector<std::pair<uint64_t, Dnode>> scan_mos_datasets(const Dnode &mos, Reader &rd, PrefixCtx *px) {
    const uint64_t per_blk = mos.datablksz / 512;
    std::vector<std::pair<uint64_t, Dnode>> found;
    iter_l0_blkptrs(
        mos, rd,
        [&](uint64_t blkid, const std::optional<BP> &bp, const std::string &) {
            if (!bp || (bp->is_hole() && !bp->embedded))
                return;
            ReadResult r = rd.read(*bp);
            if (!r.ok)
                return;
            for (size_t s = 0; s < r.data.size() / 512; s++) {
                Dnode dn;
                try {
                    dn = parse_dnode(r.data, s * 512);
                } catch (const ParseError &) {
                    continue;
                }
                if (dn.bonustype != DMU_OT_DSL_DATASET || dn.bonus.size() < DSL_DATASET_BP + 128)
                    continue;
                BP dsbp = parse_bp(dn.bonus.data() + DSL_DATASET_BP, 128);
                if (dsbp.is_hole() && !dsbp.embedded)
                    continue;
                ReadResult fs = rd.read(dsbp);
                if (!fs.ok || fs.data.size() < OBJSET_TYPE_OFFSET + 8)
                    continue;
                if (le64(fs.data.data() + OBJSET_TYPE_OFFSET) != 2)
                    continue;
                found.emplace_back(blkid * per_blk + s, parse_dnode(fs.data, 0));
            }
        },
        px);
    return found;
}

/* ---------------------------------------------------------------- output helpers */

/* compact JSON (no spaces after ',' and ':') */
std::string compact(const Json &j) {
    switch (j.type()) {
    case Json::Type::Array: {
        std::string s = "[";
        for (size_t i = 0; i < j.size(); i++)
            s += (i ? "," : "") + compact(j[i]);
        return s + "]";
    }
    case Json::Type::Object: {
        std::string s = "{";
        const auto &m = j.members();
        for (size_t i = 0; i < m.size(); i++)
            s += (i ? "," : "") + Json(m[i].first).dump() + ":" + compact(m[i].second);
        return s + "}";
    }
    default:
        return j.dump();
    }
}

void write_file(const std::string &path, const std::string &text) {
    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    if (!o)
        throw std::runtime_error("cannot write " + path);
    o << text;
    if (!o)
        throw std::runtime_error("write failed: " + path);
}

std::string to_hex(const uint8_t *p, size_t n) {
    static const char *H = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += H[p[i] >> 4];
        s += H[p[i] & 15];
    }
    return s;
}

std::string octal(uint64_t v) {
    char b[32];
    std::snprintf(b, sizeof b, "0o%llo", (unsigned long long)v);
    return b;
}

/* file_size_from_bonus: the file size from the dnode's bonus buffer, or why it is unparsed */
std::pair<std::optional<uint64_t>, std::string> file_size_from_bonus(const Dnode &dn) {
    const Bytes &b = dn.bonus;
    auto isreg = [](uint64_t m) { return (m & 0170000) == 0100000; };
    if (dn.bonustype == DMU_OT_SA && b.size() >= 8) {
        const uint32_t magic = le32(b.data());
        const uint16_t li = le16(b.data() + 4);
        if (magic != 0x2F505A)
            return {std::nullopt, "unparsed: SA bonus magic 0x" + hex(magic)};
        const size_t hdrsz = size_t((li >> 10) & 0x3F) << 3;
        if (b.size() < hdrsz + 16)
            return {std::nullopt, "unparsed: SA bonus shorter than header + 2 attributes"};
        const uint64_t mode = le64(b.data() + hdrsz), size = le64(b.data() + hdrsz + 8);
        if (!isreg(mode))
            return {std::nullopt, "unparsed: SA first attribute " + octal(mode) + " is not a regular-file mode"};
        return {size, "sa_bonus(ZPL_MODE,ZPL_SIZE)"};
    }
    if (dn.bonustype == DMU_OT_ZNODE && b.size() >= 88) {
        const uint64_t mode = le64(b.data() + 72), size = le64(b.data() + 80);
        if (isreg(mode))
            return {size, "znode_phys(zp_mode,zp_size)"};
        return {std::nullopt, "unparsed: znode_phys mode is not a regular file"};
    }
    return {std::nullopt, "unparsed: bonus type " + std::to_string(dn.bonustype)};
}

std::string route_e3b(const std::string &via) {
    for (const char *p : {"parity_mirror", "pq_reconstructed", "ditto_union"})
        if (via.compare(0, std::strlen(p), p) == 0)
            return p;
    return via.empty() ? "unknown" : via;
}

void inc(Json &j, const std::string &k, int64_t by = 1) { j[k] = Json(j.has(k) ? j.at(k).as_int() + by : by); }

/* Known zeros past EOF in the walk (--eof-known): an L0 block the survivor read refused, rebuilt with
 * the 512-byte data pieces lying wholly at or past the file's EOF taken as zeros. A file's last record
 * is written whole and its tail zero-padded, and the padding is covered by the block checksum. Applied
 * only to an uncompressed block (psize == lsize, compression off) whose file size comes from the file's
 * own dnode bonus (never from outside the images); the rebuild is served only with no gap left and the
 * block pointer's fletcher4 matching (raidz::read_row_tolerant_known, the file mode's rule). */
struct EofPadResult {
    bool served = false;
    Bytes data;       /* the block's psize bytes when served */
    std::string note; /* why not served; empty when the block is not a file's tail block */
};

class Fl4Verifier : public raidz::Verifier {
  public:
    Fl4Verifier(const raidz::CksumWords &ck, uint64_t psize) : m_ck(ck), m_psize(psize) {}
    std::optional<bool> verify(const uint8_t *data, size_t len) override {
        if (len < m_psize || m_psize % 4)
            return false;
        return raidz::fletcher4(data, size_t(m_psize)) == m_ck;
    }

  private:
    raidz::CksumWords m_ck;
    uint64_t m_psize;
};

EofPadResult eof_padding_read(Reader &reader, const BP &bp, uint64_t blkid, uint64_t bs,
                              const std::optional<uint64_t> &size) {
    EofPadResult out;
    const std::string ns = std::string(raidz::EOF_KNOWN_ZERO_NOT_SERVED) + ": ";
    if (!size) {
        out.note = ns + "file size unparsed from the dnode bonus";
        return out;
    }
    if (bp.embedded || bp.is_hole() || bp.dvas.empty())
        return out;
    const uint64_t off = blkid * bs;
    if (*size < off || *size - off >= bp.psize)
        return out;
    if (bp.psize != bp.lsize || bp.compress != ZIO_COMPRESS_OFF) {
        out.note = ns + "compressed block (the bytes past the payload are not padding)";
        return out;
    }
    if (bp.checksum != ZIO_CHECKSUM_FLETCHER_4 || !bp.has_cksum) {
        out.note = ns + "no fletcher4 in the block pointer to verify the rebuild";
        return out;
    }
    Fl4Verifier v(bp.cksum, bp.psize);
    const raidz::Children ch = reader.children();
    std::vector<std::string> why;
    for (size_t k = 0; k < bp.dvas.size(); k++) {
        const std::string dv = "dva" + std::to_string(k);
        const RaidzMap rm = columns(bp, bp.dvas[k], reader.ashift, reader.dcols, reader.nparity);
        const raidz::KnownSectors known = raidz::eof_known_sectors(rm, off, bp.psize, *size);
        if (known.empty()) {
            why.push_back(dv + ": no data piece wholly past EOF");
            continue;
        }
        try {
            raidz::KnownOutcome oc;
            raidz::RowResult r = raidz::read_row_tolerant_known(rm, ch, uint64_t(1) << reader.ashift, &v, nullptr,
                                                                raidz::SUBSECTOR_PROBE, known, &v, &oc);
            if (r.failures.empty() && v.verify(r.data.data(), r.data.size()).value_or(false)) {
                out.served = true;
                out.data.assign(r.data.begin(), r.data.begin() + long(bp.psize));
                out.note = "eof_known_zero(" + dv + ",known_pieces=" + std::to_string(known.size()) + ")";
                return out;
            }
            why.push_back(dv + ": " + std::to_string(r.failures.size()) +
                          " gap ranges remain or the checksum rejects the rebuild");
        } catch (const RAIDZError &e) {
            why.push_back(head(dv + ": RAIDZError: " + e.what(), 200));
        }
    }
    std::string j;
    for (const auto &w : why)
        j += (j.empty() ? "" : "; ") + w;
    out.note = ns + head(j, 300);
    return out;
}

/* The per-position read of an L0 FILE-DATA block the survivor read refused (--opt per_position=1). Only for an uncompressed block (psize == lsize, compression off) whose block
 * pointer the walk reached through verified metadata (iter_l0_blkptrs: every dnode / indirect block above
 * it passed its checksum); metadata blocks never come here and keep the whole-and-verified rule. Each
 * sector position (refined to 512-byte pieces) is solved on its own by raidz::read_row_tolerant over the
 * held members (absent members are absent children), as the unreadable-sector path does:
 *   - every byte of a held data column is returned as read;
 *   - a position with at most nparity unknown columns is rebuilt and returned, tagged rebuilt, each range
 *     with the reader's verdict (raidz::rebuilt_labels): "block checksum verified" when every position
 *     solves and the block checksum matches (a mismatch withholds the rebuild, as before), else "parity
 *     cross-check agrees" where the position was cross-checked, else "unverifiable rebuild";
 *   - at a position with more unknown columns the missing data columns are gaps, each with its reason;
 *   - with the file size from the file's own dnode bonus, the 512-byte data pieces wholly at or past EOF
 *     and the alignment padding past psize are taken as known zeros (the bound's known_past_eof),
 *     without a checksum to confirm them.
 * The best DVA (fewest gap bytes) is kept. The bytes go into the primary output. */
struct PerPosResult {
    bool served = false; /* read: data / gaps / rebuilt below */
    Bytes data;          /* the block's first min(psize, bs) bytes, zero in the gaps */
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> gaps;    /* block-relative (off, len, reason) */
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> rebuilt; /* block-relative (off, len, verdict) */
    uint64_t padding_pieces = 0; /* known pieces that did not read and were taken as zeros */
    std::string note;
};

PerPosResult per_position_read(Reader &reader, const BP &bp, uint64_t blkid, uint64_t bs,
                               const std::optional<uint64_t> &size) {
    PerPosResult out;
    const std::string ns = "per_position_not_served: ";
    if (bp.embedded || bp.is_hole() || bp.dvas.empty()) {
        out.note = ns + "not applicable (embedded, hole or no DVA)";
        return out;
    }
    if (bp.psize != bp.lsize || bp.compress != ZIO_COMPRESS_OFF) {
        out.note = ns + "compressed block (a column of compressed bytes is not file bytes)";
        return out;
    }
    std::unique_ptr<Fl4Verifier> v;
    if (bp.checksum == ZIO_CHECKSUM_FLETCHER_4 && bp.has_cksum)
        v = std::make_unique<Fl4Verifier>(bp.cksum, bp.psize);
    const raidz::Children base = reader.children();
    const uint64_t off = blkid * bs, n = std::min<uint64_t>(bp.psize, bs);
    uint64_t best_lost = 0;
    std::vector<std::string> why;
    for (size_t k = 0; k < bp.dvas.size(); k++) {
        const std::string dv = "dva" + std::to_string(k);
        const RaidzMap rm = columns(bp, bp.dvas[k], reader.ashift, reader.dcols, reader.nparity);
        raidz::Children ch = base;
        size_t used = 0;
        if (size && *size >= off) {
            /* every piece at or past min(EOF, psize) in the row's data, padding past psize included */
            const uint64_t eof = std::min<uint64_t>(*size - off, bp.psize);
            const raidz::KnownSectors known =
                raidz::eof_known_sectors(rm, off, std::numeric_limits<uint64_t>::max() / 2, off + eof);
            if (!known.empty()) {
                used = raidz::known_unreadable(rm, base, known);
                ch = raidz::known_zero_children(rm, base, known);
            }
        }
        std::vector<std::pair<uint64_t, uint64_t>> served;
        raidz::RowResult r;
        try {
            r = raidz::read_row_tolerant(rm, ch, uint64_t(1) << reader.ashift, v.get(), &served);
        } catch (const std::exception &e) {
            why.push_back(head(dv + ": " + e.what(), 200));
            continue;
        }
        std::vector<std::tuple<uint64_t, uint64_t, std::string>> gaps, reb;
        uint64_t lost = 0;
        for (const auto &f : r.failures) {
            if (f.off >= n)
                continue;
            const uint64_t e = std::min<uint64_t>(f.off + f.len, n);
            gaps.emplace_back(f.off, e - f.off, f.reason);
            lost += e - f.off;
        }
        for (const auto &l : raidz::rebuilt_labels(r, served)) {
            if (l.off >= n)
                continue;
            const char *vs = verdict_str(l.verdict);
            reb.emplace_back(l.off, std::min<uint64_t>(l.off + l.len, n) - l.off, vs ? vs : "unstated");
        }
        if (!out.served || lost < best_lost) {
            out.served = true;
            best_lost = lost;
            out.data.assign(n, 0);
            std::copy(r.data.begin(), r.data.begin() + long(std::min<uint64_t>(n, r.data.size())), out.data.begin());
            out.gaps = std::move(gaps);
            out.rebuilt = std::move(reb);
            out.padding_pieces = used;
            out.note = head("per_position(" + dv + (used ? ",padding_as_zero=" + std::to_string(used) : "") +
                                "): " + (r.detail ? *r.detail : std::string()),
                            300);
        }
    }
    if (!out.served) {
        std::string j;
        for (const auto &w : why)
            j += (j.empty() ? "" : "; ") + w;
        out.note = ns + "read_row_tolerant raised on every DVA: " + head(j, 300);
    }
    return out;
}

/* highest-txg uberblock over every ring of every placed member ("rb"); first seen on a tie */
std::map<uint64_t, Bytes> uberblocks(const ZfsRoles &z, const std::vector<std::shared_ptr<MemberSource>> &raws) {
    std::map<uint64_t, Bytes> by_txg;
    const uint64_t L = 256 * 1024;
    for (const auto &r : z.roles) {
        const size_t i = r.second;
        const uint64_t base = z.part_offset[i], size = z.part_size[i];
        std::vector<uint64_t> offs{0, L};
        if (size >= 2 * L) {
            offs.push_back(size - 2 * L);
            offs.push_back(size - L);
        }
        for (uint64_t lo : offs) {
            const uint64_t a = lo + 128 * 1024;
            if (a >= size)
                continue;
            const uint64_t n = std::min<uint64_t>(128 * 1024, size - a);
            Bytes ring = short_read(*raws[i], base + a, n);
            const int shift = std::min(std::max(z.ashift, 10), 13);
            const size_t slot = size_t(1) << shift;
            for (size_t s = 0; s < ring.size() / slot; s++) {
                const uint8_t *p = ring.data() + s * slot;
                if (slot < 216 || le64(p) != 0x00bab10cULL)
                    continue;
                by_txg.emplace(le64(p + 16), Bytes(p, p + 216));
            }
        }
    }
    return by_txg;
}

double now_s() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
Json round1(double v) { return Json(double(int64_t(v * 10 + 0.5)) / 10.0); }

} // namespace zfswalk

/* ================================================================ the entry point */

/* elimination check: pass 0 = the walk as called (with the elimination check when a member was placed by
 * elimination); pass 1 = the walk over every placed member with the ElimDittoReader on devidx elim
 * (its evidence into *evidence); pass 2 = the walk without devidx elim, the identity meta from *info2. */
static FileResult walk_impl(const Request &req, int pass, int elim, const mix::Info *info2, Json *evidence);

FileResult zfs_walk_read_file(const Request &req) { return walk_impl(req, 0, -1, nullptr, nullptr); }

Json zfs_walk_elimination_evidence(const Request &req, int elim_dev) {
    Json ev;
    walk_impl(req, 1, elim_dev, nullptr, &ev);
    return ev;
}

static FileResult walk_impl(const Request &req, int pass, int elim, const mix::Info *info2, Json *evidence) {
    using namespace zfswalk;
    const double t0 = now_s();
    static const std::set<std::string> KEYS{"walk",         "column_partial", "ditto_union", "orphans",   "block_map",
                                            "indirect_prefix", "e3b_counters", "block_reader", "e2_raidz", "walk_out",
                                            "dump_blkptrs", "probe",          "probe_out", "configuration",
                                            "elimination_check", "eof_known", "per_position"};
    for (const auto &kv : req.opts)
        if (!KEYS.count(kv.first))
            throw Refusal("arguments", "unknown --opt key for the zfs walk: " + kv.first);
    auto opt = [&](const std::string &k, const std::string &d) {
        auto it = req.opts.find(k);
        return it == req.opts.end() ? d : it->second;
    };
    auto flag = [&](const std::string &k, bool d) {
        const std::string v = opt(k, d ? "1" : "0");
        if (v != "0" && v != "1")
            throw Refusal("arguments", "--opt " + k + "= must be 0 or 1, not " + v);
        return v == "1";
    };
    if (opt("walk", "") != "all_files")
        throw Refusal("arguments", "--opt walk= must be all_files, not " + opt("walk", ""));
    if (req.images.empty())
        throw Refusal("arguments", "the zfs walk needs --images");
    if (req.images.size() != req.mapfiles.size())
        throw Refusal("arguments", "--images and --mapfiles must pair up (use '-' for no mapfile)");
    if (!req.zfs_blocks.empty() || !req.target_path.empty() || req.read_window || req.volume_mode)
        throw Refusal("arguments", "the zfs walk takes no --zfs-blocks / --target-path / --read-window / --volume");
    const bool column_partial = flag("column_partial", false), ditto_union = flag("ditto_union", true),
               orphans = flag("orphans", true), block_map = flag("block_map", false);
    /* --eof-known (opts["eof_known"]): known zeros past EOF in the walk; without it the walk reads as before */
    const bool eof_known = req.opts.count("eof_known") > 0;
    /* --opt per_position=1: per-position read of refused uncompressed L0 data blocks into the primary output;
     * 0 / absent = the read without it, byte for byte */
    const bool per_position = flag("per_position", false);
    const std::string prefix_opt = opt("indirect_prefix", "");
    if (!prefix_opt.empty() && prefix_opt != "lz4")
        throw Refusal("arguments", "--opt indirect_prefix= must be lz4, not " + prefix_opt);
    const bool f1 = req.opts.count("walk_out") || req.opts.count("probe") || req.opts.count("block_reader");
    /* counter convention: walk form 2acb668, parse form af84876 */
    const std::string counters = opt("e3b_counters", f1 ? "af84876" : "2acb668");
    if (counters != "2acb668" && counters != "af84876")
        throw Refusal("arguments", "--opt e3b_counters= must be 2acb668 or af84876, not " + counters);
    const std::string block_reader = opt("block_reader", "raidz");
    /* block_reader=draid selects the dRAID reader (parse form) */
    if (block_reader != "raidz" && block_reader != "raidz_e2" && block_reader != "draid")
        throw Refusal("arguments", "--opt block_reader= must be raidz, raidz_e2 or draid, not " + block_reader);
    if (block_reader == "draid" && req.opts.count("e2_raidz"))
        throw NotImplemented("block_reader=draid with e2_raidz (the base arm's read_row_tolerant over each dRAID row) is not "
                             "implemented in the walk");
    const std::string e2mode = opt("e2_raidz", "tolerant");
    if (e2mode != "tolerant" && e2mode != "base")
        throw Refusal("arguments", "--opt e2_raidz= must be tolerant or base, not " + e2mode);
    bool any_map = false;
    for (const auto &m : req.mapfiles)
        any_map = any_map || (m != "-" && !m.empty());
    if (f1) {
        if (column_partial || block_map || !prefix_opt.empty() || req.opts.count("orphans"))
            throw Refusal("arguments", "column_partial / block_map / indirect_prefix / orphans are walk-form options; "
                                       "the parse form (walk_out / probe / block_reader) has none of them");
        if (req.opts.count("probe") != req.opts.count("probe_out"))
            throw Refusal("arguments", "--opt probe= and --opt probe_out= go together");
        if (!req.opts.count("probe") && !req.opts.count("walk_out"))
            throw Refusal("arguments", "the parse form needs --opt walk_out= (or --opt probe=)");
        if (block_reader == "raidz" && any_map)
            throw Refusal("arguments", "parse form: only --reader raidz without --mapfile (the walk-form reader takes member "
                                       "images only)");
    } else {
        if (req.opts.count("dump_blkptrs") || req.opts.count("probe_out") || req.opts.count("e2_raidz"))
            throw Refusal("arguments", "dump_blkptrs / probe_out / e2_raidz belong to the parse form (walk_out=)");
        if (any_map)
            throw Refusal("arguments", "the walk-form reader takes member images only (no ddrescue mapfile input)");
    }
    const bool e2 = f1 && block_reader == "raidz_e2";
    const bool draid_rd = f1 && block_reader == "draid";
    const std::string walk_out = opt("walk_out", "");

    FileResult fr;
    fr.reader_module = "tsk/raid/zfs_walk.cpp";
    fr.metadata_failures = Json();
    Json &m = fr.stats;
    for (const char *k : {"failures", "n_failure_ranges_raw", "n_recovered_ranges", "recovered_bytes",
                          "evidence_file_size", "read_window", "length_source"})
        m[k] = Json();
    Json inputs = Json::array();
    for (const auto &i : req.images)
        inputs.push_back(i);
    m["inputs"] = inputs;
    if (f1) {
        m["reader"] = block_reader;
        Json mf = Json::array();
        if (any_map || e2 || draid_rd) /* parse form: the mapfiles given, or [] (dRAID runs pass --mapfile -) */
            for (const auto &x : req.mapfiles)
                mf.push_back(x);
        m["mapfiles"] = mf;
    }
    Json imports = Json::object();
    imports["walk"] = "tsk/raid/zfs_walk.cpp";
    imports["raidz"] = "tsk/raid/raidz.cpp";
    if (draid_rd)
        imports["draid"] = "tsk/raid/draid.cpp";
    m["imports"] = imports;
    if (!f1) {
        m["ditto_union"] = ditto_union;
        m["orphans"] = orphans;
    }

    ZfsRoles z;
    try {
        z = zfs_tolerant_roles(req.images, mix::requested_configuration(req));
    } catch (const mix::MemberSetError &) {
        /* member-set refusal: meta only (the identity keys), no rows */
        if (f1 && !walk_out.empty())
            write_file(walk_out, "");
        throw;
    } catch (const Refusal &e) {
        if (f1) {
            if (!walk_out.empty())
                write_file(walk_out, "");
            throw Refusal("vdev_label_roles_or_geometry", head(e.what(), 600));
        }
        throw;
    }
    /* elimination check (the walk form only): a member placed by elimination is a guess.
     * Pass 1 walks with it and checks every block it carries data for against the blkptr's fletcher4;
     * only "verified" keeps pass 1's output. Otherwise it is read as ABSENT: pass 2 walks without it.
     * --opt elimination_check=off keeps the unchecked behaviour. Without an elimination nothing changes. */
    const std::string elim_opt = opt("elimination_check", "on");
    if (elim_opt != "on" && elim_opt != "off")
        throw Refusal("arguments", "--opt elimination_check= must be on or off, not " + elim_opt);
    if (pass == 0 && !f1 && !z.info.placed_by_elimination.empty()) {
        const int64_t slot = z.info.placed_by_elimination[0].first;
        const int input = z.info.placed_by_elimination[0].second;
        if (elim_opt == "off") {
            mix::elimination_check_not_run(z.info, slot, input, "--opt elimination_check=off");
        } else {
            Json ev;
            FileResult p1 = walk_impl(req, 1, int(slot), nullptr, &ev);
            mix::Info info = z.info;
            if (mix::apply_elimination_check(info, slot, input, ev)) {
                info.write(p1.stats);
                return p1;
            }
            FileResult p2 = walk_impl(req, 2, int(slot), &info, nullptr);
            Json s1 = Json::object();
            for (const char *k : {"walk_reached", "n_named_files", "n_orphan_files", "route_totals", "blob_bytes"})
                s1[k] = p1.stats.has(k) ? p1.stats.at(k) : Json();
            p2.stats["elimination_pass1"] = s1;
            return p2;
        }
    }
    if (pass == 2)
        z.roles.erase(elim);
    m["refused"] = false;
    m["geometry"] = z.geometry;
    Json rj = Json::object();
    for (const auto &r : z.roles)
        rj[std::to_string(r.first)] = req.images[r.second];
    m["roles"] = rj;
    m["provenance"] = z.provenance;
    (info2 ? *info2 : z.info).write(m); /* member-set identity meta keys (refused false) */

    std::vector<std::shared_ptr<MemberSource>> raws;
    for (const auto &i : req.images)
        raws.push_back(std::make_shared<MemberSource>(i));
    std::map<int, Member> handles;
    for (const auto &r : z.roles)
        handles[r.first] = Member{raws[r.second], z.part_offset[r.second]};
    const int survivor = z.roles.begin()->first;
    std::unique_ptr<Reader> reader;
    DittoReader *dr = nullptr;
    ElimDittoReader *er = nullptr; /* elimination check, pass 1 */
    MirrorReader *mr = nullptr;
    const bool mirror = !draid_rd && z.type == "mirror";
    /* a refusal while building the block reader: the parse reader's build_reader raised (refusal, empty walk_out) */
    auto build_refusal = [&](const std::string &what) {
        if (f1 && !walk_out.empty())
            write_file(walk_out, "");
        return Refusal(f1 ? "vdev_label_roles_or_geometry" : "vdev_label_roles", head(what, 600));
    };
    if (mirror && (e2 || !f1))
        throw NotImplemented(std::string("a ZFS mirror top-level vdev is read by MirrorReader in the E4Z parse form "
                                         "(block_reader=raidz) only; ") +
                             (e2 ? "block_reader=raidz_e2 (RAID-Z rows)" : "the walk form (RAID-Z columns)") +
                             " has no mirror path");
    if (!draid_rd && !mirror && !z.has_nparity)
        /* the RAID-Z readers need nparity: a pool without it is refused */
        throw build_refusal("KeyError: 'nparity'");
    if (draid_rd) {
        /* dRAID reader setup: the geometry off every placed member's
         * own label (all must agree), DraidConfig, its verified permutation table, the children */
        std::unique_ptr<draid::DraidConfig> cfg;
        std::shared_ptr<const draid::Perms> perms;
        std::vector<int> no_label; /* placed members with no readable label */
        try {
            std::set<std::vector<int64_t>> geos;
            for (const auto &r : z.roles) {
                auto it = z.draid_label.find(r.second);
                if (it == z.draid_label.end()) {
                    auto er = z.draid_label_error.find(r.second);
                    if (er != z.draid_label_error.end())
                        throw std::runtime_error(er->second);
                    /* no readable label (placed by elimination): no geometry of its own -- it was
                     * the TypeError; the geometry is the agreeing geometry of the members whose labels read */
                    no_label.push_back(r.first);
                    continue;
                }
                geos.insert(it->second);
            }
            if (geos.empty()) /* unreachable (the roles need an anchor label); the pre-fix failure, by name */
                throw std::runtime_error("TypeError: 'NoneType' object is not subscriptable");
            if (geos.size() != 1) {
                std::string g = "{";
                for (const auto &t : geos) {
                    g += (g.size() > 1 ? ", (" : "(");
                    for (size_t k = 0; k < t.size(); k++)
                        g += (k ? ", " : "") + std::to_string(t[k]);
                    g += ")";
                }
                throw std::runtime_error("RuntimeError: survivors disagree on dRAID geometry: " + g + "}");
            }
            const std::vector<int64_t> g = *geos.begin();
            try {
                cfg.reset(new draid::DraidConfig(int(g[0]), int(g[1]), int(g[2]), int(g[3]), int(g[4]), int(g[5])));
                perms = std::make_shared<const draid::Perms>(cfg->perms()); /* throws unless the table verifies */
            } catch (const RAIDZError &e) {
                throw std::runtime_error(std::string("RAIDZError: ") + e.what());
            }
        } catch (const Refusal &) {
            throw;
        } catch (const std::exception &e) {
            throw build_refusal(e.what());
        }
        auto members = open_members(req.images, req.mapfiles);
        raidz::Children ch;
        for (const auto &r : z.roles) {
            const size_t img = r.second;
            const bool mapped = req.mapfiles[img] != "-" && !req.mapfiles[img].empty();
            /* RelativeStream(fh, base + 4 MiB, e.size - 4 MiB); with a mapfile _Off(flaky, base + 4 MiB) */
            const uint64_t ps = z.part_size[img];
            const uint64_t wsize = mapped ? draid::PyFlakySource::TO_END
                                          : (ps > VDEV_LABEL_START_SIZE ? ps - VDEV_LABEL_START_SIZE : 0);
            ch[r.first] =
                std::make_shared<draid::PyFlakySource>(members[img], z.part_offset[img] + VDEV_LABEL_START_SIZE, wsize);
        }
        Json dj = Json::object();
        dj["children"] = cfg->children;
        dj["nparity"] = cfg->nparity;
        dj["ndata"] = cfg->ndata;
        dj["nspares"] = cfg->nspares;
        dj["ngroups"] = cfg->ngroups;
        m["draid"] = dj;
        if (!no_label.empty()) { /* label fallback (only then: absent on every other path) */
            std::string with, without;
            for (const auto &r : z.roles)
                if (std::find(no_label.begin(), no_label.end(), r.first) == no_label.end())
                    with += (with.empty() ? "" : ", ") + std::to_string(r.first);
            for (int d : no_label)
                without += (without.empty() ? "" : ", ") + std::to_string(d);
            m["draid_geometry_source"] = "the agreeing labels of devidx [" + with + "]; devidx [" + without +
                                         "] carried no readable label (placed by elimination), so its geometry is "
                                         "theirs";
        }
        reader.reset(new DraidReader(survivor, handles, cfg->ashift, *cfg, ch, perms));
    } else if (mirror) {
        mr = new MirrorReader(survivor, handles, z.ashift, z.dcols);
        reader.reset(mr);
    } else if (e2) {
        auto members = open_members(req.images, req.mapfiles);
        raidz::Children ch;
        for (const auto &r : z.roles) {
            const uint64_t b = z.part_offset[r.second] + VDEV_LABEL_START_SIZE;
            const uint64_t isz = members[r.second]->size();
            ch[r.first] = std::make_shared<OffsetSource>(members[r.second], b, isz > b ? isz - b : 0);
        }
        reader.reset(new E2Reader(survivor, handles, z.ashift, z.dcols, z.nparity, ch, e2mode == "base"));
    } else {
        if (pass == 1) {
            er = new ElimDittoReader(survivor, handles, z.ashift, z.dcols, z.nparity, ditto_union, counters == "af84876",
                                     elim);
            dr = er;
        } else {
            dr = new DittoReader(survivor, handles, z.ashift, z.dcols, z.nparity, ditto_union, counters == "af84876");
        }
        reader.reset(dr);
    }
    if (mirror) {
        m["block_reader"] = "MirrorReader: one verified mirror copy per block";
        m["mirror_module"] = "tsk/raid/zfs_walk.cpp (MirrorReader: "
                             "per-block mirror read)";
    } else if (f1 && !e2 && !draid_rd) {
        m["block_reader"] = ditto_union ? "DittoReader (ZFS survivor reader): per-copy read, then ditto union"
                                        : "CachingReader (ZFS survivor reader): per-copy read, no union";
        m["read_row_ditto_present"] = true;
    }
    /* known zeros past EOF: RAID-Z survivor reads only (not the mirror, dRAID or raidz_e2 readers, not the
     * elimination check's pass 1) */
    const bool survpad = eof_known && !mirror && !e2 && !draid_rd && pass != 1;
    if (eof_known)
        m["eof_known"] = survpad;
    /* per-position: RAID-Z survivor reads only (as survpad) */
    const bool perpos = per_position && !mirror && !e2 && !draid_rd && pass != 1;
    if (per_position)
        m["per_position"] = perpos;
    Json pp_tot = Json::object();
    auto pp_count = [&](const PerPosResult &pp) {
        inc(pp_tot, "blocks");
        uint64_t g = 0, rb = 0;
        for (const auto &x : pp.gaps)
            g += std::get<1>(x);
        for (const auto &x : pp.rebuilt)
            rb += std::get<1>(x);
        inc(pp_tot, "data_bytes", int64_t(pp.data.size() - g));
        inc(pp_tot, "gap_bytes", int64_t(g));
        inc(pp_tot, "rebuilt_bytes", int64_t(rb));
        inc(pp_tot, "padding_pieces_as_zero", int64_t(pp.padding_pieces));
        if (g == 0)
            inc(pp_tot, "blocks_without_gap");
    };
    PrefixCtx px;
    px.on = !prefix_opt.empty();
    PrefixCtx *pxp = px.on ? &px : nullptr;
    auto finish_reader_meta = [&]() {
        if (er && evidence)
            *evidence = er->evidence();
        if (dr) {
            m["metadata_cache_hits"] = dr->cache_hits;
            m["union_rescues"] = dr->union_rescues;
            m["union_failed"] = dr->union_failed;
            if (!f1 && !dr->fold()) {
                m["union_checksum_rejected"] = dr->union_checksum_rejected;
                m["union_decompress_failed"] = dr->union_decompress_failed;
            }
            m["first_union_rescue"] = dr->first_rescue;
        }
        if (mr) { /* mirror reader: the DittoReader counters do not apply (null) */
            m["union_rescues"] = Json();
            m["union_failed"] = Json();
            m["first_union_rescue"] = Json();
            m["metadata_cache_hits"] = Json();
            Json sb = Json::object();
            for (const auto &kv : mr->served_by_child)
                sb[std::to_string(kv.first)] = kv.second;
            m["mirror_served_by_child"] = sb;
            m["mirror_rejected_copies"] = mr->rejected_copies;
        }
    };

    /* ---- the probe (scorer side; parse form) */
    if (f1 && req.opts.count("probe")) {
        const Json todo = Json::parse_file(opt("probe", ""));
        Json res = Json::object();
        for (const auto &kv : todo.members()) {
            Json ok = Json::array(), bad = Json::array();
            for (const auto &b : kv.second.items()) {
                const std::string hx = b[3].as_string();
                Bytes raw;
                for (size_t i = 0; i + 1 < hx.size(); i += 2)
                    raw.push_back(uint8_t(std::stoi(hx.substr(i, 2), nullptr, 16)));
                ReadResult r = reader->read(parse_bp(raw.data(), raw.size()));
                (r.ok ? ok : bad).push_back(b[0]);
            }
            Json e = Json::object();
            e["verified"] = ok;
            e["unverified"] = bad;
            res[kv.first] = e;
        }
        write_file(opt("probe_out", ""), res.dump());
        m["probe_elapsed_s"] = round1(now_s() - t0);
        if (mr)
            finish_reader_meta(); /* the mirror reader adds its counters to the probe meta too */
        /* keys every parse-form meta carries; the probe does not walk (null) */
        for (const char *k : {"walk_reached", "stop_reason", "n_files", "n_directory_problems", "directory_problems",
                              "route_totals", "blob_bytes"})
            if (!m.has(k))
                m[k] = Json();
        return fr;
    }

    /* ---- uberblock */
    auto by_txg = uberblocks(z, raws);
    Json txgs = Json::array();
    {
        std::vector<uint64_t> t;
        for (const auto &kv : by_txg)
            t.push_back(kv.first);
        for (size_t i = (f1 && t.size() > 8) ? t.size() - 8 : 0; i < t.size(); i++)
            txgs.push_back(t[i]);
    }
    m["uberblock_txgs"] = txgs;
    auto nulls = [&](std::initializer_list<const char *> ks) {
        for (const char *k : ks)
            if (!m.has(k))
                m[k] = Json();
    };
    /* label fallback (the parse form): a label-probed partition is kept only if the
     * walk's own blocks verify as well; otherwise the label refusal stands, with what the probe found */
    auto probe_refusal = [&](const std::string &reached, const std::string &why) {
        std::string l = "[";
        for (size_t k = 0; k < req.images.size(); k++)
            l += (k ? ", '" : "'") + req.images[k] + "'";
        if (!walk_out.empty())
            write_file(walk_out, "");
        return Refusal("vdev_label_roles_or_geometry",
                       head("ValueError: no member of " + l + "] has a readable GPT; the vdev-label probe placed the "
                            "partitions but the walk's blocks did not verify (" + reached + ": " + why + ")",
                            600));
    };
    const bool probed = f1 && z.partition_fallback == "label_probe";
    if (by_txg.empty() && probed)
        throw probe_refusal("no_uberblock", "no valid uberblock on any member");
    if (by_txg.empty()) {
        m["walk_reached"] = "no_uberblock";
        m["stop_reason"] = f1 ? "no valid uberblock on any member" : "no valid uberblock on any survivor";
        if (f1) {
            write_file(walk_out, "");
            m["n_files"] = 0;
            nulls({"n_directory_problems", "directory_problems", "route_totals", "blob_bytes", "txg"});
        } else {
            m["files"] = Json::array();
            nulls({"txg", "route_totals", "n_named_files", "n_orphan_files"});
        }
        finish_reader_meta();
        m["elapsed_s"] = round1(now_s() - t0);
        return fr;
    }
    const uint64_t txg = by_txg.rbegin()->first;
    m["txg"] = txg;
    FsOpen fo = open_filesystem_h(by_txg.rbegin()->second, *reader);
    Bytes &blob = fr.pr.data;

    if (f1) {
        /* ================= the parse form */
        if ((!fo.fs_meta || !fo.root) && probed)
            throw probe_refusal("pool_metadata", fo.why);
        if (!fo.fs_meta || !fo.root) {
            m["walk_reached"] = "pool_metadata";
            m["stop_reason"] = fo.why;
            write_file(walk_out, "");
            m["n_files"] = 0;
            nulls({"n_directory_problems", "directory_problems", "route_totals", "blob_bytes"});
            finish_reader_meta();
            m["elapsed_s"] = round1(now_s() - t0);
            return fr;
        }
        auto ef = enumerate_files(*fo.fs_meta, *fo.root, *reader, 64);
        m["walk_reached"] = "files";
        m["stop_reason"] = "";
        m["n_directory_problems"] = uint64_t(ef.second.size());
        Json dp = Json::array();
        for (size_t i = 0; i < ef.second.size() && i < 2000; i++)
            dp.push_back(ef.second[i]);
        m["directory_problems"] = dp;
        const bool dump = req.opts.count("dump_blkptrs");
        Json dumpj = Json::object();
        Json totals = Json::object();
        std::string lines;
        uint64_t pos = 0;
        for (const auto &f : ef.first) {
            const uint64_t nb = f.dn.maxblkid + 1, bs = f.dn.datablksz, span = nb * bs;
            auto sz = file_size_from_bonus(f.dn);
            uint64_t size = sz.first ? *sz.first : span;
            size = nb > 0 ? std::min(size, span) : 0;
            Bytes buf(size_t(span), 0);
            std::vector<std::tuple<uint64_t, uint64_t, std::string>> fails;
            Json routes = Json::object();
            Json bps = Json::array();
            Json pp_reb = Json::array(); /* rebuilt ranges (blob offset, length, verdict) */
            iter_l0_blkptrs(
                f.dn, *reader,
                [&](uint64_t blkid, const std::optional<BP> &bp, const std::string &reason) {
                    if (blkid >= nb)
                        return; /* (stop; never reached: descend bounds by n) */
                    if (!bp) {
                        fails.emplace_back(blkid * bs, bs, "address: " + head(reason, 160));
                        inc(routes, "address_unreadable");
                        return;
                    }
                    if (bp->is_hole() && !bp->embedded) {
                        inc(routes, "hole");
                        return;
                    }
                    if (dump) {
                        Json e = Json::array();
                        e.push_back(blkid);
                        e.push_back(bs);
                        e.push_back(bp->lsize);
                        e.push_back(to_hex(bp->raw.data(), 128));
                        bps.push_back(e);
                    }
                    ReadResult r = reader->read(*bp);
                    if (!r.ok && survpad) {
                        EofPadResult ep = eof_padding_read(*reader, *bp, blkid, bs, sz.first);
                        if (ep.served) {
                            inc(routes, "eof_known_zero");
                            const size_t n = size_t(std::min<uint64_t>(ep.data.size(), bs));
                            std::copy(ep.data.begin(), ep.data.begin() + long(n), buf.begin() + long(blkid * bs));
                            return;
                        }
                        if (!ep.note.empty())
                            r.reason += " [" + ep.note + "]";
                    }
                    if (!r.ok && perpos) {
                        PerPosResult pp = per_position_read(*reader, *bp, blkid, bs, sz.first);
                        if (pp.served) {
                            inc(routes, "per_position");
                            pp_count(pp);
                            const size_t n = size_t(std::min<uint64_t>(pp.data.size(), bs));
                            std::copy(pp.data.begin(), pp.data.begin() + long(n), buf.begin() + long(blkid * bs));
                            for (const auto &g : pp.gaps)
                                fails.emplace_back(blkid * bs + std::get<0>(g), std::get<1>(g),
                                                   "data: per_position: " + head(std::get<2>(g), 200));
                            for (const auto &x : pp.rebuilt) {
                                const uint64_t a = blkid * bs + std::get<0>(x);
                                if (a >= size)
                                    continue;
                                Json e = Json::array();
                                e.push_back(pos + a);
                                e.push_back(std::min<uint64_t>(a + std::get<1>(x), size) - a);
                                e.push_back(std::get<2>(x));
                                pp_reb.push_back(e);
                            }
                            return;
                        }
                        r.reason += " [" + pp.note + "]";
                    }
                    if (!r.ok) {
                        fails.emplace_back(blkid * bs, bs, "data: " + head(r.reason, 160));
                        inc(routes, "unrecovered");
                        return;
                    }
                    std::string key;
                    if (bp->embedded)
                        key = "embedded";
                    else {
                        key = r.read_via.substr(0, r.read_via.find('('));
                        if (key.empty())
                            key = "unknown";
                    }
                    inc(routes, key);
                    const size_t n = size_t(std::min<uint64_t>(r.data.size(), bs));
                    std::copy(r.data.begin(), r.data.begin() + long(n), buf.begin() + long(blkid * bs));
                },
                nullptr);
            buf.resize(size_t(size));
            const auto dig = raidz::sha256(buf.data(), buf.size());
            blob.insert(blob.end(), buf.begin(), buf.end());
            Json gaps = Json::array();
            Json gap_reasons = Json::array(); /* the reason of each gap, in the order of `gaps` */
            for (const auto &x : fails) {
                const uint64_t a2 = std::get<0>(x), b2 = std::min(std::get<0>(x) + std::get<1>(x), size);
                if (b2 > a2) {
                    Json g = Json::array();
                    g.push_back(pos + a2);
                    g.push_back(b2 - a2);
                    gaps.push_back(g);
                    gap_reasons.push_back(head(std::get<2>(x), 240));
                }
            }
            Json rec = Json::object();
            rec["p"] = f.path;
            rec["s"] = size;
            rec["ss"] = sz.second;
            rec["h"] = to_hex(dig.data(), dig.size());
            Json seg = Json::array();
            seg.push_back(0);
            seg.push_back(pos);
            seg.push_back(size);
            Json segs = Json::array();
            segs.push_back(seg);
            rec["segs"] = segs;
            rec["gaps"] = gaps;
            if (perpos) {
                rec["gap_reasons"] = gap_reasons;
                rec["rebuilt"] = pp_reb;
            }
            rec["bs"] = bs;
            rec["nl0"] = nb;
            rec["routes"] = routes;
            Json fra = Json::array();
            for (size_t k = 0; k < fails.size() && k < 2; k++)
                fra.push_back(std::get<2>(fails[k]));
            rec["fail_reasons"] = fra;
            lines += compact(rec) + "\n";
            for (const auto &kv : routes.members())
                inc(totals, kv.first, kv.second.as_int());
            if (dump)
                dumpj[f.path] = bps;
            pos += size;
        }
        write_file(walk_out, lines);
        if (dump)
            write_file(opt("dump_blkptrs", ""), dumpj.dump());
        m["n_files"] = uint64_t(ef.first.size());
        m["route_totals"] = totals;
        m["blob_bytes"] = pos;
        if (perpos)
            m["per_position_totals"] = pp_tot;
        finish_reader_meta();
        m["elapsed_s"] = round1(now_s() - t0);
        return fr;
    }

    /* ================= the walk form (incl. the LZ4-prefix leg) */
    m["head_dsobj"] = fo.head ? Json(*fo.head) : Json();
    std::vector<NamedFile> named;
    std::vector<std::string> problems;
    if (fo.fs_meta && fo.root) {
        auto ef = enumerate_files(*fo.fs_meta, *fo.root, *reader, 32);
        named = std::move(ef.first);
        problems = std::move(ef.second);
        m["walk_reached"] = "files";
        m["stop_reason"] = "";
    } else {
        m["walk_reached"] = "pool_metadata";
        m["stop_reason"] = fo.why;
    }
    Json dp = Json::array();
    for (size_t i = 0; i < problems.size() && i < 2000; i++)
        dp.push_back(problems[i]);
    m["directory_problems"] = dp;
    m["n_directory_problems"] = uint64_t(problems.size());
    m["n_named_files"] = uint64_t(named.size());
    std::vector<std::pair<std::optional<uint64_t>, std::vector<std::pair<uint64_t, Dnode>>>> orphan_sets;
    if (orphans) {
        if (fo.fs_meta) {
            std::set<uint64_t> skip;
            for (const auto &f : named)
                skip.insert(f.obj);
            auto sp = scan_plain_files(*fo.fs_meta, *reader, skip, pxp);
            orphan_sets.emplace_back(fo.head, std::move(sp.first));
            m["orphan_route"] = "dataset dnode array (named walk reached the objset)";
            m["orphan_dnode_blocks_unreadable"] = sp.second;
        } else if (fo.mos) {
            auto ds = scan_mos_datasets(*fo.mos, *reader, pxp);
            m["orphan_route"] = "MOS dnode scan: " + std::to_string(ds.size()) + " ZPL objsets via DSL datasets (bonustype 16)";
            uint64_t bad = 0;
            for (const auto &d : ds) {
                auto sp = scan_plain_files(d.second, *reader, {}, pxp);
                bad += sp.second;
                orphan_sets.emplace_back(d.first, std::move(sp.first));
            }
            m["orphan_dnode_blocks_unreadable"] = bad;
        } else {
            m["orphan_route"] = "none: the MOS itself is unreadable";
        }
    }
    uint64_t n_orph = 0;
    for (const auto &s : orphan_sets)
        n_orph += s.second.size();
    m["n_orphan_files"] = n_orph;
    if (m.at("walk_reached").as_string() != "files" && n_orph)
        m["walk_reached"] = "files_by_dnode_scan";

    Json files = Json::array();
    Json totals = Json::object();
    uint64_t pos = 0;
    auto read_file = [&](const std::string &path, uint64_t objnum, const Dnode &fdn, const std::optional<uint64_t> &dsobj,
                         bool orphan) {
        const uint64_t nb = fdn.maxblkid + 1, bs = fdn.datablksz;
        Json rec = Json::object();
        rec["path"] = path;
        rec["object"] = objnum;
        rec["dsobj"] = dsobj ? Json(*dsobj) : Json();
        rec["orphan"] = orphan;
        rec["datablksz"] = bs;
        rec["n_l0"] = nb;
        rec["nlevels"] = fdn.nlevels;
        rec["blob_offset"] = pos;
        Json failed = Json::array(), routes = Json::object(), bmap = Json::array(), cpart = Json::array();
        bool have_cp = false;
        Json eof_ns = Json::array();
        std::optional<uint64_t> fsize;
        if (survpad || perpos) {
            auto fs = file_size_from_bonus(fdn);
            fsize = fs.first;
            rec["size_source"] = fs.second;
        }
        /* per-position gaps (file offset, length, reason), rebuilt ranges (file offset, length, verdict), notes */
        Json pp_gaps = Json::array(), pp_reb = Json::array(), pp_ns = Json::array();
        blob.resize(size_t(pos + nb * bs), 0);
        iter_l0_blkptrs(
            fdn, *reader,
            [&](uint64_t blkid, const std::optional<BP> &bp, const std::string &reason) {
                if (blkid >= nb)
                    return;
                auto fail = [&](const std::string &why) {
                    Json f = Json::array();
                    f.push_back(blkid);
                    f.push_back(why);
                    failed.push_back(f);
                };
                if (!bp) {
                    fail("address: " + head(reason, 240));
                    inc(routes, "address_unreadable");
                    return;
                }
                if (bp->is_hole() && !bp->embedded) {
                    inc(routes, "hole");
                    return;
                }
                if (block_map && !bp->embedded && !bp->dvas.empty()) {
                    RaidzMap rm = columns(*bp, bp->dvas[0], z.ashift, z.dcols, z.nparity);
                    Json e = Json::array(), dd = Json::array(), pd = Json::array(), cs = Json::array();
                    for (const auto &c : rm.data_columns()) {
                        dd.push_back(c.devidx);
                        cs.push_back(c.size);
                    }
                    for (const auto &c : rm.parity_columns())
                        pd.push_back(c.devidx);
                    e.push_back(blkid);
                    e.push_back(bp->lsize);
                    e.push_back(bp->psize);
                    e.push_back(dd);
                    e.push_back(pd);
                    e.push_back(uint64_t(bp->dvas.size()));
                    e.push_back(cs);
                    e.push_back(compress_name(bp->compress));
                    bmap.push_back(e);
                }
                ReadResult res = reader->read(*bp);
                if (!res.ok && survpad) {
                    EofPadResult ep = eof_padding_read(*reader, *bp, blkid, bs, fsize);
                    if (ep.served) {
                        inc(routes, "eof_known_zero");
                        const size_t n = size_t(std::min<uint64_t>(ep.data.size(), bs));
                        std::copy(ep.data.begin(), ep.data.begin() + long(n), blob.begin() + long(pos + blkid * bs));
                        return;
                    }
                    if (!ep.note.empty()) {
                        Json e = Json::array();
                        e.push_back(blkid);
                        e.push_back(ep.note);
                        eof_ns.push_back(e);
                    }
                }
                if (!res.ok && perpos) {
                    PerPosResult pp = per_position_read(*reader, *bp, blkid, bs, fsize);
                    if (pp.served) {
                        inc(routes, "per_position");
                        pp_count(pp);
                        const size_t n = size_t(std::min<uint64_t>(pp.data.size(), bs));
                        std::copy(pp.data.begin(), pp.data.begin() + long(n), blob.begin() + long(pos + blkid * bs));
                        for (const auto &g : pp.gaps) {
                            Json e = Json::array();
                            e.push_back(blkid * bs + std::get<0>(g));
                            e.push_back(std::get<1>(g));
                            e.push_back("data: per_position: " + head(std::get<2>(g), 240));
                            pp_gaps.push_back(e);
                        }
                        for (const auto &x : pp.rebuilt) {
                            Json e = Json::array();
                            e.push_back(blkid * bs + std::get<0>(x));
                            e.push_back(std::get<1>(x));
                            e.push_back(std::get<2>(x));
                            pp_reb.push_back(e);
                        }
                        return;
                    }
                    Json e = Json::array();
                    e.push_back(blkid);
                    e.push_back(pp.note);
                    pp_ns.push_back(e);
                }
                if (!res.ok) {
                    fail("data: " + head(res.reason, 240));
                    inc(routes, "unrecovered");
                    if (column_partial && !bp->embedded && !bp->dvas.empty() && bp->psize == bp->lsize &&
                        bp->compress == ZIO_COMPRESS_OFF && bp->dvas.size() == 1) {
                        RaidzMap rm = columns(*bp, bp->dvas[0], z.ashift, z.dcols, z.nparity);
                        uint64_t off = 0, held_b = 0;
                        Json missing = Json::array();
                        for (const auto &c : rm.data_columns()) {
                            const uint64_t a = off, b = std::min({off + c.size, bp->lsize, bs});
                            if (a < b) {
                                if (reader->allowed.count(c.devidx)) {
                                    Bytes raw = reader->read_column(c);
                                    if (raw.size() > b - a)
                                        raw.resize(size_t(b - a));
                                    std::copy(raw.begin(), raw.end(), blob.begin() + long(pos + blkid * bs + a));
                                    held_b += b - a;
                                } else {
                                    Json ab = Json::array();
                                    ab.push_back(a);
                                    ab.push_back(b);
                                    missing.push_back(ab);
                                }
                            }
                            off += c.size;
                        }
                        Json e = Json::array();
                        e.push_back(blkid);
                        e.push_back(held_b);
                        e.push_back(missing);
                        cpart.push_back(e);
                        have_cp = true;
                        inc(routes, "column_partial_unverified");
                    }
                    return;
                }
                std::string r = bp->embedded ? "embedded" : route_e3b(res.read_via);
                if (!bp->embedded && !(res.checksum_ok && *res.checksum_ok))
                    r += "_checksum_not_verified";
                inc(routes, r);
                const size_t n = size_t(std::min<uint64_t>(res.data.size(), bs));
                std::copy(res.data.begin(), res.data.begin() + long(n), blob.begin() + long(pos + blkid * bs));
            },
            pxp);
        rec["failed"] = failed;
        rec["routes"] = routes;
        if (eof_ns.size())
            rec["eof_known_zero_not_served"] = eof_ns;
        if (perpos) {
            /* the file size from the dnode bonus (null if unparsed), so the output reads without the scorer */
            rec["size"] = fsize ? Json(*fsize) : Json();
            rec["gaps"] = pp_gaps;
            rec["rebuilt"] = pp_reb;
            if (pp_ns.size())
                rec["per_position_not_served"] = pp_ns;
        }
        if (block_map)
            rec["block_map"] = bmap;
        if (have_cp)
            rec["column_partial"] = cpart;
        for (const auto &kv : routes.members())
            inc(totals, kv.first, kv.second.as_int());
        files.push_back(rec);
        pos += nb * bs;
    };
    for (const auto &f : named)
        read_file(f.path, f.obj, f.dn, fo.head, false);
    for (const auto &s : orphan_sets)
        for (const auto &o : s.second)
            read_file("<orphan>/ds" + (s.first ? std::to_string(*s.first) : std::string("None")) + "/obj" +
                          std::to_string(o.first),
                      o.first, o.second, s.first, true);
    blob.resize(size_t(pos));
    m["files"] = files;
    m["route_totals"] = totals;
    m["blob_bytes"] = pos;
    if (perpos)
        m["per_position_totals"] = pp_tot;
    finish_reader_meta();
    m["elapsed_s"] = round1(now_s() - t0);
    if (px.on) {
        m["prefix_log"] = px.log;
        m["reader_variant"] =
            "file-tree reader + LZ4-prefix decode of unreadable data-tree indirect blocks";
    }
    return fr;
}

} // namespace tsk_raid
