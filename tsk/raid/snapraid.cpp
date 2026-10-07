/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * snapraid backend: the C++ port of dissect.snapraid (the extension's parity-past-limit reader) as
 * the evaluation harness's SnapRAID readers drive it (partial file reads, past-limit reads, and the
 * content-file parse).
 *
 * A SnapRAID set is not a block RAID: every data disk is an ordinary ext4 file system holding whole
 * files; the parity is a plain file (snapraid.parity) on the parity disk's own ext4; the content
 * file (.snapraid.content) sits at the ext4 root of some data disks. This backend, like the shim:
 *
 *   1. opens every --images member READ-ONLY as a MemberSource (with its --mapfiles entry) and its
 *      ext4 with TSK's ext2fs code (through source_as_img: metadata strict);
 *   2. probes each member's ext4 root for the content file and the parity file -- both names are
 *      outside knowledge from snapraid.conf, declared (--opt content_name / parity_name, defaults
 *      ".snapraid.content" / "snapraid.parity", the only names probed);
 *   3. takes the content file from the first member that carries one (all copies must be
 *      byte-identical), or from --opt content_from=<image> (the oracle_content arm: an image
 *      OUTSIDE the survivor set, read only for that file); none -> Refusal "content_file_absent"
 *      with the shim's own words (the shim's exit 3);
 *   4. maps data-disk names to members by the content file's per-disk filesystem UUID against each
 *      member's own ext4 superblock UUID; the parity member is the first member whose ext4 root
 *      holds the parity file;
 *   5. runs recover_file_partial (snapraid_array.hpp) for the target file (file mode) or for every
 *      file the content file names (volume mode).
 *
 * File data is read through the file's TSK attribute runs with MemberSource::read_partial (random
 * access: the parity file is hundreds of MB and is read one block at a time, which
 * fsread.hpp read_file_runs -- a whole-file prefix read -- cannot do). A data range that is a Gap
 * makes that block read FAIL with the Gap's reason (the analogue of an OSError in DiskSource /
 * ParityFile), so the block falls through to parity reconstruction, exactly as an unreadable block
 * does in the Python. A file-system open or directory/inode read that hits a Gap fails (strict
 * metadata) and is listed in metadata_failures.
 *
 * Request:
 *   --images I... [--mapfiles M...]      the survivor member images (a lost member is not passed)
 *   --target-path "<disk>:<path>"        file mode: the content file's disk name and path
 *                                        ("<path>" alone if exactly one disk has that path)
 *   --past-limit                         parity rebuild past the single-parity limit; without
 *                                        it a position with a second unknown fails as a whole block
 *   --opt image_indices=0,1,3            the corpus index of each image (meta only; default 0..n-1)
 *   --opt content_from=<image>           oracle_content arm (see 3.)
 *   --opt reader=9d3f933                 the legacy control reader, word for word (no --past-limit)
 *   --opt content_name=, parity_name=    the declared outside knowledge (see 2.)
 *   --opt parity_absent_path=<p>         the path the shim passes as parity image when no member
 *                                        holds the parity file; the Python's failure reason is the
 *                                        OSError of opening it ("[Errno 2] No such file or
 *                                        directory: '<p>'"), reproduced so reasons compare equal.
 *                                        Default: the harness SnapRAID readers' constant.
 *   --opt files=all|missing              volume mode: every file the content file names, or
 *                                        only the files of data disks not among the members (the
 *                                        harness parse reader's blob)
 *   --opt no_content=own_files           volume mode: no member carries a content file and
 *                                        none is given -> every regular file of every surviving data disk
 *                                        read directly off its own ext4 (own_files* meta keys), instead of
 *                                        the content_file_absent refusal; a set with a content file is
 *                                        read exactly as without the option
 *   --opt probe_only=1                   volume mode: only the set-level probe meta (no recovery;
 *                                        no refusal when no member carries a content file), so a
 *                                        refused set's meta also comes from this reader
 *
 * --past-limit rebuilds per sector (granule 512, dissect.snapraid recover_block_ranges; --opt sector_rebuild=0
 * is the whole-block reader), and a content-file copy (or root listing) that does not read is
 * recorded in snapraid_content_read_errors and metadata_failures instead of aborting the call: the
 * first member whose copy reads is used (as the harness Dissect adapter's member probe does).
 */
#include "backend.hpp"
#include "fsread.hpp"
#include "member.hpp"
#include "raidstreams.hpp"
#include "snapraid_array.hpp"
#include "snapraid_content.hpp"
#include "mix_identity.hpp"

#include <algorithm>
#include <cctype>
#include <exception>
#include <set>
#include <cstring>
#include <list>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace tsk_raid {

namespace {

using namespace snapraid;

const char *READER_MODULE = "tsk/raid/snapraid.cpp";
const char *DEFAULT_CONTENT_NAME = ".snapraid.content";
const char *DEFAULT_PARITY_NAME = "snapraid.parity";
const char *DEFAULT_PARITY_ABSENT = "/nonexistent/parity-member-not-in-survivor-set";

/* ---------------------------------------------------------------- SHA-256 (meta: content_sha256, h) */

struct Sha256 {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint8_t buf[64];
    size_t blen = 0;
    uint64_t total = 0;
    static uint32_t ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
    void block(const uint8_t *p) {
        static const uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(p[4 * i]) << 24) | (uint32_t(p[4 * i + 1]) << 16) | (uint32_t(p[4 * i + 2]) << 8) | p[4 * i + 3];
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    void update(const uint8_t *p, size_t n) {
        total += n;
        while (n) {
            size_t t = std::min(n, 64 - blen);
            std::memcpy(buf + blen, p, t);
            blen += t; p += t; n -= t;
            if (blen == 64) { block(buf); blen = 0; }
        }
    }
    std::string hex() {
        uint64_t bits = total * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t z = 0;
        while (blen != 56) update(&z, 1);
        uint8_t l[8];
        for (int i = 0; i < 8; ++i) l[i] = uint8_t(bits >> (56 - 8 * i));
        update(l, 8);
        static const char *hx = "0123456789abcdef";
        std::string s;
        for (uint32_t v : h)
            for (int i = 28; i >= 0; i -= 4) s += hx[(v >> i) & 15];
        return s;
    }
};

std::string sha256_hex(const std::vector<uint8_t> &v) {
    Sha256 s;
    s.update(v.data(), v.size());
    return s.hex();
}

/* ---------------------------------------------------------------- ext4 over a MemberSource */

std::string uuid_str(const uint8_t *u) {
    static const char *hx = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            s += '-';
        s += hx[u[i] >> 4];
        s += hx[u[i] & 15];
    }
    return s;
}

std::string tsk_err() {
    const char *e = tsk_error_get();
    std::string s = e ? e : "(no TSK error text)";
    while (!s.empty() && (s.back() == '\n' || s.back() == ' '))
        s.pop_back();
    return s;
}

/* One member: its Source, the TSK image over it and its ext4. */
class ExtMember {
  public:
    ExtMember(const std::string &image, const std::string &mapfile, const std::string &key)
        : m_key(key), m_image(image) {
        m_src = std::make_shared<MemberSource>(image, 0, 0, mapfile);
        m_img = source_as_img(m_src, &m_mfail);
        if (!m_img)
            throw std::runtime_error(key + ": cannot open image: " + tsk_err());
        m_fs = tsk_fs_open_img(m_img, 0, TSK_FS_TYPE_EXT_DETECT);
        if (!m_fs) {
            std::string e = tsk_err();
            tsk_img_close(m_img);
            m_img = nullptr;
            throw std::runtime_error(key + ": ext4 did not open: " + e);
        }
        if (m_fs->fs_id_used < 16)
            throw std::runtime_error(key + ": ext4 superblock carries no 16-byte UUID");
        m_uuid = uuid_str(m_fs->fs_id);
    }
    ~ExtMember() {
        for (auto &e : m_cache)
            tsk_fs_file_close(e.second);
        if (m_fs)
            tsk_fs_close(m_fs);
        if (m_img)
            tsk_img_close(m_img);
    }
    ExtMember(const ExtMember &) = delete;
    ExtMember &operator=(const ExtMember &) = delete;

    const std::string &uuid() const { return m_uuid; }
    TSK_INUM_T root_inum() const { return m_fs->root_inum; }
    const std::string &image() const { return m_image; }
    const Json &metadata_failures() const { return m_mfail; }

    /* the allocated names of the root directory (dissect.extfs listdir minus "." / "..") */
    std::vector<std::string> root_names() {
        size_t before = m_mfail.size();
        TSK_FS_DIR *d = tsk_fs_dir_open(m_fs, "/");
        if (!d)
            throw std::runtime_error(m_key + ": root directory did not open: " + tsk_err() +
                                     (m_mfail.size() > before ? " (unreadable metadata)" : ""));
        std::vector<std::string> v;
        for (size_t i = 0; i < tsk_fs_dir_getsize(d); ++i) {
            const TSK_FS_NAME *n = tsk_fs_dir_get_name(d, i);
            if (!n || !n->name || !(n->flags & TSK_FS_NAME_FLAG_ALLOC))
                continue;
            std::string s = n->name;
            if (s == "." || s == "..")
                continue;
            v.push_back(s);
        }
        tsk_fs_dir_close(d);
        std::sort(v.begin(), v.end());
        v.erase(std::unique(v.begin(), v.end()), v.end());
        return v;
    }

    /* no-content fallback: the allocated entries of directory `path` (minus "." / ".."), each with its
     * directory-entry type, sorted by raw name bytes; false with err set if it does not open */
    struct DirEntry {
        std::string name;
        TSK_FS_NAME_TYPE_ENUM type;
        TSK_INUM_T inum;
    };
    bool list_dir(const std::string &path, std::vector<DirEntry> &out, std::string &err) {
        out.clear();
        size_t before = m_mfail.size();
        tsk_error_reset();
        TSK_FS_DIR *d = tsk_fs_dir_open(m_fs, path.c_str());
        if (!d) {
            err = "directory did not list: " + tsk_err() + (m_mfail.size() > before ? " (unreadable metadata)" : "");
            return false;
        }
        for (size_t i = 0; i < tsk_fs_dir_getsize(d); ++i) {
            const TSK_FS_NAME *n = tsk_fs_dir_get_name(d, i);
            if (!n || !n->name || !(n->flags & TSK_FS_NAME_FLAG_ALLOC))
                continue;
            std::string s = n->name;
            if (s == "." || s == "..")
                continue;
            /* TSK's own virtual entries ($OrphanFiles etc.) are not on the disk (dissect.extfs never lists them) */
            if (n->type == TSK_FS_NAME_TYPE_VIRT || n->type == TSK_FS_NAME_TYPE_VIRT_DIR || n->meta_addr > m_fs->last_inum)
                continue;
            out.push_back({s, n->type, n->meta_addr});
        }
        tsk_fs_dir_close(d);
        std::sort(out.begin(), out.end(), [](const DirEntry &a, const DirEntry &b) { return a.name < b.name; });
        return true;
    }

    /* The file at `path` (cached), or nullptr with err set. */
    TSK_FS_FILE *file(const std::string &path, std::string &err) {
        auto it = m_cache.find(path);
        if (it != m_cache.end())
            return it->second;
        size_t before = m_mfail.size();
        tsk_error_reset();
        TSK_FS_FILE *f = tsk_fs_file_open(m_fs, nullptr, path.c_str());
        if (!f || !f->meta) {
            if (f)
                tsk_fs_file_close(f);
            if (m_mfail.size() > before) {
                const Json &x = m_mfail[m_mfail.size() - 1];
                err = "metadata read failed while looking up " + path + ": " + x[2].as_string();
            } else {
                err = "File not found: " + path; /* dissect.extfs FileNotFoundError, same words */
            }
            return nullptr;
        }
        if (m_cache.size() >= 256) { /* small bound: owners are revisited position by position */
            tsk_fs_file_close(m_cache.begin()->second);
            m_cache.erase(m_cache.begin());
        }
        m_cache[path] = f;
        return f;
    }

    /* Read [off, off+len) of the file's default data attribute: the bytes the file holds there
     * (short at the inode size), with every Gap of the member carried to file offsets. */
    PartialRead read(TSK_FS_FILE *f, uint64_t off, uint64_t len) {
        PartialRead pr;
        uint64_t size = f->meta->size > 0 ? uint64_t(f->meta->size) : 0;
        uint64_t avail = off < size ? std::min(len, size - off) : 0;
        pr.data.assign(avail, 0);
        if (!avail)
            return pr;
        size_t before = m_mfail.size();
        const TSK_FS_ATTR *a = tsk_fs_file_attr_get(f);
        if (!a) {
            std::string why = m_mfail.size() > before ? m_mfail[m_mfail.size() - 1][2].as_string() : tsk_err();
            pr.failures.push_back({off, avail, "file attribute unreadable: " + why});
            return pr;
        }
        if (a->flags & TSK_FS_ATTR_RES) {
            ssize_t n = tsk_fs_attr_read(a, off, reinterpret_cast<char *>(pr.data.data()), avail, TSK_FS_FILE_READ_FLAG_NONE);
            if (n < 0 || uint64_t(n) != avail) {
                std::string why = m_mfail.size() > before ? m_mfail[m_mfail.size() - 1][2].as_string() : tsk_err();
                pr.failures.push_back({off, avail, "resident data unreadable: " + why});
            }
            return pr;
        }
        const uint64_t bsz = m_fs->block_size;
        const uint64_t init = a->nrd.initsize > 0 ? uint64_t(a->nrd.initsize) : 0;
        const uint64_t end = off + avail;
        for (const TSK_FS_ATTR_RUN *r = a->nrd.run; r; r = r->next) {
            uint64_t rs = uint64_t(r->offset) * bsz, re = rs + uint64_t(r->len) * bsz;
            uint64_t s = std::max(rs, off), e = std::min(re, end);
            if (s >= e)
                continue;
            /* zeros, not a gap: SPARSE (holes, uninitialized extents) and, on ext2/3/4, FILLER --
             * the run tsk_fs_attr_add_run inserts for a hole BETWEEN two extents (dissect.extfs
             * dataruns()' "sparse gap"); the same rule as fsread.cpp read_file_runs */
            if (r->flags & (TSK_FS_ATTR_RUN_FLAG_SPARSE | TSK_FS_ATTR_RUN_FLAG_FILLER))
                continue;
            uint64_t ee = std::min(e, std::max(s, init)); /* past initsize: zeros */
            if (ee <= s)
                continue;
            uint64_t moff = uint64_t(m_fs->offset) + uint64_t(r->addr) * bsz + (s - rs);
            PartialRead m = m_src->read_partial(moff, ee - s);
            std::copy(m.data.begin(), m.data.end(), pr.data.begin() + (s - off));
            for (auto g : m.failures) {
                g.off = g.off - moff + s;
                pr.failures.push_back(g);
            }
        }
        std::sort(pr.failures.begin(), pr.failures.end(), [](const Gap &x, const Gap &y) { return x.off < y.off; });
        return pr;
    }

    /* dissect.snapraid DiskSource.read_block_ranges: [off, off+want) of the file, the
     * unreadable parts as block-relative ranges [s, e) rounded out to `granule` boundaries (relative
     * to `off`, as the Python's block-relative granules; the data is zero there), padded to `bs`.
     * The file's runs are read straight off the member (MemberSource gaps are exact to the mapfile),
     * so one unreadable sector never fails its whole fs block. A metadata failure (the attribute or
     * resident data unreadable) is an error, as in read_block. */
    ReadOutcome read_ranges(TSK_FS_FILE *f, uint64_t off, uint64_t want, uint64_t bs, uint64_t granule,
                            std::vector<std::pair<uint64_t, uint64_t>> &bad) {
        bad.clear();
        PartialRead pr = read(f, off, want);
        std::vector<std::pair<uint64_t, uint64_t>> raw;
        for (const auto &g : pr.failures) {
            if (g.reason.rfind("file attribute unreadable", 0) == 0 || g.reason.rfind("resident data unreadable", 0) == 0)
                return ReadOutcome::bad(g.reason);
            uint64_t s = g.off - off, e = s + g.len;
            if (granule) {
                s = s / granule * granule;
                e = std::min<uint64_t>((e + granule - 1) / granule * granule, want);
            }
            raw.emplace_back(s, e);
        }
        std::sort(raw.begin(), raw.end());
        for (const auto &x : raw) {
            if (!bad.empty() && x.first <= bad.back().second)
                bad.back().second = std::max(bad.back().second, x.second);
            else
                bad.push_back(x);
        }
        pr.data.resize(bs, 0);
        for (const auto &x : bad)
            std::fill(pr.data.begin() + long(x.first), pr.data.begin() + long(std::min<uint64_t>(x.second, bs)), 0);
        return ReadOutcome::good(std::move(pr.data));
    }

    /* the whole file, strict: a Gap anywhere is an error (content file = metadata) */
    std::vector<uint8_t> read_whole_strict(const std::string &path) {
        std::string err;
        TSK_FS_FILE *f = file(path, err);
        if (!f)
            throw std::runtime_error(m_key + ": " + err);
        uint64_t size = f->meta->size > 0 ? uint64_t(f->meta->size) : 0;
        PartialRead pr = read(f, 0, size);
        if (!pr.failures.empty())
            throw std::runtime_error(m_key + ": " + path + " has unreadable bytes at file offset " +
                                     std::to_string(pr.failures[0].off) + ": " + pr.failures[0].reason);
        return pr.data;
    }

  private:
    std::string m_key, m_image;
    std::shared_ptr<MemberSource> m_src;
    Json m_mfail = Json::array();
    TSK_IMG_INFO *m_img = nullptr;
    TSK_FS_INFO *m_fs = nullptr;
    std::string m_uuid;
    std::map<std::string, TSK_FS_FILE *> m_cache;
};

/* DiskSource over ExtMember */
class ExtDiskReader : public DiskReader {
  public:
    explicit ExtDiskReader(std::shared_ptr<ExtMember> m) : m_m(std::move(m)) {}
    ReadOutcome read_block(const std::string &path, uint64_t idx, uint64_t bs, uint64_t fsize) override {
        std::string p = path;
        while (!p.empty() && p[0] == '/')
            p.erase(0, 1);
        p = "/" + p;
        std::string err;
        TSK_FS_FILE *f = m_m->file(p, err);
        if (!f)
            return ReadOutcome::bad(err);
        uint64_t offset = idx * bs;
        uint64_t want = fsize > offset ? std::min(bs, fsize - offset) : 0;
        PartialRead pr = m_m->read(f, offset, want);
        if (!pr.failures.empty())
            return ReadOutcome::bad(pr.failures[0].reason);
        pr.data.resize(bs, 0);
        return ReadOutcome::good(std::move(pr.data));
    }
    ReadOutcome read_block_ranges(const std::string &path, uint64_t idx, uint64_t bs, uint64_t fsize, uint64_t granule,
                                  Ranges &bad) override {
        std::string p = path;
        while (!p.empty() && p[0] == '/')
            p.erase(0, 1);
        p = "/" + p;
        std::string err;
        TSK_FS_FILE *f = m_m->file(p, err);
        if (!f)
            return ReadOutcome::bad(err);
        uint64_t offset = idx * bs;
        uint64_t want = fsize > offset ? std::min(bs, fsize - offset) : 0;
        return m_m->read_ranges(f, offset, want, bs, granule, bad);
    }

  private:
    std::shared_ptr<ExtMember> m_m;
};

/* ParityFile over ExtMember's parity file */
class ExtParityReader : public ParityReader {
  public:
    ExtParityReader(std::shared_ptr<ExtMember> m, TSK_FS_FILE *f, uint64_t bs) : m_m(std::move(m)), m_f(f), m_bs(bs) {
        m_size = f->meta->size > 0 ? uint64_t(f->meta->size) : 0;
    }
    ReadOutcome read_block(uint64_t position) override {
        uint64_t offset = position * m_bs;
        if (offset >= m_size)
            return ReadOutcome::good(std::vector<uint8_t>(m_bs, 0));
        PartialRead pr = m_m->read(m_f, offset, m_bs);
        if (!pr.failures.empty())
            return ReadOutcome::bad(pr.failures[0].reason);
        pr.data.resize(m_bs, 0);
        return ReadOutcome::good(std::move(pr.data));
    }
    ReadOutcome read_block_ranges(uint64_t position, uint64_t granule, Ranges &bad) override {
        bad.clear();
        uint64_t offset = position * m_bs;
        if (offset >= m_size)
            return ReadOutcome::good(std::vector<uint8_t>(m_bs, 0));
        return m_m->read_ranges(m_f, offset, std::min(m_bs, m_size - offset), m_bs, granule, bad);
    }

  private:
    std::shared_ptr<ExtMember> m_m;
    TSK_FS_FILE *m_f;
    uint64_t m_bs, m_size;
};

/* ---------------------------------------------------------------- the set (the shim's probing) */

std::string opt(const Request &req, const std::string &k, const std::string &dflt) {
    auto it = req.opts.find(k);
    return it == req.opts.end() ? dflt : it->second;
}

std::string py_int_list(const std::vector<int> &v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i)
        s += (i ? ", " : "") + std::to_string(v[i]);
    return s + "]";
}

struct SnapSet {
    mix::Info info;                               /* member-set identity */
    std::vector<size_t> pos;                      /* position in --images per member */
    std::vector<int> idx;                         /* corpus index per image */
    std::vector<std::shared_ptr<ExtMember>> mem;  /* per image */
    std::vector<std::vector<std::string>> names;  /* root names per image */
    std::vector<std::optional<std::vector<uint8_t>>> content; /* per image */
    std::string content_name, parity_name, parity_absent;
    std::vector<uint8_t> content_bytes;
    ContentFile cf;
    std::map<std::string, std::shared_ptr<DiskReader>> disks;
    std::map<std::string, int> disk_name_to_image;
    int parity_member = -1; /* position in mem */
    Json meta = Json::object(); /* set-level shim keys */
    Mode mode = Mode::WithinLimit;
    uint64_t granule = 0; /* 512 under --past-limit (per-sector rebuild); --opt sector_rebuild=0 -> 0 */
    Json content_read_errors = Json::array(); /* [[image index, error]] of content copies that did not read */
    std::vector<std::string> open_error;      /* no-content mode: per image, why its ext4 did not open ("" = it did) */
    std::unique_ptr<SnapraidArray> arr;
};

/* member-set identity (the harness Dissect side's configuration_id): L = "block_size:<bs>",
 * "disk:<name>:<uuid>" per content disk (content order), "parity:<level>:<k>:<uuid>" per level
 * ascending and split in order, "\n"-joined; ID snapraid:<sha256(L)[:16]>/content:<sha256(content)[:16]> */
std::string snapraid_configuration_id(const ContentFile &cf, const std::vector<uint8_t> &content) {
    std::string text = "block_size:" + std::to_string(cf.block_size);
    for (const auto &d : cf.disks)
        text += "\ndisk:" + d.name + ":" + d.uuid;
    for (const auto &lv : cf.parity_levels) /* std::map: levels ascending */
        for (size_t k = 0; k < lv.second.splits.size(); ++k)
            text += "\nparity:" + std::to_string(lv.first) + ":" + std::to_string(k) + ":" + lv.second.splits[k].uuid;
    return "snapraid:" + mix::sha256_hex(text).substr(0, 16) + "/content:" +
           mix::sha256_hex(std::string(content.begin(), content.end())).substr(0, 16);
}

std::unique_ptr<SnapSet> open_set(const Request &req, bool probe_only = false) {
    auto S = std::make_unique<SnapSet>();
    if (req.images.empty())
        throw std::runtime_error("snapraid: no member images given");
    S->content_name = opt(req, "content_name", DEFAULT_CONTENT_NAME);
    S->parity_name = opt(req, "parity_name", DEFAULT_PARITY_NAME);
    S->parity_absent = opt(req, "parity_absent_path", DEFAULT_PARITY_ABSENT);
    std::string reader = opt(req, "reader", "1c2cd45");
    if (reader == "9d3f933") {
        if (req.past_limit)
            throw std::runtime_error("snapraid: --opt reader=9d3f933 is the control reader, which has no "
                                     "past-limit path; do not combine it with --past-limit");
        S->mode = Mode::Legacy9d3f933;
    } else if (reader == "1c2cd45") {
        S->mode = req.past_limit ? Mode::PastLimit : Mode::WithinLimit;
        if (S->mode == Mode::PastLimit) {
            const std::string sr = opt(req, "sector_rebuild", "1");
            if (sr != "0" && sr != "1")
                throw std::runtime_error("snapraid: --opt sector_rebuild= must be 0 or 1, not " + sr);
            S->granule = sr == "1" ? 512 : 0;
        }
    } else {
        throw std::runtime_error("snapraid: unknown --opt reader=" + reader + " (1c2cd45 or 9d3f933)");
    }

    std::string ii = opt(req, "image_indices", "");
    if (ii.empty()) {
        for (size_t i = 0; i < req.images.size(); ++i)
            S->idx.push_back(int(i));
    } else {
        std::stringstream ss(ii);
        std::string t;
        while (std::getline(ss, t, ','))
            S->idx.push_back(std::stoi(t));
        if (S->idx.size() != req.images.size())
            throw std::runtime_error("snapraid: --opt image_indices has " + std::to_string(S->idx.size()) +
                                     " entries for " + std::to_string(req.images.size()) + " images");
    }
    /* the shim works over its members sorted by index */
    std::vector<size_t> order(req.images.size());
    for (size_t i = 0; i < order.size(); ++i)
        order[i] = i;
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return S->idx[a] < S->idx[b]; });
    std::vector<int> sidx;
    for (size_t o : order) {
        const std::string mf = o < req.mapfiles.size() ? req.mapfiles[o] : "-";
        /* member-set identity: a member whose ext4 does not open is unlabeled (the Dissect side's probe gives it
         * no fs uuid), not a crash of the whole set */
        std::shared_ptr<ExtMember> m;
        std::vector<std::string> names;
        std::optional<std::vector<uint8_t>> c;
        std::string oerr;
        try {
            m = std::make_shared<ExtMember>(req.images[o], mf, "img" + std::to_string(S->idx[o]));
        } catch (const std::runtime_error &e) {
            m = nullptr;
            oerr = e.what();
        }
        S->open_error.push_back(oerr);
        if (m) {
            /* (as the harness Dissect adapter's member probe): a root listing or a content-file copy
             * that does not read is recorded, not raised -- another member may hold an intact copy
             * (earlier versions aborted the call on one unreadable copy: "img0: /.snapraid.content has
             * unreadable bytes at file offset 4096") */
            try {
                names = m->root_names();
            } catch (const std::runtime_error &e) {
                Json x = Json::array();
                x.push_back(S->idx[o]);
                x.push_back(std::string("ext4 open / root listing: ") + e.what());
                S->content_read_errors.push_back(x);
            }
            if (std::binary_search(names.begin(), names.end(), S->content_name)) {
                try {
                    c = m->read_whole_strict("/" + S->content_name);
                } catch (const std::runtime_error &e) {
                    Json x = Json::array();
                    x.push_back(S->idx[o]);
                    x.push_back("/" + S->content_name + ": " + e.what());
                    S->content_read_errors.push_back(x);
                }
            }
        }
        sidx.push_back(S->idx[o]);
        S->pos.push_back(o);
        S->mem.push_back(m);
        S->names.push_back(names);
        S->content.push_back(c);
    }
    S->idx = sidx;
    const size_t K = S->mem.size();
    auto uuid_of = [&](size_t k) -> std::optional<std::string> {
        return S->mem[k] ? std::optional<std::string>(S->mem[k]->uuid()) : std::nullopt;
    };

    Json &meta = S->meta;
    Json si = Json::array(), su = Json::object(), sc = Json::array();
    for (size_t k = 0; k < K; ++k) {
        si.push_back(S->idx[k]);
        su[std::to_string(S->idx[k])] = S->mem[k] ? Json(S->mem[k]->uuid()) : Json();
        if (S->content[k])
            sc.push_back(S->idx[k]);
    }
    meta["survivor_images"] = si;
    meta["survivor_fs_uuid"] = su;
    meta["survivors_carrying_content"] = sc;

    /* member-set identity: the harness Dissect side's select_members, ported. Inputs
     * are named by their image index. Configuration ID per content-file copy:
     * snapraid:<sha256(L)[:16]>/content:<sha256(content)[:16]> (the corpus pins every uuid, so the
     * uuid digest alone is the same on every tier). */
    mix::Info &info = S->info;
    std::map<std::vector<uint8_t>, std::shared_ptr<ContentFile>> parsed;
    std::vector<std::optional<std::string>> cid(K);
    std::exception_ptr first_content_error;
    for (size_t k = 0; k < K; ++k) {
        mix::Member &mm = info.member(S->idx[k]);
        mm.member_id = uuid_of(k);
        if (!S->content[k])
            continue;
        const auto &c = *S->content[k];
        if (!parsed.count(c)) {
            try {
                parsed[c] = std::make_shared<ContentFile>(parse_content(c));
            } catch (...) {
                parsed[c] = nullptr;
                if (!first_content_error)
                    first_content_error = std::current_exception();
            }
        }
        if (parsed[c])
            cid[k] = snapraid_configuration_id(*parsed[c], c);
        mm.configuration_id = cid[k];
    }
    std::string content_from = opt(req, "content_from", "");
    int first_with_content = -1;
    for (size_t k = 0; k < K && first_with_content < 0; ++k)
        if (S->content[k])
            first_with_content = int(k);
    if (content_from.empty() && first_with_content >= 0 && !parsed[*S->content[first_with_content]])
        std::rethrow_exception(first_content_error); /* the first copy is parsed, its error surfaces */
    std::map<size_t, std::string> excluded; /* by k */
    std::map<size_t, int64_t> slot_of;
    auto flush = [&]() {
        info.excluded.clear();
        for (const auto &e : excluded)
            info.excluded.emplace_back(S->idx[e.first], e.second);
        for (size_t k = 0; k < K; ++k)
            if (slot_of.count(k))
                info.member(S->idx[k]).slot = slot_of[k];
    };
    auto refuse = [&](const std::string &reason) {
        flush();
        mix::refuse(info, reason);
    };
    meta["parity_uuid_match"] = Json();
    info.extras["parity_uuid_match"] = Json();
    if (!content_from.empty()) {
        ExtMember src(content_from, "-", "content_from");
        auto names = src.root_names();
        if (!std::binary_search(names.begin(), names.end(), S->content_name))
            throw std::runtime_error("--content-from " + content_from + " carries no " + S->content_name);
        S->content_bytes = src.read_whole_strict("/" + S->content_name);
        meta["content_source"] = "outside the survivor set: " + content_from + " (fs uuid " + src.uuid() + ")";
        const std::string sel = snapraid_configuration_id(parse_content(S->content_bytes), S->content_bytes);
        const auto ids = info.configuration_ids();
        if (std::find(ids.begin(), ids.end(), sel) == ids.end())
            info.extra_configuration_ids.push_back(sel);
        info.selected = sel;
        info.selected_by = "caller";
    } else {
        const auto ids = info.configuration_ids();
        if (ids.empty()) {
            meta["estimator_invoked"] = false;
            std::string reason = "no surviving member carries " + S->content_name +
                                 " (probed the ext4 root of survivors " + py_int_list(S->idx) +
                                 "); without a content file there is no file-to-block map and "
                                 "recover_file_partial cannot be called";
            if (S->content_read_errors.size()) /* copies exist, none reads */
                reason = "no surviving member yields a readable " + S->content_name + " (probed the ext4 root of survivors " +
                         py_int_list(S->idx) + "; unreadable: " + S->content_read_errors.dump() +
                         "); without a content file there is no file-to-block map and recover_file_partial cannot be called";
            meta["not_invoked_reason"] = reason;
            if (probe_only) {
                info.write(meta);
                return S;
            }
            throw Refusal("content_file_absent", reason);
        }
        std::string list;
        for (size_t k = 0; k < ids.size(); k++)
            list += (k ? ", " : "") + ids[k];
        const auto want = mix::requested_configuration(req);
        std::string sel;
        if (want) {
            if (std::find(ids.begin(), ids.end(), *want) == ids.end())
                refuse("configuration_not_found(" + *want + "; present: " + list + ")");
            sel = *want;
            info.selected_by = "caller";
        } else if (ids.size() > 1) {
            refuse("multiple_configurations(n=" + std::to_string(ids.size()) + ": " + list + ")");
        } else {
            sel = ids[0];
            info.selected_by = "only_one";
        }
        info.selected = sel;
        size_t content_input = 0;
        for (size_t k = 0; k < K; ++k)
            if (cid[k] && *cid[k] == sel) {
                content_input = k;
                break;
            }
        for (size_t k = 0; k < K; ++k)
            if (cid[k] && *cid[k] != sel)
                excluded[k] = "other_configuration(" + *cid[k] + ")";
        S->content_bytes = *S->content[content_input];
        meta["content_source"] = "survivor image " + std::to_string(S->idx[content_input]) + " (in-set)";
    }
    meta["content_sha256"] = sha256_hex(S->content_bytes);
    S->cf = parse_content(S->content_bytes);
    meta["block_size"] = S->cf.block_size;
    meta["hash_algo"] = S->cf.hash_algo ? Json(*S->cf.hash_algo) : Json();

    /* which member is which data disk / parity, from the members' own filesystem UUIDs (earlier
     * versions: a dict over every member, the later member winning); never an excluded member, and a
     * disk uuid two members carry is a slot claimed twice */
    std::vector<size_t> remaining;
    for (size_t k = 0; k < K; ++k)
        if (!excluded.count(k))
            remaining.push_back(k);
    std::set<size_t> placed;
    Json dmap = Json::object();
    for (size_t dk = 0; dk < S->cf.disks.size(); ++dk) {
        const auto &d = S->cf.disks[dk];
        std::vector<size_t> hits;
        for (size_t k : remaining)
            if (uuid_of(k) && *uuid_of(k) == d.uuid)
                hits.push_back(k);
        if (hits.size() > 1)
            refuse("slot_claimed_twice(disk " + d.name + ": inputs " + std::to_string(S->idx[hits[0]]) + ", " +
                   std::to_string(S->idx[hits[1]]) + ")");
        if (!hits.empty()) {
            S->disks[d.name] = std::make_shared<ExtDiskReader>(S->mem[hits[0]]);
            S->disk_name_to_image[d.name] = S->idx[hits[0]];
            dmap[d.name] = S->idx[hits[0]];
            slot_of[hits[0]] = int64_t(dk);
            placed.insert(hits[0]);
        }
    }
    /* §7: the parity member is the candidate (its ext4 root holds the parity file) whose own ext4
     * UUID is the content file's level-0 ParitySplit uuid (the UUID of the file system holding the
     * parity file, as SnapRAID records each data disk's); a match by file name only is refused;
     * two matching candidates are a slot claimed twice */
    std::vector<size_t> candidates;
    for (size_t k : remaining)
        if (!placed.count(k) && std::binary_search(S->names[k].begin(), S->names[k].end(), S->parity_name))
            candidates.push_back(k);
    auto l0 = S->cf.parity_levels.find(0);
    if (l0 != S->cf.parity_levels.end() && !l0->second.splits.empty()) {
        const std::string &split_uuid = l0->second.splits[0].uuid;
        std::vector<size_t> matched;
        for (size_t k : candidates)
            if (uuid_of(k) && *uuid_of(k) == split_uuid)
                matched.push_back(k);
        if (matched.size() > 1)
            refuse("slot_claimed_twice(parity: inputs " + std::to_string(S->idx[matched[0]]) + ", " +
                   std::to_string(S->idx[matched[1]]) + ")");
        if (!matched.empty()) {
            S->parity_member = int(matched[0]);
            meta["parity_uuid_match"] = true;
            info.extras["parity_uuid_match"] = true;
        } else if (!candidates.empty()) {
            meta["parity_uuid_match"] = false;
            info.extras["parity_uuid_match"] = false;
            refuse("parity_unverified(no ParitySplit uuid match among " + std::to_string(candidates.size()) +
                   " candidates)");
        }
    } else if (!candidates.empty()) {
        S->parity_member = int(candidates[0]);
    }
    if (S->parity_member >= 0) {
        slot_of[size_t(S->parity_member)] = int64_t(S->cf.disks.size());
        placed.insert(size_t(S->parity_member));
    }
    for (size_t k : remaining)
        if (!placed.count(k))
            excluded[k] = uuid_of(k) ? "foreign_member(input " + std::to_string(S->idx[k]) + ": fs_uuid " +
                                           *uuid_of(k) + " not in content file)"
                                     : std::string("unlabeled_unplaced");
    flush();
    meta["disk_name_to_image"] = dmap;
    meta["parity_image"] = S->parity_member >= 0 ? Json(S->idx[S->parity_member]) : Json();
    meta["estimator_invoked"] = true;
    meta["content_name"] = S->content_name;
    meta["parity_name"] = S->parity_name;
    meta["snapraid_reader"] = S->mode == Mode::Legacy9d3f933 ? "9d3f933 (control)"
                              : S->mode == Mode::PastLimit
                                  ? (S->granule ? "01ebfae --past-limit (per-sector rebuild, granule 512)"
                                                : "1c2cd45 --past-limit (whole blocks, --opt sector_rebuild=0)")
                                  : "1c2cd45 within the single-parity limit";
    meta["snapraid_content_read_errors"] = S->content_read_errors;

    SnapSet *sp = S.get();
    const uint64_t bs = S->cf.block_size;
    ParityOpener opener = [sp, bs](std::string &err) -> std::shared_ptr<ParityReader> {
        if (sp->parity_member < 0) {
            err = "[Errno 2] No such file or directory: '" + sp->parity_absent + "'";
            return nullptr;
        }
        if (bs == 0) /* ParityFile.__init__ raises ParityError (not caught by the Python) */
            throw ParityError("Invalid block_size 0");
        auto m = sp->mem[sp->parity_member];
        TSK_FS_FILE *f = m->file("/" + sp->parity_name, err);
        if (!f)
            return nullptr;
        return std::make_shared<ExtParityReader>(m, f, bs);
    };
    S->arr = std::make_unique<SnapraidArray>(S->cf, S->disks, opener);
    S->info.write(meta);
    return S;
}

/* the per-file record of the harness past-limit reader (a superset of the control reader's) */
Json file_record(const SnapSet &S, const FileEntry &f, const std::string &disk, const PartialRecovery &res,
                 std::vector<FailSpan> &fails, std::vector<RecSpan> &recs) {
    const uint64_t bs = S.cf.block_size;
    spans_of(f, res, bs, fails, recs);
    Json r = Json::object();
    r["disk"] = disk;
    r["path"] = f.path;
    r["size"] = f.size;
    r["disk_in_survivor_set"] = S.disks.count(disk) != 0;
    Json bp = Json::array();
    for (const auto &b : f.blocks)
        bp.push_back(b.position);
    r["block_positions"] = bp;
    r["verdict"] = res.verdict();
    Json fl = Json::array(), rl = Json::array(), fs = Json::array(), rs = Json::array();
    for (const auto &x : res.failures) {
        Json e = Json::array();
        e.push_back(x.position);
        e.push_back(x.reason);
        fl.push_back(e);
    }
    for (const auto &x : res.recovered) {
        Json e = Json::array();
        e.push_back(x.position);
        e.push_back(x.source);
        e.push_back(x.detail);
        rl.push_back(e);
    }
    uint64_t failed = 0, direct = 0, whole = 0, part = 0, ver = 0, unver = 0;
    for (const auto &x : fails) {
        Json e = Json::array();
        e.push_back(x.off);
        e.push_back(x.len);
        e.push_back(x.position);
        e.push_back(x.reason);
        fs.push_back(e);
        failed += x.len;
    }
    for (const auto &x : recs) {
        Json e = Json::array();
        e.push_back(x.off);
        e.push_back(x.len);
        e.push_back(x.position);
        e.push_back(x.source);
        e.push_back(x.verified ? Json(*x.verified) : Json());
        e.push_back(x.detail);
        rs.push_back(e);
        if (x.source == "direct")
            direct += x.len;
        else if (x.source == "reconstructed")
            whole += x.len;
        else
            part += x.len;
        if (x.source != "direct") {
            if (x.verified && *x.verified)
                ver += x.len;
            else
                unver += x.len;
        }
    }
    r["failures"] = fl;
    r["recovered"] = rl;
    r["failure_spans"] = fs;
    r["recovered_spans"] = rs;
    r["failed_bytes"] = failed;
    r["direct_bytes"] = direct;
    r["reconstructed_bytes"] = whole;
    r["reconstructed_partial_bytes"] = part;
    r["rebuilt_verified_bytes"] = ver;
    r["rebuilt_unverified_bytes"] = unver;
    uint64_t rej = 0;
    for (const auto &x : res.failures)
        if (x.reason.find("does NOT match") != std::string::npos)
            ++rej;
    r["n_hash_rejected"] = rej;
    return r;
}

/* Spans -> PartialRead ranges (rebuilt only: a direct read is not a recovery), shifted by `base`
 * and clipped to [base, base + limit). */
void add_ranges(PartialRead &pr, const std::vector<FailSpan> &fails, const std::vector<RecSpan> &recs,
                uint64_t base, uint64_t limit) {
    for (const auto &x : fails) {
        uint64_t s = x.off, e = std::min(x.off + x.len, limit);
        if (s < e)
            pr.failures.push_back({base + s, e - s, x.reason});
    }
    for (const auto &x : recs) {
        if (x.source == "direct")
            continue;
        uint64_t s = x.off, e = std::min(x.off + x.len, limit);
        if (s < e)
            pr.recovered.push_back({base + s, e - s,
                                    (x.verified && *x.verified) ? Verdict::BlockChecksumVerified : Verdict::Unstated,
                                    x.detail});
    }
}

/* An in-memory Source holding an already-computed PartialRead (volume mode's blob). */
class StoredSource : public RaidStream {
  public:
    explicit StoredSource(PartialRead pr) : m_pr(std::move(pr)) {}
    uint64_t size() const override { return m_pr.data.size(); }
    const char *stream_class() const override { return "SnapraidFileBlob"; }
    const char *recovered_kind() const override { return "snapraid parity rebuild"; }
    std::string describe() const override { return "snapraid file blob"; }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead r;
        r.data.assign(len, 0);
        uint64_t end = off + len, sz = size();
        if (off < sz)
            std::copy(m_pr.data.begin() + off, m_pr.data.begin() + std::min(end, sz), r.data.begin());
        for (const auto &g : m_pr.failures) {
            uint64_t s = std::max(g.off, off), e = std::min(g.off + g.len, end);
            if (s < e)
                r.failures.push_back({s, e - s, g.reason});
        }
        for (const auto &g : m_pr.recovered) {
            uint64_t s = std::max(g.off, off), e = std::min(g.off + g.len, end);
            if (s < e)
                r.recovered.push_back({s, e - s, g.verdict, g.how});
        }
        if (end > sz)
            r.failures.push_back({std::max(off, sz), end - std::max(off, sz), "read past end of source"});
        return r;
    }

  private:
    PartialRead m_pr;
};


/* ---------------------------------------------------------------- no content file -> own files
 *
 * dissect.snapraid survivors.read_survivor_files, ported. With no content file there is no file-to-block
 * map and no rebuild; the files that sit on a SURVIVING data disk are still whole in that disk's own ext4.
 * They are returned as plain direct reads, and nothing else:
 *   - a member whose ext4 root holds the parity file (parity_name, outside knowledge) is the parity disk
 *     and contributes no files (no content file: its ParitySplit UUID cannot be checked);
 *   - SnapRAID's own root files (content_name, +".lock", +".tmp") are skipped by name;
 *   - a member whose ext4 does not open is "unreadable" (role), not a crash;
 *   - the files of the absent disks are unknown (not even their names): a gap the meta states;
 *   - walk: depth first, entries sorted by raw name bytes, directory-entry type (DIR recursed, REG read,
 *     anything else skipped); a directory that does not list is an error entry (its subtree unknown);
 *   - an unreadable range of a file is a FILE byte range rounded out to 512-B granules (file-relative),
 *     zero in the data; an unreadable attribute / resident data fails the rest of the file. */
const uint64_t OWN_CHUNK = 1ull << 20;
const uint64_t OWN_GRANULE = 512;
const char *OWN_ABSENT = "the files of every data disk not among the survivors are unknown: without a content file "
                         "nothing names them, so they are a gap of unknown size, not an empty list";
const char *OWN_MEMBERSHIP = "not checked: the content file is what names each data disk's file-system UUID, and none "
                             "is available; every file is labelled with the member it was read from";
const char *OWN_VERIFICATION = "direct reads, unverified: without a content file there is no SnapRAID block hash to "
                               "check a file against (ext4 keeps no data checksums)";

struct OwnFile {
    int image;
    std::string path;
    uint64_t size = 0;
    std::vector<uint8_t> data;
    std::vector<Gap> failures; /* file offsets */
};

OwnFile own_read_file(ExtMember &m, int image, const std::string &path, TSK_FS_FILE *f) {
    OwnFile r;
    r.image = image;
    r.path = path;
    r.size = f->meta->size > 0 ? uint64_t(f->meta->size) : 0;
    r.data.assign(r.size, 0);
    std::vector<Gap> raw;
    for (uint64_t off = 0; off < r.size; off += OWN_CHUNK) {
        const uint64_t n = std::min(OWN_CHUNK, r.size - off);
        PartialRead pr = m.read(f, off, n);
        bool meta_fail = false;
        for (const auto &g : pr.failures)
            if (g.reason.rfind("file attribute unreadable", 0) == 0 || g.reason.rfind("resident data unreadable", 0) == 0) {
                raw.push_back({off, r.size - off, "file metadata (inode / extent map) did not read: " + g.reason});
                meta_fail = true;
                break;
            }
        if (meta_fail)
            break;
        std::copy(pr.data.begin(), pr.data.end(), r.data.begin() + long(off));
        for (const auto &g : pr.failures) {
            uint64_t s = g.off / OWN_GRANULE * OWN_GRANULE;
            uint64_t e = std::min<uint64_t>((g.off + g.len + OWN_GRANULE - 1) / OWN_GRANULE * OWN_GRANULE, r.size);
            raw.push_back({s, e - s, "unreadable sector(s) on this member"});
        }
    }
    std::sort(raw.begin(), raw.end(), [](const Gap &a, const Gap &b) { return a.off < b.off; });
    for (const auto &g : raw) {
        if (!r.failures.empty() && r.failures.back().reason == g.reason &&
            r.failures.back().off + r.failures.back().len >= g.off) {
            Gap &b = r.failures.back();
            b.len = std::max(b.off + b.len, g.off + g.len) - b.off;
        } else {
            r.failures.push_back(g);
        }
    }
    for (const auto &g : r.failures)
        std::fill(r.data.begin() + long(g.off), r.data.begin() + long(g.off + g.len), 0);
    return r;
}

void own_walk(ExtMember &m, int image, const std::string &prefix, const std::set<std::string> &skip_root,
              std::set<TSK_INUM_T> &seen, std::vector<OwnFile> &files, Json &skipped, Json &errors) {
    auto entry = [&](const std::string &path, const std::string &why) {
        Json e = Json::array();
        e.push_back(image);
        e.push_back(path);
        e.push_back(why);
        return e;
    };
    std::vector<ExtMember::DirEntry> ents;
    std::string err;
    if (!m.list_dir("/" + prefix, ents, err)) {
        errors.push_back(entry(prefix.empty() ? "/" : prefix, err));
        return;
    }
    for (const auto &d : ents) {
        const std::string path = prefix.empty() ? d.name : prefix + "/" + d.name;
        if (prefix.empty() && skip_root.count(d.name)) {
            skipped.push_back(entry(path, "SnapRAID's own file (content file / its lock or tmp), not array data"));
            continue;
        }
        if (d.type == TSK_FS_NAME_TYPE_DIR) {
            if (seen.count(d.inum)) {
                skipped.push_back(entry(path, "directory already walked (a loop in a damaged tree)"));
                continue;
            }
            seen.insert(d.inum);
            own_walk(m, image, path, skip_root, seen, files, skipped, errors);
        } else if (d.type == TSK_FS_NAME_TYPE_REG) {
            std::string ferr;
            TSK_FS_FILE *f = m.file("/" + path, ferr);
            if (!f) {
                errors.push_back(entry(path, "inode did not read: " + ferr));
                continue;
            }
            files.push_back(own_read_file(m, image, path, f));
        } else {
            skipped.push_back(entry(path, "not a regular file (directory-entry type " + std::to_string(int(d.type)) + ")"));
        }
    }
}

VolumeHandle own_files_volume(SnapSet &S) {
    std::set<std::string> skip_root = {S.content_name, S.content_name + ".lock", S.content_name + ".tmp"};
    Json members = Json::array(), skipped = Json::array(), errors = Json::array(), fl = Json::array();
    std::vector<OwnFile> files;
    for (size_t k = 0; k < S.mem.size(); ++k) {
        Json mm = Json::object();
        mm["image"] = S.idx[k];
        if (!S.mem[k]) {
            mm["role"] = "unreadable";
            mm["fs_uuid"] = Json();
            mm["detail"] = "file system did not open: " + S.open_error[k];
            members.push_back(mm);
            continue;
        }
        std::vector<ExtMember::DirEntry> root;
        std::string rerr;
        if (!S.mem[k]->list_dir("/", root, rerr)) { /* the Python's "file system did not open" (root listing) */
            mm["role"] = "unreadable";
            mm["fs_uuid"] = Json();
            mm["detail"] = "file system did not open: root " + rerr;
            members.push_back(mm);
            continue;
        }
        mm["fs_uuid"] = S.mem[k]->uuid();
        if (std::binary_search(S.names[k].begin(), S.names[k].end(), S.parity_name)) {
            mm["role"] = "parity";
            mm["detail"] = "its root holds '" + S.parity_name + "' (the parity file name from snapraid.conf); without a "
                           "content file the ParitySplit UUID cannot confirm it; no files read";
            members.push_back(mm);
            continue;
        }
        mm["role"] = "data";
        mm["detail"] = "files read directly off its own file system";
        members.push_back(mm);
        std::set<TSK_INUM_T> seen = {S.mem[k]->root_inum()};
        own_walk(*S.mem[k], S.idx[k], "", skip_root, seen, files, skipped, errors);
    }
    PartialRead blob;
    uint64_t total = 0;
    for (const auto &f : files)
        total += f.size;
    blob.data.reserve(total);
    for (const auto &f : files) {
        const uint64_t base = blob.data.size();
        blob.data.insert(blob.data.end(), f.data.begin(), f.data.end());
        Json r = Json::object(), fs = Json::array();
        uint64_t failed = 0;
        for (const auto &g : f.failures) {
            Json e = Json::array();
            e.push_back(g.off);
            e.push_back(g.len);
            e.push_back(g.reason);
            fs.push_back(e);
            failed += g.len;
            blob.failures.push_back({base + g.off, g.len, g.reason});
        }
        r["image"] = f.image;
        r["path"] = f.path;
        r["size"] = f.size;
        r["blob_offset"] = base;
        r["failure_spans"] = fs;
        r["failed_bytes"] = failed;
        r["direct_bytes"] = f.size - failed;
        r["sha256"] = sha256_hex(f.data);
        fl.push_back(r);
    }
    VolumeHandle h;
    h.meta = S.meta;
    h.meta["format"] = "snapraid";
    h.meta["stream_class"] = "SnapraidFileBlob";
    h.meta["layers"] = Json::array();
    h.meta["layers"].push_back(std::string("snapraid own-files blob (no content file): every regular file of every "
                                           "surviving data disk, member by member in image order, depth first"));
    h.meta["no_content"] = "own_files";
    h.meta["own_files_members"] = members;
    h.meta["own_files"] = fl;
    h.meta["own_files_skipped"] = skipped;
    h.meta["own_files_errors"] = errors;
    h.meta["own_files_absent"] = OWN_ABSENT;
    h.meta["own_files_membership"] = OWN_MEMBERSHIP;
    h.meta["own_files_verification"] = OWN_VERIFICATION;
    h.meta["reader_module"] = READER_MODULE;
    Json mf = Json::array();
    for (const auto &m : S.mem)
        if (m)
            for (const auto &x : m->metadata_failures().items())
                mf.push_back(x);
    h.meta["metadata_failures"] = mf;
    h.volume = std::make_shared<StoredSource>(std::move(blob));
    return h;
}

/* "<disk>:<path>" or "<path>" -> (disk, path) of a content-file entry */
std::pair<std::string, std::string> resolve_target(const ContentFile &cf, const std::string &t) {
    auto colon = t.find(':');
    if (colon != std::string::npos) {
        std::string d = t.substr(0, colon), p = t.substr(colon + 1);
        if (cf.get_file(d, p))
            return {d, p};
        std::string q = p;
        while (!q.empty() && q[0] == '/')
            q.erase(0, 1);
        if (cf.get_file(d, q))
            return {d, q};
        if (cf.disk_by_name(d))
            return {d, p}; /* recover_file_partial raises the Python's RecoveryError */
    }
    std::string q = t;
    while (!q.empty() && q[0] == '/')
        q.erase(0, 1);
    std::vector<std::pair<std::string, std::string>> hits;
    for (const auto &d : cf.disks)
        for (const FileEntry *f : cf.files_for_disk(d.name))
            if (f->path == q)
                hits.emplace_back(d.name, q);
    if (hits.size() == 1)
        return hits[0];
    if (hits.empty())
        throw std::runtime_error("snapraid: the content file names no file " + t +
                                 " (--target-path is \"<disk name>:<path>\")");
    throw std::runtime_error("snapraid: " + t + " is named on " + std::to_string(hits.size()) +
                             " disks; give --target-path \"<disk name>:<path>\"");
}

} // namespace

FileResult snapraid_read_file(const Request &req) {
    if (req.target_path.empty())
        throw std::runtime_error("snapraid: file mode needs --target-path \"<disk name>:<path>\"");
    auto S = open_set(req);
    auto t = resolve_target(S->cf, req.target_path);
    PartialRecovery res = S->arr->recover_file_partial(t.first, t.second, S->mode, S->granule);
    const FileEntry *f = S->cf.get_file(t.first, t.second);

    FileResult r;
    r.reader_module = READER_MODULE;
    uint64_t n = apply_window(r, f->size, req.read_window, "SnapRAID content-file size parsed from the evidence");
    std::vector<FailSpan> fails;
    std::vector<RecSpan> recs;
    Json rec = file_record(*S, *f, t.first, res, fails, recs);
    r.pr.data.assign(res.data.begin(), res.data.begin() + std::min<uint64_t>(n, res.data.size()));
    r.pr.data.resize(n, 0);
    add_ranges(r.pr, fails, recs, 0, n);
    Json mf = Json::array();
    for (const auto &m : S->mem)
        if (m)
            for (const auto &x : m->metadata_failures().items())
                mf.push_back(x);
    r.metadata_failures = mf;
    r.stats = S->meta;
    rec["sha256"] = sha256_hex(res.data);
    r.stats["snapraid_file"] = rec;
    return r;
}

VolumeHandle snapraid_open_volume(const Request &req) {
    if (opt(req, "probe_only", "") == "1") {
        /* only the shim's set-level probe (member UUIDs, which members carry a content file, and
         * -- where none does -- the shim's not_invoked_reason): no recovery, an empty volume */
        auto S = open_set(req, true);
        VolumeHandle h;
        h.meta = S->meta;
        h.meta["format"] = "snapraid";
        h.meta["stream_class"] = "SnapraidFileBlob";
        h.meta["probe_only"] = true;
        h.meta["reader_module"] = READER_MODULE;
        h.volume = std::make_shared<StoredSource>(PartialRead());
        return h;
    }
    /* --opt no_content=own_files -- no content file on the survivors (and none given):
     * the surviving data disks' own files instead of the content_file_absent refusal. Without the option,
     * or with a content file, nothing changes. */
    const std::string nc = opt(req, "no_content", "");
    if (!nc.empty() && nc != "own_files")
        throw std::runtime_error("snapraid: --opt no_content=" + nc + " (only own_files)");
    auto S = open_set(req, nc == "own_files");
    if (!S->arr) /* only reached with no_content=own_files: open_set refuses otherwise */
        return own_files_volume(*S);
    std::string which = opt(req, "files", "all");
    if (which != "all" && which != "missing")
        throw std::runtime_error("snapraid: --opt files=" + which + " (all or missing)");
    PartialRead blob;
    Json files = Json::array();
    for (const auto &d : S->cf.disks) {
        if (which == "missing" && S->disks.count(d.name))
            continue;
        for (const FileEntry *f : S->cf.files_for_disk(d.name)) {
            PartialRecovery res = S->arr->recover_file_partial(d.name, f->path, S->mode, S->granule);
            std::vector<FailSpan> fails;
            std::vector<RecSpan> recs;
            Json rec = file_record(*S, *f, d.name, res, fails, recs);
            uint64_t base = blob.data.size();
            rec["blob_offset"] = base;
            rec["sha256"] = sha256_hex(res.data);
            blob.data.insert(blob.data.end(), res.data.begin(), res.data.end());
            add_ranges(blob, fails, recs, base, f->size);
            files.push_back(rec);
        }
    }
    VolumeHandle h;
    h.meta = S->meta;
    h.meta["format"] = "snapraid";
    h.meta["stream_class"] = "SnapraidFileBlob";
    h.meta["layers"] = Json::array();
    h.meta["layers"].push_back(std::string("snapraid blob of ") + (which == "all" ? "every file the content file names"
                                                                                 : "the files of the data disks not among the members") +
                               ", in content-file order (disk, then file)");
    h.meta["files_scope"] = which;
    h.meta["reader_module"] = READER_MODULE;
    Json mf = Json::array();
    for (const auto &m : S->mem)
        if (m)
            for (const auto &x : m->metadata_failures().items())
                mf.push_back(x);
    h.meta["metadata_failures"] = mf;
    h.meta["files"] = files;
    h.volume = std::make_shared<StoredSource>(std::move(blob));
    return h;
}

} // namespace tsk_raid
