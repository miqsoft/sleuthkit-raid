/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * IMSM slot inference without identity context. A line-by-line port of
 * dissect.volume imsm/infer.py; see imsm_infer.hpp for the rule.
 */
#include "imsm_infer.hpp"

#include <algorithm>
#include <cstring>

namespace tsk_raid {
namespace imsm {
namespace infer {

const char *const METHOD = "ext4_metadata_csum_unique+raid5_parity_consistency";
const char *const SLOT_SOURCE = "reader_inferred";

typedef std::vector<uint8_t> Bytes;

/* ------------------------------------------------------------------ crc32c (Castagnoli, reflected) */

static const uint32_t *crc32c_table() {
    static uint32_t t[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? (c >> 1) ^ 0x82F63B78u : c >> 1;
            t[i] = c;
        }
        init = true;
    }
    return t;
}

uint32_t crc32c_raw(uint32_t seed, const uint8_t *p, size_t n) {
    /* Linux crc32c(seed, buf): no pre/post inversion (dissect: ~std(buf, ~seed)) */
    const uint32_t *t = crc32c_table();
    uint32_t c = seed;
    for (size_t i = 0; i < n; ++i)
        c = t[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c;
}

static uint32_t crc(uint32_t seed, const Bytes &b) { return crc32c_raw(seed, b.data(), b.size()); }
static uint32_t crc(uint32_t seed, const uint8_t *p, size_t n) { return crc32c_raw(seed, p, n); }

static uint16_t u16(const uint8_t *b, size_t o) { return uint16_t(b[o] | (b[o + 1] << 8)); }
static uint32_t u32(const uint8_t *b, size_t o) {
    return uint32_t(b[o]) | uint32_t(b[o + 1]) << 8 | uint32_t(b[o + 2]) << 16 | uint32_t(b[o + 3]) << 24;
}
static Bytes le32b(uint32_t v) { return Bytes{uint8_t(v), uint8_t(v >> 8), uint8_t(v >> 16), uint8_t(v >> 24)}; }

/* ------------------------------------------------------------------ Probe */

namespace {

struct Range {
    uint64_t s, e;
};

struct Probe {
    Source &src;
    uint64_t size;
    /* infer.py Probe.read: nullopt-equivalent (false) outside the volume or for an empty read */
    bool read(uint64_t off, uint64_t len, Bytes &data, std::vector<Range> &fails) {
        if (len == 0 || off + len > size)
            return false;
        PartialRead pr = src.read_partial(off, size_t(len));
        data = std::move(pr.data);
        fails.clear();
        for (const Gap &g : pr.failures)
            fails.push_back({g.off, g.off + g.len});
        return true;
    }
    static bool clean(const std::vector<Range> &fails, uint64_t off, uint64_t len) {
        uint64_t end = off + len;
        for (const Range &r : fails)
            if (r.s < end && off < r.e)
                return false;
        return true;
    }
    bool read_clean(uint64_t off, uint64_t len, Bytes &data) {
        std::vector<Range> f;
        if (!read(off, len, data, f) || !clean(f, off, len))
            return false;
        return true;
    }
};

struct Inode {
    Bytes ino;
    uint32_t iseed;
};

} // namespace

Ext4Result ext4_checks(Source &vol) {
    Ext4Result res;
    Probe probe{vol, vol.size()};
    auto rec = [&](const char *kind, bool ok) {
        auto &k = res.kinds[kind];
        k.first += 1;
        k.second += ok ? 1 : 0;
        res.attempted += 1;
        (ok ? res.passed : res.failed) += 1;
    };
    auto skip = [&]() { res.unreadable += 1; };

    Bytes sb;
    if (!probe.read_clean(1024, 1024, sb)) {
        skip();
        res.stop = "superblock not readable under this assignment";
        return res;
    }
    const uint8_t *S = sb.data();
    if (u16(S, 0x38) != 0xEF53) {
        rec("superblock", false);
        res.stop = "no ext4 magic at volume offset 1024";
        return res;
    }
    const uint32_t ro = u32(S, 0x64), incompat = u32(S, 0x60);
    if (!(ro & 0x400)) {
        res.stop = "ext4 without metadata_csum: no checksums to verify";
        return res;
    }
    const bool sb_ok = crc(0xFFFFFFFFu, S, 0x3FC) == u32(S, 0x3FC);
    rec("superblock", sb_ok);
    if (!sb_ok) {
        res.stop = "superblock checksum does not verify";
        return res;
    }
    res.sb_verified = true;

    const uint32_t log_bs = u32(S, 0x18);
    if (log_bs > 6) {
        res.stop = "implausible s_log_block_size " + std::to_string(log_bs);
        return res;
    }
    const uint64_t bs = uint64_t(1024) << log_bs;
    const uint64_t ipg = u32(S, 0x28), cpg = u32(S, 0x24), isz = u16(S, 0x58);
    const uint64_t nblocks = uint64_t(u32(S, 0x4)) | ((incompat & 0x80) ? uint64_t(u32(S, 0x150)) << 32 : 0);
    const uint64_t bpg = u32(S, 0x20), first = u32(S, 0x14);
    if (!bpg || !ipg || isz < 128 || nblocks <= first) {
        res.stop = "implausible group geometry";
        return res;
    }
    const uint64_t ngroups = (nblocks - first + bpg - 1) / bpg;
    uint64_t dsz = (incompat & 0x80) ? u16(S, 0xFE) : 32;
    if (dsz < 32)
        dsz = 32;
    const uint32_t seed = (incompat & 0x2000) ? u32(S, 0x270) : crc(0xFFFFFFFFu, S + 0x68, 16);

    const uint64_t gdt_off = (first + 1) * bs;
    if (ngroups * dsz > probe.size) {
        res.stop = "implausible group count";
        return res;
    }
    Bytes gdt;
    std::vector<Range> gfail;
    if (!probe.read(gdt_off, ngroups * dsz, gdt, gfail)) {
        res.stop = "group descriptor table beyond the volume";
        return res;
    }
    struct G {
        bool ok = false;
        uint64_t bb = 0, ib = 0, it = 0;
        uint16_t flags = 0;
        uint32_t bbc = 0, ibc = 0, unused = 0;
    };
    std::vector<G> groups(ngroups);
    for (uint64_t g = 0; g < ngroups; ++g) {
        if (!Probe::clean(gfail, gdt_off + g * dsz, dsz)) {
            skip();
            continue;
        }
        const uint8_t *d = gdt.data() + g * dsz;
        Bytes buf(d, d + dsz);
        buf[0x1E] = 0;
        buf[0x1F] = 0;
        uint32_t c = crc(seed, le32b(uint32_t(g)));
        c = crc(c, buf);
        const bool ok = (c & 0xFFFF) == u16(d, 0x1E);
        rec("group_desc", ok);
        if (!ok)
            continue;
        auto hi = [&](size_t lo, size_t h) {
            return uint64_t(u32(d, lo)) | (dsz >= 64 ? uint64_t(u32(d, h)) << 32 : 0);
        };
        G &x = groups[g];
        x.ok = true;
        x.bb = hi(0x0, 0x20);
        x.ib = hi(0x4, 0x24);
        x.it = hi(0x8, 0x28);
        x.flags = u16(d, 0x12);
        x.bbc = uint32_t(u16(d, 0x18)) | (dsz >= 0x3C ? uint32_t(u16(d, 0x38)) << 16 : 0);
        x.ibc = uint32_t(u16(d, 0x1A)) | (dsz >= 0x40 ? uint32_t(u16(d, 0x3A)) << 16 : 0);
        x.unused = uint32_t(u16(d, 0x1C)) | (dsz >= 64 ? uint32_t(u16(d, 0x32)) << 16 : 0);
    }

    std::map<uint64_t, Inode> inodes;
    for (uint64_t g = 0; g < ngroups; ++g) {
        const G &x = groups[g];
        if (!x.ok)
            continue;
        if (!(x.flags & 0x2)) {
            Bytes b;
            if (!probe.read_clean(x.bb * bs, cpg / 8, b)) {
                skip();
            } else {
                uint32_t c = crc(seed, b);
                rec("block_bitmap", (dsz >= 0x3C ? c : (c & 0xFFFF)) == x.bbc);
            }
        }
        if (!(x.flags & 0x1)) {
            Bytes b;
            if (!probe.read_clean(x.ib * bs, ipg / 8, b)) {
                skip();
            } else {
                uint32_t c = crc(seed, b);
                rec("inode_bitmap", (dsz >= 0x40 ? c : (c & 0xFFFF)) == x.ibc);
            }
            long long used = (long long)ipg - (long long)x.unused;
            used = std::max(0LL, std::min((long long)ipg, used));
            if (!used)
                continue;
            Bytes tab;
            std::vector<Range> tfail;
            if (!probe.read(x.it * bs, uint64_t(used) * isz, tab, tfail)) {
                skip();
                continue;
            }
            for (long long i = 0; i < used; ++i) {
                if (!Probe::clean(tfail, x.it * bs + uint64_t(i) * isz, isz)) {
                    skip();
                    continue;
                }
                const uint8_t *p = tab.data() + uint64_t(i) * isz;
                if (std::all_of(p, p + isz, [](uint8_t c) { return c == 0; }))
                    continue;
                const uint64_t num = g * ipg + uint64_t(i) + 1;
                uint32_t iseed = crc(crc(seed, le32b(uint32_t(num))), p + 0x64, 4);
                Bytes head(p, p + 128);
                head[0x7C] = 0;
                head[0x7D] = 0;
                uint32_t c = crc(iseed, head);
                uint32_t stored = u16(p, 0x7C);
                if (isz > 128) {
                    const uint16_t extra = u16(p, 0x80);
                    const bool has_hi = extra >= 4;
                    Bytes tail(p + 128, p + isz);
                    if (has_hi) {
                        tail[0x82 - 128] = 0;
                        tail[0x83 - 128] = 0;
                        stored |= uint32_t(u16(p, 0x82)) << 16;
                    }
                    c = crc(c, tail);
                    if (!has_hi)
                        c &= 0xFFFF;
                } else {
                    c &= 0xFFFF;
                }
                const bool ok = c == stored;
                rec("inode", ok);
                if (ok)
                    inodes[num] = Inode{Bytes(p, p + isz), iseed};
            }
        }
    }

    /* extent-tree blocks (any inode, depth > 0) and linear directory blocks (directories without INDEX) */
    for (const auto &kv : inodes) {
        const Bytes &ino = kv.second.ino;
        const uint32_t iseed = kv.second.iseed;
        const uint16_t mode = u16(ino.data(), 0);
        const uint32_t flags = u32(ino.data(), 0x20);
        if (!(flags & 0x80000) || u16(ino.data(), 0x28) != 0xF30A)
            continue;
        const bool is_dir = (mode & 0xF000) == 0x4000;
        const bool want_dir_blocks = is_dir && !(flags & 0x1000);
        std::vector<std::pair<uint64_t, uint64_t>> leaves;

        std::function<void(const Bytes &, int, bool, uint64_t)> walk = [&](const Bytes &node, int depth, bool child,
                                                                              uint64_t from_block) {
            const uint8_t *n = node.data();
            const uint16_t ent = u16(n, 2), mx = u16(n, 4), dep = u16(n, 6);
            if (child) {
                const uint64_t tail_off = 12 + 12 * uint64_t(mx);
                const bool okx = u16(n, 0) == 0xF30A && tail_off + 4 <= bs &&
                                 crc(iseed, n, size_t(tail_off)) == u32(n, size_t(tail_off));
                rec("extent_block", okx);
                (void)from_block;
                if (!okx)
                    return;
            }
            if (depth > 8)
                return;
            for (unsigned e = 0; e < std::min(ent, mx); ++e) {
                const size_t o = 12 + 12 * size_t(e);
                if (o + 12 > node.size())
                    break; /* an entry past the node (only a corrupt header can say so) */
                if (dep == 0) {
                    const uint16_t ln = u16(n, o + 4);
                    if (ln > 32768)
                        continue; /* uninitialised extent */
                    leaves.emplace_back(uint64_t(u32(n, o + 8)) | (uint64_t(u16(n, o + 6)) << 32), ln);
                } else {
                    const uint64_t c = uint64_t(u32(n, o + 4)) | (uint64_t(u16(n, o + 8)) << 32);
                    if (c * bs + bs <= probe.size) {
                        Bytes blk;
                        if (!probe.read_clean(c * bs, bs, blk))
                            skip();
                        else
                            walk(blk, depth + 1, true, c);
                    }
                }
            }
        };
        walk(Bytes(ino.begin() + 0x28, ino.begin() + 0x28 + 60), 0, false, 0);
        if (want_dir_blocks) {
            for (const auto &lf : leaves) {
                for (uint64_t b = lf.first; b < lf.first + lf.second; ++b) {
                    if (b * bs + bs > probe.size)
                        continue;
                    Bytes blk;
                    if (!probe.read_clean(b * bs, bs, blk)) {
                        skip();
                        continue;
                    }
                    const uint8_t *t = blk.data() + bs - 12;
                    const bool okd = u32(t, 0) == 0 && u16(t, 4) == 12 && t[7] == 0xDE &&
                                     crc(iseed, blk.data(), size_t(bs - 12)) == u32(t, 8);
                    rec("dir_block", okd);
                }
            }
        }
    }
    return res;
}

/* ------------------------------------------------------------------ parity */

Parity parity_consistency(const std::vector<SourcePtr> &members, uint64_t data_start, uint64_t chunk, uint64_t rows) {
    Parity p;
    p.attempted = true;
    const uint64_t n_rows = std::min<uint64_t>(rows, PARITY_ROWS);
    uint64_t consistent = 0;
    bool have_bad = false;
    uint64_t first_bad = 0;
    for (uint64_t r = 0; r < n_rows; ++r) {
        Bytes acc(chunk, 0);
        for (const SourcePtr &m : members) {
            const uint64_t off = data_start + r * chunk;
            if (off + chunk > m->size()) {
                p.rows_checked = r;
                p.rows_consistent = consistent;
                p.ok = false;
                p.detail = "short read on stripe row " + std::to_string(r);
                return p;
            }
            PartialRead pr = m->read_partial(off, size_t(chunk));
            if (!pr.failures.empty() || pr.data.size() != chunk) {
                p.rows_checked = r;
                p.rows_consistent = consistent;
                p.ok = false;
                p.detail = "short read on stripe row " + std::to_string(r);
                return p;
            }
            for (uint64_t k = 0; k < chunk; ++k)
                acc[k] ^= pr.data[k];
        }
        if (std::all_of(acc.begin(), acc.end(), [](uint8_t c) { return c == 0; }))
            ++consistent;
        else if (!have_bad) {
            have_bad = true;
            first_bad = r;
        }
    }
    p.rows_checked = n_rows;
    p.rows_consistent = consistent;
    p.ok = consistent == n_rows;
    p.detail = have_bad ? "first inconsistent stripe row " + std::to_string(first_bad) : "";
    return p;
}

/* ------------------------------------------------------------------ the record */

static Json int_list(const std::vector<int> &v) {
    Json a = Json::array();
    for (int x : v)
        a.push_back(x);
    return a;
}

std::string py_int_lists_repr(const std::vector<std::vector<int>> &v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i)
            s += ", ";
        s += "[";
        for (size_t j = 0; j < v[i].size(); ++j) {
            if (j)
                s += ", ";
            s += std::to_string(v[i][j]);
        }
        s += "]";
    }
    return s + "]";
}

Json Record::json() const {
    Json o = Json::object();
    o["method"] = METHOD;
    o["slot_source"] = SLOT_SOURCE;
    o["accepted"] = accepted;
    o["slots"] = has_slots ? int_list(slots) : Json();
    o["reason"] = reason;
    if (has_counts) {
        o["n_inputs"] = static_cast<unsigned long long>(n_inputs);
        o["num_members"] = num_members;
    }
    Json cs = Json::array();
    for (const Candidate &c : candidates) {
        Json e = Json::object();
        e["slots"] = int_list(c.slots);
        e["attempted"] = c.attempted;
        e["passed"] = c.passed;
        e["failed"] = c.failed;
        e["unreadable"] = c.unreadable;
        e["consistent"] = c.consistent;
        e["stop"] = c.stop;
        cs.push_back(e);
    }
    o["candidates"] = cs;
    Json p = Json::object();
    p["attempted"] = parity.attempted;
    if (parity.attempted) {
        p["rows_checked"] = static_cast<unsigned long long>(parity.rows_checked);
        p["rows_consistent"] = static_cast<unsigned long long>(parity.rows_consistent);
        p["ok"] = parity.ok;
        p["detail"] = parity.detail;
    } else {
        p["skip_reason"] = parity.skip_reason;
    }
    o["parity"] = p;
    if (has_slot_of_input) {
        Json m = Json::object();
        for (const auto &kv : slot_of_input)
            m[std::to_string(kv.first)] = kv.second;
        o["slot_of_input"] = m;
    }
    return o;
}

Record not_reached(const std::string &reason) {
    Record r;
    r.reason = reason;
    r.parity.attempted = false;
    r.parity.skip_reason = "not reached";
    return r;
}

static std::string level_name(Level l) {
    switch (l) {
    case Level::LINEAR: return "LINEAR";
    case Level::RAID0: return "RAID0";
    case Level::RAID1: return "RAID1";
    case Level::RAID3: return "RAID3";
    case Level::RAID4: return "RAID4";
    case Level::RAID5: return "RAID5";
    case Level::RAID6: return "RAID6";
    case Level::RAID10: return "RAID10";
    }
    return "RAID" + std::to_string(static_cast<int>(l));
}

static void permutations(int n, size_t k, std::vector<int> &cur, std::vector<bool> &used,
                         std::vector<std::vector<int>> &out) {
    if (cur.size() == k) {
        out.push_back(cur);
        return;
    }
    for (int s = 0; s < n; ++s) {
        if (used[s])
            continue;
        used[s] = true;
        cur.push_back(s);
        permutations(n, k, cur, used, out);
        cur.pop_back();
        used[s] = false;
    }
}

Record infer_slots(size_t k, int num_members, Level level,
                   const std::function<SourcePtr(const std::vector<int> &)> &open_candidate, uint64_t volume_size,
                   const std::function<Parity()> &parity) {
    Record rec;
    rec.has_counts = true;
    rec.n_inputs = k;
    rec.num_members = num_members;
    rec.parity.attempted = false;
    rec.parity.skip_reason = "";
    const std::string lname = level_name(level);
    if (level == Level::RAID1) {
        rec.reason = "RAID1 copies carry the same bytes in every slot: no checksum can tell an assignment apart";
        return rec;
    }
    if (k == 0 || int(k) > num_members) {
        rec.reason = std::to_string(k) + " inputs for a " + std::to_string(num_members) + "-member volume";
        return rec;
    }
    uint64_t n_assign = 1;
    for (size_t i = 0; i < k; ++i)
        n_assign *= uint64_t(num_members - int(i));
    if (n_assign > MAX_ASSIGNMENTS) {
        rec.reason = std::to_string(n_assign) + " assignments exceed the limit of " + std::to_string(MAX_ASSIGNMENTS);
        return rec;
    }

    std::vector<std::vector<int>> all, consistent;
    std::vector<int> cur;
    std::vector<bool> used(size_t(num_members), false);
    permutations(num_members, k, cur, used, all);
    (void)volume_size;
    for (const auto &slots : all) {
        SourcePtr st = open_candidate(slots);
        Ext4Result r = ext4_checks(*st);
        Candidate c;
        c.slots = slots;
        c.attempted = r.attempted;
        c.passed = r.passed;
        c.failed = r.failed;
        c.unreadable = r.unreadable;
        c.consistent = r.sb_verified && r.failed == 0;
        c.stop = r.stop;
        rec.candidates.push_back(c);
        if (c.consistent)
            consistent.push_back(slots);
    }

    if (level == Level::RAID5 && int(k) == num_members) {
        rec.parity = parity();
    } else if (level == Level::RAID5) {
        rec.parity.attempted = false;
        rec.parity.skip_reason = std::to_string(num_members - int(k)) + " of " + std::to_string(num_members) +
                                 " slots absent: no redundancy left to check";
    } else {
        rec.parity.attempted = false;
        rec.parity.skip_reason = lname + " has no parity";
    }

    const std::string summary = std::to_string(rec.candidates.size()) + " assignments tried, " +
                                std::to_string(consistent.size()) +
                                " consistent (superblock verifies and no attempted ext4 metadata checksum fails)";
    if (consistent.size() != 1) {
        rec.reason = summary + (consistent.empty() ? "; no verified assignment" : "");
        if (consistent.size() > 1)
            rec.reason += "; ambiguous: " + py_int_lists_repr(consistent);
        return rec;
    }
    /* every other assignment must be contradicted (a failing check): one that reads nothing checkable
     * could be a wrong placement whose parity chunks equal the data they stand for */
    std::vector<std::vector<int>> uncontradicted;
    for (const Candidate &c : rec.candidates)
        if (!c.consistent && c.failed == 0)
            uncontradicted.push_back(c.slots);
    if (!uncontradicted.empty()) {
        rec.reason = summary + "; not every other assignment is contradicted: " + py_int_lists_repr(uncontradicted) +
                     " fail no checksum (nothing they can read disagrees)";
        return rec;
    }
    if (rec.parity.attempted && !rec.parity.ok) {
        rec.reason = summary + "; parity inconsistent on " +
                     std::to_string(rec.parity.rows_checked - rec.parity.rows_consistent) + " of " +
                     std::to_string(rec.parity.rows_checked) + " stripe rows (" + rec.parity.detail + ")";
        return rec;
    }
    rec.accepted = true;
    rec.has_slots = true;
    rec.slots = consistent[0];
    rec.reason = summary;
    return rec;
}

} // namespace infer
} // namespace imsm
} // namespace tsk_raid
