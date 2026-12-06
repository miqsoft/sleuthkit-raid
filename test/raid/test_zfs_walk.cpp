/* zfs_walk unit tests (the evidence-only ZFS file-tree walks). Tag [zfs_walk].
 *
 * 1. helpers against Python semantics: bytes.decode("utf-8", "replace"), zle_decompress,
 *    lz4 (ZFS framing) and lz4_decompress_truncated;
 * 2. a synthetic RAID-Z pool built here (GPT members, XDR vdev labels, an uberblock, MOS ->
 *    object directory -> DSL dir -> dataset -> ZPL objset -> master node -> ROOT -> micro and fat
 *    ZAP directories, files with indirect trees, a hole, an embedded block, an LZ4 indirect block,
 *    an unlinked (orphan) file, ditto copies at different rotations), walked through the CLI entry
 *    point (zfs_read_file with --opt walk=all_files) on survivor sets. The expected outputs are
 *    the Dissect extension's ZFS readers' own outputs on these very images, a cross-check
 *    against our other implementation, not an independent reference (the survivor-read reader, the LZ4-prefix reader, and the parse-form readers,
 *    raidz and raidz_e2), run once (gen: RAID_TEST_KEEP=1 keeps the images) and
 *    embedded below as JSON;
 * 3. the argument contract: unknown --opt keys and form mixes are Refusals (stage "arguments").
 *
 * Temp files go under $RAID_TEST_TMPDIR (default "."), never /tmp.
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/json.hpp"
#include "tsk/raid/raidz.hpp"
#include "tsk/raid/zfs_walk.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

using namespace tsk_raid;
using namespace tsk_raid::raidz;
using Bytes = std::vector<uint8_t>;

namespace {

std::string tmpdir() {
    const char *t = std::getenv("RAID_TEST_TMPDIR");
    return t && *t ? t : ".";
}

struct SplitMix {
    uint64_t s;
    explicit SplitMix(uint64_t seed) : s(seed) {}
    uint64_t next() {
        uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
};

void put_le(Bytes &b, size_t off, uint64_t v, int n) {
    for (int k = 0; k < n; k++)
        b[off + size_t(k)] = uint8_t(v >> (8 * k));
}

/* ---- XDR nvlist encoder and vdev label (as test_zfs.cpp builds them) */
struct NvEnc {
    Bytes b;
    void u32(uint32_t v) {
        for (int k = 3; k >= 0; k--)
            b.push_back(uint8_t(v >> (8 * k)));
    }
    void u64(uint64_t v) {
        u32(uint32_t(v >> 32));
        u32(uint32_t(v));
    }
    void str(const std::string &s) {
        u32(uint32_t(s.size()));
        b.insert(b.end(), s.begin(), s.end());
        while (b.size() % 4)
            b.push_back(0);
    }
};
struct NvPair {
    std::string name;
    uint32_t type, nelem;
    Bytes value;
};
Bytes nv_body(const std::vector<NvPair> &pairs) {
    NvEnc e;
    e.u32(0);
    e.u32(1);
    for (const auto &p : pairs) {
        NvEnc body;
        body.str(p.name);
        body.u32(p.type);
        body.u32(p.nelem);
        body.b.insert(body.b.end(), p.value.begin(), p.value.end());
        e.u32(uint32_t(body.b.size() + 8));
        e.u32(uint32_t(body.b.size() + 8));
        e.b.insert(e.b.end(), body.b.begin(), body.b.end());
    }
    e.u32(0);
    e.u32(0);
    return e.b;
}
NvPair nv_u64(const std::string &n, uint64_t v) {
    NvEnc e;
    e.u64(v);
    return {n, 8, 1, e.b};
}
NvPair nv_str(const std::string &n, const std::string &v) {
    NvEnc e;
    e.str(v);
    return {n, 9, 1, e.b};
}
NvPair nv_list(const std::string &n, const std::vector<NvPair> &l) { return {n, 19, 1, nv_body(l)}; }
NvPair nv_lists(const std::string &n, const std::vector<std::vector<NvPair>> &ls) {
    Bytes v;
    for (const auto &l : ls) {
        const Bytes x = nv_body(l);
        v.insert(v.end(), x.begin(), x.end());
    }
    return {n, 20, uint32_t(ls.size()), v};
}
uint64_t child_guid(int d) { return 5000 + uint64_t(d) * 11; }

Bytes make_label(int devidx, int dcols, int nparity, int ashift, uint64_t txg, const Bytes &rootbp,
                 bool draid = false) {
    std::vector<std::vector<NvPair>> kids;
    for (int d = 0; d < dcols; d++)
        kids.push_back({nv_u64("id", uint64_t(d)), nv_u64("guid", child_guid(d)), nv_str("type", "disk")});
    std::vector<NvPair> vt = {nv_str("type", draid ? "draid" : "raidz"), nv_u64("guid", 77),
                              nv_u64("nparity", uint64_t(nparity)), nv_u64("ashift", uint64_t(ashift))};
    if (draid) /* label-fallback test: the dRAID geometry keys the parse form's dRAID reader reads off every label */
        for (const auto &kv : std::vector<std::pair<const char *, uint64_t>>{
                 {"draid_ndata", uint64_t(dcols - nparity)}, {"draid_nspares", 0}, {"draid_ngroups", 1}})
            vt.push_back(nv_u64(kv.first, kv.second));
    vt.push_back(nv_lists("children", kids));
    const std::vector<NvPair> cfg = {
        nv_u64("version", 5000), nv_str("name", "tank"), nv_u64("pool_guid", 0xC0FFEE1234ULL),
        nv_u64("top_guid", 77), /* a real label names its top-level vdev (= vdev_tree.guid) */
        nv_u64("guid", child_guid(devidx)), nv_list("vdev_tree", vt)};
    Bytes nv = {1, 1, 0, 0};
    const Bytes body = nv_body(cfg);
    nv.insert(nv.end(), body.begin(), body.end());
    Bytes label(256 * 1024, 0);
    std::copy(nv.begin(), nv.end(), label.begin() + 16 * 1024);
    const size_t o = 128 * 1024 + 2 * (size_t(1) << std::max(ashift, 10)); /* slot 2 */
    put_le(label, o, 0x00bab10c, 8);
    put_le(label, o + 8, 5000, 8);
    put_le(label, o + 16, txg, 8);
    put_le(label, o + 24, 0xABCDEF, 8);
    put_le(label, o + 32, 1577836800 + txg, 8);
    std::copy(rootbp.begin(), rootbp.end(), label.begin() + long(o + 40));
    /* an older uberblock (txg - 3) at slot 0 whose rootbp is garbage: never chosen */
    put_le(label, 128 * 1024, 0x00bab10c, 8);
    put_le(label, 128 * 1024 + 16, txg - 3, 8);
    return label;
}

/* ---- the pool builder */
struct Pool {
    int dcols, nparity, ashift;
    std::map<int, Bytes> vdev;
    uint64_t next = 0;
    uint64_t txg = 10;
    Pool(int d, int p, int a, uint64_t bytes) : dcols(d), nparity(p), ashift(a) {
        for (int k = 0; k < d; k++)
            vdev[k].assign(bytes, 0);
    }
    void write_row(const RaidzMap &rm, const Bytes &phys) {
        uint64_t pos = 0;
        for (const auto &c : rm.data_columns()) {
            for (uint64_t i = 0; i < c.size; i++)
                vdev[c.devidx][c.offset + i] = pos + i < phys.size() ? phys[pos + i] : 0;
            pos += c.size;
        }
        const uint64_t psz = rm.columns[0].size;
        for (int p = 0; p < rm.nparity; p++) {
            const uint8_t mul = p == 0 ? 1 : p == 1 ? 2 : 4;
            Bytes acc(psz, 0);
            for (const auto &c : rm.data_columns()) {
                if (p > 0)
                    for (auto &x : acc)
                        x = gf_mul(x, mul);
                for (uint64_t i = 0; i < c.size; i++)
                    acc[i] ^= vdev[c.devidx][c.offset + i];
            }
            const auto &pc = rm.columns[size_t(p)];
            std::copy(acc.begin(), acc.end(), vdev[pc.devidx].begin() + long(pc.offset));
        }
    }
    /* store `phys` (padded to 512) as `ndva` ditto copies; the blkptr's 128 bytes */
    Bytes put(Bytes phys, uint64_t lsize, int compress, int type, int level, int ndva, int skip_sectors = 0) {
        while (phys.size() % 512)
            phys.push_back(0);
        const uint64_t psize = phys.size(), sector = uint64_t(1) << ashift;
        const uint64_t ap = (psize + sector - 1) / sector * sector;
        Bytes bp(128, 0);
        for (int d = 0; d < ndva; d++) {
            next += uint64_t(skip_sectors) * sector;
            const uint64_t off = next;
            RaidzMap rm = compute_row_map(off, ap, ashift, dcols, nparity);
            write_row(rm, phys);
            const uint64_t asz = compute_row_asize(ap, ashift, dcols, nparity);
            next += asz;
            put_le(bp, size_t(16 * d), (asz >> 9) & 0xFFFFFF, 8);
            put_le(bp, size_t(16 * d + 8), off >> 9, 8);
        }
        const uint64_t prop = ((lsize / 512 - 1) & 0xFFFF) | (((psize / 512 - 1) & 0xFFFF) << 16) |
                              (uint64_t(compress) << 32) | (uint64_t(7) << 40) | (uint64_t(type) << 48) |
                              (uint64_t(level) << 56) | (uint64_t(1) << 63);
        put_le(bp, 48, prop, 8);
        put_le(bp, 80, txg, 8);
        put_le(bp, 88, 1, 8);
        const CksumWords ck = fletcher4(phys.data(), phys.size());
        for (int i = 0; i < 4; i++)
            put_le(bp, size_t(96 + 8 * i), ck[size_t(i)], 8);
        return bp;
    }
};

/* an embedded blkptr carrying `data` uncompressed (<= 112 bytes) */
Bytes embedded_bp(const Bytes &data, int type) {
    Bytes bp(128, 0);
    Bytes pl = data;
    pl.resize(112, 0);
    size_t k = 0;
    for (int w = 0; w < 16; w++) {
        if (w == 6 || w == 10)
            continue;
        std::copy(pl.begin() + long(k), pl.begin() + long(k + 8), bp.begin() + 8 * w);
        k += 8;
    }
    const uint64_t prop = uint64_t(data.size() - 1) | (uint64_t(data.size() - 1) << 25) | (uint64_t(2) << 32) |
                          (uint64_t(1) << 39) | (uint64_t(type) << 48) | (uint64_t(1) << 63);
    put_le(bp, 48, prop, 8);
    put_le(bp, 80, 10, 8);
    return bp;
}

Bytes lz4_literal(const Bytes &d) {
    Bytes s;
    const size_t n = d.size();
    s.push_back(uint8_t((n >= 15 ? 15 : n) << 4));
    if (n >= 15) {
        size_t r = n - 15;
        while (r >= 255) {
            s.push_back(255);
            r -= 255;
        }
        s.push_back(uint8_t(r));
    }
    s.insert(s.end(), d.begin(), d.end());
    Bytes out = {uint8_t(s.size() >> 24), uint8_t(s.size() >> 16), uint8_t(s.size() >> 8), uint8_t(s.size())};
    out.insert(out.end(), s.begin(), s.end());
    return out;
}

/* dnode_phys_t */
Bytes dnode(int type, int indblkshift, int nlevels, const std::vector<Bytes> &bps, int bonustype, const Bytes &bonus,
            uint64_t datablksz, uint64_t maxblkid) {
    Bytes d(512, 0);
    d[0] = uint8_t(type);
    d[1] = uint8_t(indblkshift);
    d[2] = uint8_t(nlevels);
    d[3] = uint8_t(bps.size());
    d[4] = uint8_t(bonustype);
    put_le(d, 8, datablksz / 512, 2);
    put_le(d, 10, bonus.size(), 2);
    put_le(d, 16, maxblkid, 8);
    for (size_t i = 0; i < bps.size(); i++)
        std::copy(bps[i].begin(), bps[i].end(), d.begin() + long(64 + 128 * i));
    std::copy(bonus.begin(), bonus.end(), d.begin() + long(64 + 128 * bps.size()));
    return d;
}

Bytes micro_zap(const std::vector<std::pair<std::string, uint64_t>> &ents, size_t size) {
    Bytes b(size, 0);
    put_le(b, 0, (uint64_t(1) << 63) + 3, 8);
    size_t o = 64;
    for (const auto &e : ents) {
        put_le(b, o, e.second, 8);
        std::memcpy(&b[o + 14], e.first.data(), e.first.size());
        o += 64;
    }
    return b;
}

/* a fat ZAP of 2 blocks of 1 << bs bytes: header (embedded pointer table -> leaf 1), one leaf */
std::pair<Bytes, Bytes> fat_zap(const std::vector<std::pair<std::string, uint64_t>> &ents, int bs) {
    const size_t B = size_t(1) << bs;
    Bytes h(B, 0);
    put_le(h, 0, (uint64_t(1) << 63) + 1, 8);
    put_le(h, 8, 0x2F52AB2ABULL, 8);
    put_le(h, 32, 1, 8); /* zt_shift */
    put_le(h, 72, ents.size(), 8);
    const size_t base = (size_t(1) << (bs - 4)) * 8;
    put_le(h, base, 1, 8);
    put_le(h, base + 8, 1, 8);
    Bytes l(B, 0);
    put_le(l, 0, uint64_t(1) << 63, 8);
    const size_t n_hash = size_t(1) << (bs - 5), cb = 48 + 2 * n_hash;
    size_t next = 0;
    auto chunk = [&](size_t i) { return cb + i * 24; };
    auto put_array = [&](const Bytes &data) {
        const size_t first = next;
        size_t k = 0;
        while (k < data.size() || k == 0) {
            const size_t c = chunk(next++);
            l[c] = 251;
            for (size_t j = 0; j < 21 && k + j < data.size(); j++)
                l[c + 1 + j] = data[k + j];
            k += 21;
            put_le(l, c + 22, k < data.size() ? next : 0xFFFF, 2);
        }
        return first;
    };
    for (const auto &e : ents) {
        const size_t ec = next++;
        Bytes nm(e.first.begin(), e.first.end());
        nm.push_back(0);
        Bytes val(8);
        for (int k = 0; k < 8; k++)
            val[size_t(k)] = uint8_t(e.second >> (8 * (7 - k)));
        const size_t na = put_array(nm), va = put_array(val);
        const size_t c = chunk(ec);
        l[c] = 252;
        l[c + 1] = 8;
        put_le(l, c + 4, na, 2);
        put_le(l, c + 6, nm.size(), 2);
        put_le(l, c + 8, va, 2);
        put_le(l, c + 10, 1, 2);
    }
    return {h, l};
}

Bytes sa_bonus(uint64_t size) {
    Bytes b(24, 0);
    put_le(b, 0, 0x2F505A, 4);
    put_le(b, 4, 1 << 10, 2); /* hdrsz 8 */
    put_le(b, 8, 0100644, 8);
    put_le(b, 16, size, 8);
    return b;
}

Bytes rnd(size_t n, uint64_t seed) {
    SplitMix g(seed);
    Bytes b(n);
    for (auto &x : b)
        x = uint8_t(g.next());
    return b;
}

void write_member(const std::string &path, const Bytes &vdev, uint64_t part_bytes, const Bytes &label) {
    const uint64_t part_off = 2048 * 512;
    Bytes head(part_off, 0);
    std::memcpy(&head[512], "EFI PART", 8);
    put_le(head, 512 + 72, 2, 8);
    put_le(head, 512 + 80, 128, 4);
    put_le(head, 512 + 84, 128, 4);
    for (int i = 0; i < 16; i++)
        head[1024 + size_t(i)] = uint8_t(0xA0 + i);
    put_le(head, 1024 + 32, 2048, 8);
    put_le(head, 1024 + 40, 2048 + part_bytes / 512 - 1, 8);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char *>(head.data()), long(head.size()));
    f.write(reinterpret_cast<const char *>(label.data()), long(label.size()));
    f.write(reinterpret_cast<const char *>(label.data()), long(label.size()));
    Bytes pad(4 * 1024 * 1024 - 2 * label.size(), 0);
    f.write(reinterpret_cast<const char *>(pad.data()), long(pad.size()));
    f.write(reinterpret_cast<const char *>(vdev.data()), long(vdev.size()));
    Bytes tail(part_bytes - 4 * 1024 * 1024 - vdev.size(), 0);
    f.write(reinterpret_cast<const char *>(tail.data()), long(tail.size()));
}

/* Label fallback: a member laid out end to end as `zpool create` does -- primary and backup GPT with real
 * CRC32s (partition 1 at LBA 2048, `part_bytes` long; 1 MiB after it for the backup GPT), the four labels L0, L1
 * (start) and L2, L3 (end of the partition), each config region sealed with ZFS's SHA-256 label checksum whose
 * verifier is the region's own vdev offset (zio_checksum_label_verifier). */
uint32_t crc32_ieee(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

Bytes sealed_label(Bytes label, uint64_t label_vdev_offset) {
    const size_t r = 16 * 1024, n = 112 * 1024;
    put_le(label, r + n - 40, 0x0210DA7AB10C7A11ULL, 8);
    for (int k = 0; k < 4; k++)
        put_le(label, r + n - 32 + size_t(8 * k), k == 0 ? label_vdev_offset + r : 0, 8);
    const CksumWords w = sha256_words(label.data() + r, n);
    for (int k = 0; k < 4; k++)
        put_le(label, r + n - 32 + size_t(8 * k), w[size_t(k)], 8);
    return label;
}

void write_member_full(const std::string &path, const Bytes &vdev, uint64_t part_bytes, const Bytes &label) {
    const uint64_t part_off = 2048 * 512, isz = part_off + part_bytes + 1024 * 1024, last = isz / 512 - 1;
    Bytes img(isz, 0);
    Bytes arr(128 * 128, 0);
    for (int i = 0; i < 16; i++)
        arr[size_t(i)] = uint8_t(0xA0 + i);
    put_le(arr, 32, 2048, 8);
    put_le(arr, 40, 2048 + part_bytes / 512 - 1, 8);
    auto header = [&](uint64_t my, uint64_t alt, uint64_t elba) {
        Bytes h(512, 0);
        std::memcpy(&h[0], "EFI PART", 8);
        put_le(h, 8, 0x00010000, 4);
        put_le(h, 12, 92, 4);
        put_le(h, 24, my, 8);
        put_le(h, 32, alt, 8);
        put_le(h, 40, 34, 8);
        put_le(h, 48, last - 33, 8);
        put_le(h, 72, elba, 8);
        put_le(h, 80, 128, 4);
        put_le(h, 84, 128, 4);
        put_le(h, 88, crc32_ieee(arr.data(), arr.size()), 4);
        put_le(h, 16, crc32_ieee(h.data(), 92), 4);
        return h;
    };
    auto put = [&](uint64_t off, const Bytes &b) { std::copy(b.begin(), b.end(), img.begin() + long(off)); };
    put(512, header(1, last, 2));
    put(1024, arr);
    put((last - 32) * 512, arr);
    put(last * 512, header(last, 1, last - 32));
    const uint64_t L = 256 * 1024;
    put(part_off, sealed_label(label, 0));
    put(part_off + L, sealed_label(label, L));
    put(part_off + 4 * 1024 * 1024, vdev);
    put(part_off + part_bytes - 2 * L, sealed_label(label, part_bytes - 2 * L));
    put(part_off + part_bytes - L, sealed_label(label, part_bytes - L));
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char *>(img.data()), long(img.size()));
}

/* The fixture pool. Objects of the ZPL objset: 1 master node (micro-ZAP), 2 ROOT (micro-ZAP:
 * a.bin, sub), 3 a.bin (20 x 4 KiB blocks, nlevels 2, 3 L1s; blkid 5 a hole; L1 #0 LZ4),
 * (L1 #0 is a single copy, so the union cannot rescue it and the LZ4 prefix route is taken), 4 sub (fat ZAP: b.bin, c.bin), 5 b.bin (one 512-byte block), 6 c.bin (embedded), 7 an
 * unlinked plain file (one 1 KiB block). MOS: 1 object directory, 2 DSL dir, 3 DSL dataset. */
std::vector<std::string> build_pool(const std::string &tag, int dcols, int nparity, bool full = false,
                                    bool draid = false) {
    Pool P(dcols, nparity, 9, 1024 * 1024);
    auto t = [](int ty) { return uint64_t(ty) << 60; };
    /* a.bin */
    std::vector<Bytes> l0;
    for (int b = 0; b < 20; b++)
        l0.push_back(b == 5 ? Bytes(128, 0) : P.put(rnd(4096, 100 + uint64_t(b)), 4096, 2, 19, 0, 1));
    std::vector<Bytes> l1;
    for (int k = 0; k < 3; k++) {
        Bytes ind(1024, 0);
        for (int i = 0; i < 8 && k * 8 + i < 20; i++)
            std::copy(l0[size_t(k * 8 + i)].begin(), l0[size_t(k * 8 + i)].end(), ind.begin() + 128 * i);
        l1.push_back(k == 0 ? P.put(lz4_literal(ind), 1024, 15, 19, 1, 1, 1) : P.put(ind, 1024, 2, 19, 1, 2, 1));
    }
    const Bytes a_dn = dnode(19, 10, 2, l1, 44, sa_bonus(20 * 4096 - 1000), 4096, 19);
    const Bytes b_dn = dnode(19, 10, 1, {P.put(rnd(512, 7), 512, 2, 19, 0, 1)}, 44, sa_bonus(300), 512, 0);
    const Bytes c_dn = dnode(19, 10, 1, {embedded_bp(rnd(100, 8), 19)}, 44, sa_bonus(100), 512, 0);
    const Bytes o_dn = dnode(19, 10, 1, {P.put(rnd(1024, 9), 1024, 2, 19, 0, 1)}, 44, sa_bonus(1024), 1024, 0);
    auto fz = fat_zap({{"b.bin", t(8) | 5}, {"c.bin", t(8) | 6}}, 10);
    const Bytes sub_dn = dnode(20, 10, 1, {P.put(fz.first, 1024, 2, 20, 0, 2), P.put(fz.second, 1024, 2, 20, 0, 2)}, 0, {},
                               1024, 1);
    const Bytes root_dn =
        dnode(20, 10, 1, {P.put(micro_zap({{"a.bin", t(8) | 3}, {"sub", t(4) | 4}}, 512), 512, 2, 20, 0, 2)}, 0, {}, 512, 0);
    const Bytes master_dn = dnode(21, 10, 1, {P.put(micro_zap({{"ROOT", 2}}, 512), 512, 2, 21, 0, 2)}, 0, {}, 512, 0);
    Bytes dblk(4096, 0);
    const std::vector<Bytes> objs = {Bytes(512, 0), master_dn, root_dn, a_dn, sub_dn, b_dn, c_dn, o_dn};
    for (size_t i = 0; i < objs.size(); i++)
        std::copy(objs[i].begin(), objs[i].end(), dblk.begin() + long(512 * i));
    const Bytes dblk_bp = P.put(dblk, 4096, 2, 10, 0, 2);
    Bytes mind(1024, 0);
    std::copy(dblk_bp.begin(), dblk_bp.end(), mind.begin());
    const Bytes meta_l1 = P.put(mind, 1024, 2, 10, 1, 3);
    Bytes os(1024, 0);
    const Bytes md = dnode(10, 10, 2, {meta_l1}, 0, {}, 4096, 0);
    std::copy(md.begin(), md.end(), os.begin());
    put_le(os, 704, 2, 8);
    const Bytes fs_bp = P.put(os, 1024, 2, 11, 0, 3);
    /* MOS */
    const Bytes objdir = dnode(1, 10, 1, {P.put(micro_zap({{"root_dataset", 2}}, 512), 512, 2, 1, 0, 3)}, 0, {}, 512, 0);
    Bytes ddb(256, 0);
    put_le(ddb, 8, 3, 8);
    const Bytes dsl_dir = dnode(12, 10, 0, {}, 12, ddb, 512, 0);
    Bytes dsb(320, 0);
    std::copy(fs_bp.begin(), fs_bp.end(), dsb.begin() + 128);
    const Bytes dsl_ds = dnode(16, 10, 0, {}, 16, dsb, 512, 0);
    Bytes mblk(4096, 0);
    const std::vector<Bytes> mobjs = {Bytes(512, 0), objdir, dsl_dir, dsl_ds};
    for (size_t i = 0; i < mobjs.size(); i++)
        std::copy(mobjs[i].begin(), mobjs[i].end(), mblk.begin() + long(512 * i));
    const Bytes mos_dblk = P.put(mblk, 4096, 2, 10, 0, 3);
    Bytes mos(1024, 0);
    const Bytes mmd = dnode(10, 10, 1, {mos_dblk}, 0, {}, 4096, 0);
    std::copy(mmd.begin(), mmd.end(), mos.begin());
    put_le(mos, 704, 1, 8);
    const Bytes root_bp = P.put(mos, 1024, 2, 11, 0, 3);
    std::vector<std::string> paths;
    for (int d = 0; d < dcols; d++) {
        const std::string p = tmpdir() + "/zfs_walk_" + tag + "_disk" + std::to_string(d) + ".raw";
        if (full) /* label fallback */
            write_member_full(p, P.vdev[d], 8 * 1024 * 1024, make_label(d, dcols, nparity, 9, P.txg, root_bp, draid));
        else
            write_member(p, P.vdev[d], 8 * 1024 * 1024, make_label(d, dcols, nparity, 9, P.txg, root_bp));
        paths.push_back(p);
    }
    return paths;
}

struct Run {
    FileResult fr;
    std::string walk_out;
};

Run walk(const std::vector<std::string> &imgs, const std::vector<int> &held, std::map<std::string, std::string> opts,
         std::vector<std::string> maps = {}) {
    Request req;
    req.format = "zfs";
    for (int i : held)
        req.images.push_back(imgs[size_t(i)]);
    req.mapfiles = maps.empty() ? std::vector<std::string>(req.images.size(), "-") : maps;
    req.opts = std::move(opts);
    req.opts["walk"] = "all_files";
    Run r;
    r.fr = zfs_read_file(req);
    if (req.opts.count("walk_out")) {
        std::ifstream f(req.opts.at("walk_out"));
        std::stringstream s;
        s << f.rdbuf();
        r.walk_out = s.str();
    }
    return r;
}

std::string sha_hex(const uint8_t *p, size_t n) {
    auto d = sha256(p, n);
    static const char *H = "0123456789abcdef";
    std::string s;
    for (uint8_t x : d) {
        s += H[x >> 4];
        s += H[x & 15];
    }
    return s;
}

/* the fields of a survivor-read-form meta the Dissect reference pins: per-file path / object / failed /
 * routes / column_partial / span sha256, plus the walk's own account */
Json summary(const FileResult &fr) {
    const Json &m = fr.stats;
    Json s = Json::object();
    for (const char *k : {"walk_reached", "stop_reason", "txg", "n_named_files", "n_orphan_files", "orphan_route",
                          "route_totals", "blob_bytes", "union_rescues", "union_failed", "union_checksum_rejected",
                          "n_directory_problems", "head_dsobj"})
        s[k] = m.has(k) ? m.at(k) : Json("<absent>");
    Json files = Json::array();
    for (const auto &f : m.at("files").items()) {
        Json x = Json::object();
        for (const char *k : {"path", "object", "dsobj", "failed", "routes"})
            x[k] = f.at(k);
        x["column_partial"] = f.has("column_partial") ? f.at("column_partial") : Json();
        const uint64_t off = f.at("blob_offset").as_uint(), n = f.at("n_l0").as_uint() * f.at("datablksz").as_uint();
        x["sha256"] = sha_hex(fr.pr.data.data() + off, size_t(n));
        files.push_back(x);
    }
    s["files"] = files;
    if (m.has("prefix_log")) {
        Json pl = Json::array();
        for (const auto &e : m.at("prefix_log").items()) {
            Json x = Json::object();
            for (const char *k : {"level", "base_blkid", "route", "data_columns_held", "stop", "decoded_bytes", "whole_blkptrs"})
                x[k] = e.at(k);
            pl.push_back(x);
        }
        s["prefix_log"] = pl;
    }
    return s;
}

/* EXPECTED_* : the Dissect extension's readers' outputs on these images, reduced by summary()
 * (generated once, on images this file builds with RAID_TEST_KEEP=1). */
const char *EXPECTED_W4_ALL = R"J({"walk_reached": "files", "stop_reason": "", "txg": 10, "n_named_files": 3, "n_orphan_files": 1, "orphan_route": "dataset dnode array (named walk reached the objset)", "route_totals": {"data_columns": 21, "hole": 1, "embedded": 1}, "blob_bytes": 83968, "union_rescues": {}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": 3, "files": [{"path": "a.bin", "object": 3, "dsobj": 3, "failed": [], "routes": {"data_columns": 19, "hole": 1}, "column_partial": null, "sha256": "6c69c0472cb511bcec434bf27814a252634ec2ef985d8a083b84c5d5f2ad3db2"}, {"path": "sub/b.bin", "object": 5, "dsobj": 3, "failed": [], "routes": {"data_columns": 1}, "column_partial": null, "sha256": "332711ab6e9db712502bd76a30ae1ea0fd80e50dbe1043520648403f7469ffee"}, {"path": "sub/c.bin", "object": 6, "dsobj": 3, "failed": [], "routes": {"embedded": 1}, "column_partial": null, "sha256": "3671c48c9cbaf601e086b3a990fd5fe3b06ade1930645e6de5de6871ab3621f6"}, {"path": "<orphan>/ds3/obj7", "object": 7, "dsobj": 3, "failed": [], "routes": {"data_columns": 1}, "column_partial": null, "sha256": "1d1197d49c7df59db2037526607a4f51614959cbb1233cb686b80f81ddfe6dca"}]})J";
const char *EXPECTED_W4_13 = R"J({"walk_reached": "files", "stop_reason": "", "txg": 10, "n_named_files": 3, "n_orphan_files": 1, "orphan_route": "dataset dnode array (named walk reached the objset)", "route_totals": {"pq_reconstructed": 20, "hole": 1, "parity_mirror": 1, "embedded": 1}, "blob_bytes": 83968, "union_rescues": {}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": 3, "files": [{"path": "a.bin", "object": 3, "dsobj": 3, "failed": [], "routes": {"pq_reconstructed": 19, "hole": 1}, "column_partial": null, "sha256": "6c69c0472cb511bcec434bf27814a252634ec2ef985d8a083b84c5d5f2ad3db2"}, {"path": "sub/b.bin", "object": 5, "dsobj": 3, "failed": [], "routes": {"parity_mirror": 1}, "column_partial": null, "sha256": "332711ab6e9db712502bd76a30ae1ea0fd80e50dbe1043520648403f7469ffee"}, {"path": "sub/c.bin", "object": 6, "dsobj": 3, "failed": [], "routes": {"embedded": 1}, "column_partial": null, "sha256": "3671c48c9cbaf601e086b3a990fd5fe3b06ade1930645e6de5de6871ab3621f6"}, {"path": "<orphan>/ds3/obj7", "object": 7, "dsobj": 3, "failed": [], "routes": {"pq_reconstructed": 1}, "column_partial": null, "sha256": "1d1197d49c7df59db2037526607a4f51614959cbb1233cb686b80f81ddfe6dca"}]})J";
const char *EXPECTED_W4_0 = R"J({"walk_reached": "files", "stop_reason": "", "txg": 10, "n_named_files": 3, "n_orphan_files": 1, "orphan_route": "dataset dnode array (named walk reached the objset)", "route_totals": {"address_unreadable": 8, "unrecovered": 13, "column_partial_unverified": 13, "parity_mirror": 1, "embedded": 1}, "blob_bytes": 83968, "union_rescues": {"L0/type11": 2, "L0/type10": 2, "L1/type10": 1, "L0/type20": 2, "L1/type19": 2}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": 3, "files": [{"path": "a.bin", "object": 3, "dsobj": 3, "failed": [[0, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [1, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [2, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [3, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [4, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [5, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [6, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [7, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [8, "data: every readable ditto copy failed verification: dva0 (0xfc00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [9, "data: every readable ditto copy failed verification: dva0 (0x12000): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [10, "data: every readable ditto copy failed verification: dva0 (0x14400): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [11, "data: every readable ditto copy failed verification: dva0 (0x16800): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [12, "data: every readable ditto copy failed verification: dva0 (0x18c00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [13, "data: every readable ditto copy failed verification: dva0 (0x1b000): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [14, "data: every readable ditto copy failed verification: dva0 (0x1d400): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [15, "data: every readable ditto copy failed verification: dva0 (0x1f800): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [16, "data: every readable ditto copy failed verification: dva0 (0x21c00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [17, "data: every readable ditto copy failed verification: dva0 (0x24000): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [18, "data: every readable ditto copy failed verification: dva0 (0x26400): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [19, "data: every readable ditto copy failed verification: dva0 (0x28800): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"]], "routes": {"address_unreadable": 8, "unrecovered": 12, "column_partial_unverified": 12}, "column_partial": [[8, 2048, [[2048, 4096]]], [9, 0, [[0, 2048], [2048, 4096]]], [10, 2048, [[2048, 4096]]], [11, 0, [[0, 2048], [2048, 4096]]], [12, 2048, [[2048, 4096]]], [13, 0, [[0, 2048], [2048, 4096]]], [14, 2048, [[2048, 4096]]], [15, 0, [[0, 2048], [2048, 4096]]], [16, 2048, [[2048, 4096]]], [17, 0, [[0, 2048], [2048, 4096]]], [18, 2048, [[2048, 4096]]], [19, 0, [[0, 2048], [2048, 4096]]]], "sha256": "1c0b2ea336dbc8025078e663d360ab97fb79c9b4154bf7a435c55b1ec09e0ab0"}, {"path": "sub/b.bin", "object": 5, "dsobj": 3, "failed": [], "routes": {"parity_mirror": 1}, "column_partial": null, "sha256": "332711ab6e9db712502bd76a30ae1ea0fd80e50dbe1043520648403f7469ffee"}, {"path": "sub/c.bin", "object": 6, "dsobj": 3, "failed": [], "routes": {"embedded": 1}, "column_partial": null, "sha256": "3671c48c9cbaf601e086b3a990fd5fe3b06ade1930645e6de5de6871ab3621f6"}, {"path": "<orphan>/ds3/obj7", "object": 7, "dsobj": 3, "failed": [[0, "data: every readable ditto copy failed verification: dva0 (0x2fe00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"]], "routes": {"unrecovered": 1, "column_partial_unverified": 1}, "column_partial": [[0, 0, [[0, 512], [512, 1024]]]], "sha256": "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"}]})J";
const char *EXPECTED_W4_2_NOUNION = R"J({"walk_reached": "pool_metadata", "stop_reason": "MOS root block unreadable: every readable ditto copy failed verification: dva0 (0x46000): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable; dva1 (0x46c00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable; dva2 (0x47800): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable", "txg": 10, "n_named_files": 0, "n_orphan_files": 0, "orphan_route": "<absent>", "route_totals": {}, "blob_bytes": 0, "union_rescues": {}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": null, "files": []})J";
const char *EXPECTED_W4_0_PREFIX = R"J({"walk_reached": "files", "stop_reason": "", "txg": 10, "n_named_files": 3, "n_orphan_files": 1, "orphan_route": "dataset dnode array (named walk reached the objset)", "route_totals": {"address_unreadable": 8, "unrecovered": 13, "column_partial_unverified": 13, "parity_mirror": 1, "embedded": 1}, "blob_bytes": 83968, "union_rescues": {"L0/type11": 2, "L0/type10": 2, "L1/type10": 1, "L0/type20": 2, "L1/type19": 2}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": 3, "files": [{"path": "a.bin", "object": 3, "dsobj": 3, "failed": [[0, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [1, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [2, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [3, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [4, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [5, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [6, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [7, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev'"], [8, "data: every readable ditto copy failed verification: dva0 (0xfc00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [9, "data: every readable ditto copy failed verification: dva0 (0x12000): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [10, "data: every readable ditto copy failed verification: dva0 (0x14400): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [11, "data: every readable ditto copy failed verification: dva0 (0x16800): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [12, "data: every readable ditto copy failed verification: dva0 (0x18c00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [13, "data: every readable ditto copy failed verification: dva0 (0x1b000): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [14, "data: every readable ditto copy failed verification: dva0 (0x1d400): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [15, "data: every readable ditto copy failed verification: dva0 (0x1f800): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [16, "data: every readable ditto copy failed verification: dva0 (0x21c00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [17, "data: every readable ditto copy failed verification: dva0 (0x24000): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [18, "data: every readable ditto copy failed verification: dva0 (0x26400): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [19, "data: every readable ditto copy failed verification: dva0 (0x28800): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"]], "routes": {"address_unreadable": 8, "unrecovered": 12, "column_partial_unverified": 12}, "column_partial": [[8, 2048, [[2048, 4096]]], [9, 0, [[0, 2048], [2048, 4096]]], [10, 2048, [[2048, 4096]]], [11, 0, [[0, 2048], [2048, 4096]]], [12, 2048, [[2048, 4096]]], [13, 0, [[0, 2048], [2048, 4096]]], [14, 2048, [[2048, 4096]]], [15, 0, [[0, 2048], [2048, 4096]]], [16, 2048, [[2048, 4096]]], [17, 0, [[0, 2048], [2048, 4096]]], [18, 2048, [[2048, 4096]]], [19, 0, [[0, 2048], [2048, 4096]]]], "sha256": "1c0b2ea336dbc8025078e663d360ab97fb79c9b4154bf7a435c55b1ec09e0ab0"}, {"path": "sub/b.bin", "object": 5, "dsobj": 3, "failed": [], "routes": {"parity_mirror": 1}, "column_partial": null, "sha256": "332711ab6e9db712502bd76a30ae1ea0fd80e50dbe1043520648403f7469ffee"}, {"path": "sub/c.bin", "object": 6, "dsobj": 3, "failed": [], "routes": {"embedded": 1}, "column_partial": null, "sha256": "3671c48c9cbaf601e086b3a990fd5fe3b06ade1930645e6de5de6871ab3621f6"}, {"path": "<orphan>/ds3/obj7", "object": 7, "dsobj": 3, "failed": [[0, "data: every readable ditto copy failed verification: dva0 (0x2fe00): PQ row reconstruction attempted over held members [0] and was NOT possible: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"]], "routes": {"unrecovered": 1, "column_partial_unverified": 1}, "column_partial": [[0, 0, [[0, 512], [512, 1024]]]], "sha256": "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"}], "prefix_log": [{"level": 1, "base_blkid": 0, "route": "none", "data_columns_held": "", "stop": "member holds no data column of any ditto copy", "decoded_bytes": 0, "whole_blkptrs": 0}]})J";
const char *EXPECTED_W4_2_PREFIX = R"J({"walk_reached": "files", "stop_reason": "", "txg": 10, "n_named_files": 3, "n_orphan_files": 1, "orphan_route": "dataset dnode array (named walk reached the objset)", "route_totals": {"address_unreadable": 8, "unrecovered": 13, "column_partial_unverified": 13, "data_columns": 1, "embedded": 1}, "blob_bytes": 83968, "union_rescues": {"L0/type11": 2, "L0/type10": 2, "L1/type10": 1, "L0/type20": 2, "L1/type19": 2}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": 3, "files": [{"path": "a.bin", "object": 3, "dsobj": 3, "failed": [[0, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev'"], [1, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev'"], [2, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev'"], [3, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev'"], [4, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev'"], [5, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev'"], [6, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev'"], [7, "address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev'"], [8, "data: every readable ditto copy failed verification: dva0 (0xfc00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [9, "data: every readable ditto copy failed verification: dva0 (0x12000): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [10, "data: every readable ditto copy failed verification: dva0 (0x14400): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [11, "data: every readable ditto copy failed verification: dva0 (0x16800): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [12, "data: every readable ditto copy failed verification: dva0 (0x18c00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [13, "data: every readable ditto copy failed verification: dva0 (0x1b000): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [14, "data: every readable ditto copy failed verification: dva0 (0x1d400): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [15, "data: every readable ditto copy failed verification: dva0 (0x1f800): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [16, "data: every readable ditto copy failed verification: dva0 (0x21c00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [17, "data: every readable ditto copy failed verification: dva0 (0x24000): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [18, "data: every readable ditto copy failed verification: dva0 (0x26400): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [19, "data: every readable ditto copy failed verification: dva0 (0x28800): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"]], "routes": {"address_unreadable": 8, "unrecovered": 12, "column_partial_unverified": 12}, "column_partial": [[8, 0, [[0, 2048], [2048, 4096]]], [9, 2048, [[2048, 4096]]], [10, 0, [[0, 2048], [2048, 4096]]], [11, 2048, [[2048, 4096]]], [12, 0, [[0, 2048], [2048, 4096]]], [13, 2048, [[2048, 4096]]], [14, 0, [[0, 2048], [2048, 4096]]], [15, 2048, [[2048, 4096]]], [16, 0, [[0, 2048], [2048, 4096]]], [17, 2048, [[2048, 4096]]], [18, 0, [[0, 2048], [2048, 4096]]], [19, 2048, [[2048, 4096]]]], "sha256": "c64e0fc3046a25ebf02db808326c3e5d2c553d9a755e8bebdf0df13206422d40"}, {"path": "sub/b.bin", "object": 5, "dsobj": 3, "failed": [], "routes": {"data_columns": 1}, "column_partial": null, "sha256": "332711ab6e9db712502bd76a30ae1ea0fd80e50dbe1043520648403f7469ffee"}, {"path": "sub/c.bin", "object": 6, "dsobj": 3, "failed": [], "routes": {"embedded": 1}, "column_partial": null, "sha256": "3671c48c9cbaf601e086b3a990fd5fe3b06ade1930645e6de5de6871ab3621f6"}, {"path": "<orphan>/ds3/obj7", "object": 7, "dsobj": 3, "failed": [[0, "data: every readable ditto copy failed verification: dva0 (0x2fe00): PQ row reconstruction attempted over held members [2] and was NOT possible: 3 columns unavailable in this row (devidx [0, 1, 3]) exceeds this vdev's nparity (2) -- unrecoverable"]], "routes": {"unrecovered": 1, "column_partial_unverified": 1}, "column_partial": [[0, 512, [[0, 512]]]], "sha256": "724e786c4aa0abde41a7c584cea1364b4b7451a7d3622dc7514a90c8fecbadee"}], "prefix_log": [{"level": 1, "base_blkid": 0, "route": "suffix_only", "data_columns_held": "1", "stop": "member holds data columns [1], not a prefix of the stream; LZ4 has no restart points so a non-leading fragment determines no output at all", "decoded_bytes": 0, "whole_blkptrs": 0}]})J";
const char *EXPECTED_W4_1_PREFIX = R"J({"walk_reached": "files", "stop_reason": "", "txg": 10, "n_named_files": 3, "n_orphan_files": 1, "orphan_route": "dataset dnode array (named walk reached the objset)", "route_totals": {"unrecovered": 19, "column_partial_unverified": 19, "hole": 1, "address_unreadable": 1, "parity_mirror": 1, "embedded": 1}, "blob_bytes": 83968, "union_rescues": {"L0/type11": 2, "L0/type10": 2, "L1/type10": 1, "L0/type20": 2, "L1/type19": 2}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": 3, "files": [{"path": "a.bin", "object": 3, "dsobj": 3, "failed": [[0, "data: every readable ditto copy failed verification: dva0 (0x0): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [1, "data: every readable ditto copy failed verification: dva0 (0x2400): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [2, "data: every readable ditto copy failed verification: dva0 (0x4800): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [3, "data: every readable ditto copy failed verification: dva0 (0x6c00): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [4, "data: every readable ditto copy failed verification: dva0 (0x9000): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [6, "data: every readable ditto copy failed verification: dva0 (0xb400): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [7, "address: L1 indirect block: blkptr 7 lies beyond the 1015-byte decoded LZ4 prefix"], [8, "data: every readable ditto copy failed verification: dva0 (0xfc00): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [9, "data: every readable ditto copy failed verification: dva0 (0x12000): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [10, "data: every readable ditto copy failed verification: dva0 (0x14400): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [11, "data: every readable ditto copy failed verification: dva0 (0x16800): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [12, "data: every readable ditto copy failed verification: dva0 (0x18c00): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [13, "data: every readable ditto copy failed verification: dva0 (0x1b000): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [14, "data: every readable ditto copy failed verification: dva0 (0x1d400): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [15, "data: every readable ditto copy failed verification: dva0 (0x1f800): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [16, "data: every readable ditto copy failed verification: dva0 (0x21c00): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [17, "data: every readable ditto copy failed verification: dva0 (0x24000): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [18, "data: every readable ditto copy failed verification: dva0 (0x26400): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"], [19, "data: every readable ditto copy failed verification: dva0 (0x28800): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"]], "routes": {"unrecovered": 18, "column_partial_unverified": 18, "hole": 1, "address_unreadable": 1}, "column_partial": [[0, 0, [[0, 2048], [2048, 4096]]], [1, 2048, [[0, 2048]]], [2, 0, [[0, 2048], [2048, 4096]]], [3, 2048, [[0, 2048]]], [4, 0, [[0, 2048], [2048, 4096]]], [6, 2048, [[0, 2048]]], [8, 2048, [[0, 2048]]], [9, 0, [[0, 2048], [2048, 4096]]], [10, 2048, [[0, 2048]]], [11, 0, [[0, 2048], [2048, 4096]]], [12, 2048, [[0, 2048]]], [13, 0, [[0, 2048], [2048, 4096]]], [14, 2048, [[0, 2048]]], [15, 0, [[0, 2048], [2048, 4096]]], [16, 2048, [[0, 2048]]], [17, 0, [[0, 2048], [2048, 4096]]], [18, 2048, [[0, 2048]]], [19, 0, [[0, 2048], [2048, 4096]]]], "sha256": "4a6e3f145ab2320f42cce9ce5fcffbea0d1f225f97ce9814dd93d62f6120f63f"}, {"path": "sub/b.bin", "object": 5, "dsobj": 3, "failed": [], "routes": {"parity_mirror": 1}, "column_partial": null, "sha256": "332711ab6e9db712502bd76a30ae1ea0fd80e50dbe1043520648403f7469ffee"}, {"path": "sub/c.bin", "object": 6, "dsobj": 3, "failed": [], "routes": {"embedded": 1}, "column_partial": null, "sha256": "3671c48c9cbaf601e086b3a990fd5fe3b06ade1930645e6de5de6871ab3621f6"}, {"path": "<orphan>/ds3/obj7", "object": 7, "dsobj": 3, "failed": [[0, "data: every readable ditto copy failed verification: dva0 (0x2fe00): PQ row reconstruction attempted over held members [1] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable"]], "routes": {"unrecovered": 1, "column_partial_unverified": 1}, "column_partial": [[0, 512, [[512, 1024]]]], "sha256": "c0509ec1fd8370562fcddee188a843d9bb81a26f60e9290d69c29314bb422f2e"}], "prefix_log": [{"level": 1, "base_blkid": 0, "route": "prefix", "data_columns_held": "0", "stop": "truncated mid-literal", "decoded_bytes": 1015, "whole_blkptrs": 7}]})J";
const char *EXPECTED_W8_02457 = R"J({"walk_reached": "files", "stop_reason": "", "txg": 10, "n_named_files": 3, "n_orphan_files": 1, "orphan_route": "dataset dnode array (named walk reached the objset)", "route_totals": {"unrecovered": 19, "column_partial_unverified": 19, "hole": 1, "parity_mirror": 1, "embedded": 1, "data_columns": 1}, "blob_bytes": 83968, "union_rescues": {"L0/type10": 2}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": 3, "files": [{"path": "a.bin", "object": 3, "dsobj": 3, "failed": [[0, "data: every readable ditto copy failed verification: dva0 (0x0): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- unrec"], [1, "data: every readable ditto copy failed verification: dva0 (0x1800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [2, "data: every readable ditto copy failed verification: dva0 (0x3000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [3, "data: every readable ditto copy failed verification: dva0 (0x4800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [4, "data: every readable ditto copy failed verification: dva0 (0x6000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [6, "data: every readable ditto copy failed verification: dva0 (0x7800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [7, "data: every readable ditto copy failed verification: dva0 (0x9000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [8, "data: every readable ditto copy failed verification: dva0 (0xa800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [9, "data: every readable ditto copy failed verification: dva0 (0xc000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [10, "data: every readable ditto copy failed verification: dva0 (0xd800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [11, "data: every readable ditto copy failed verification: dva0 (0xf000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- un"], [12, "data: every readable ditto copy failed verification: dva0 (0x10800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- u"], [13, "data: every readable ditto copy failed verification: dva0 (0x12000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- u"], [14, "data: every readable ditto copy failed verification: dva0 (0x13800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- u"], [15, "data: every readable ditto copy failed verification: dva0 (0x15000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- u"], [16, "data: every readable ditto copy failed verification: dva0 (0x16800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- u"], [17, "data: every readable ditto copy failed verification: dva0 (0x18000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- u"], [18, "data: every readable ditto copy failed verification: dva0 (0x19800): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- u"], [19, "data: every readable ditto copy failed verification: dva0 (0x1b000): PQ row reconstruction attempted over held members [0, 2, 4, 5, 7] and was NOT possible: 3 columns unavailable in this row (devidx [1, 3, 6]) exceeds this vdev's nparity (2) -- u"]], "routes": {"unrecovered": 19, "column_partial_unverified": 19, "hole": 1}, "column_partial": [[0, 2560, [[1024, 2048], [3072, 3584]]], [1, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [2, 2560, [[1024, 2048], [3072, 3584]]], [3, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [4, 2560, [[1024, 2048], [3072, 3584]]], [6, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [7, 2560, [[1024, 2048], [3072, 3584]]], [8, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [9, 2560, [[1024, 2048], [3072, 3584]]], [10, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [11, 2560, [[1024, 2048], [3072, 3584]]], [12, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [13, 2560, [[1024, 2048], [3072, 3584]]], [14, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [15, 2560, [[1024, 2048], [3072, 3584]]], [16, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [17, 2560, [[1024, 2048], [3072, 3584]]], [18, 2048, [[0, 1024], [2560, 3072], [3584, 4096]]], [19, 2560, [[1024, 2048], [3072, 3584]]]], "sha256": "3a0afc9020f5e97d9a87a9374c55aedfe2ef4bc7d63422a1ea300c72ab415615"}, {"path": "sub/b.bin", "object": 5, "dsobj": 3, "failed": [], "routes": {"parity_mirror": 1}, "column_partial": null, "sha256": "332711ab6e9db712502bd76a30ae1ea0fd80e50dbe1043520648403f7469ffee"}, {"path": "sub/c.bin", "object": 6, "dsobj": 3, "failed": [], "routes": {"embedded": 1}, "column_partial": null, "sha256": "3671c48c9cbaf601e086b3a990fd5fe3b06ade1930645e6de5de6871ab3621f6"}, {"path": "<orphan>/ds3/obj7", "object": 7, "dsobj": 3, "failed": [], "routes": {"data_columns": 1}, "column_partial": null, "sha256": "1d1197d49c7df59db2037526607a4f51614959cbb1233cb686b80f81ddfe6dca"}]})J";
const char *EXPECTED_W8_13467 = R"J({"walk_reached": "files", "stop_reason": "", "txg": 10, "n_named_files": 3, "n_orphan_files": 1, "orphan_route": "dataset dnode array (named walk reached the objset)", "route_totals": {"unrecovered": 19, "column_partial_unverified": 19, "hole": 1, "data_columns": 1, "embedded": 1, "pq_reconstructed": 1}, "blob_bytes": 83968, "union_rescues": {"L0/type10": 2}, "union_failed": {}, "union_checksum_rejected": {}, "n_directory_problems": 0, "head_dsobj": 3, "files": [{"path": "a.bin", "object": 3, "dsobj": 3, "failed": [[0, "data: every readable ditto copy failed verification: dva0 (0x0): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- unrec"], [1, "data: every readable ditto copy failed verification: dva0 (0x1800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [2, "data: every readable ditto copy failed verification: dva0 (0x3000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [3, "data: every readable ditto copy failed verification: dva0 (0x4800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [4, "data: every readable ditto copy failed verification: dva0 (0x6000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [6, "data: every readable ditto copy failed verification: dva0 (0x7800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [7, "data: every readable ditto copy failed verification: dva0 (0x9000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [8, "data: every readable ditto copy failed verification: dva0 (0xa800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [9, "data: every readable ditto copy failed verification: dva0 (0xc000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [10, "data: every readable ditto copy failed verification: dva0 (0xd800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [11, "data: every readable ditto copy failed verification: dva0 (0xf000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- un"], [12, "data: every readable ditto copy failed verification: dva0 (0x10800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- u"], [13, "data: every readable ditto copy failed verification: dva0 (0x12000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- u"], [14, "data: every readable ditto copy failed verification: dva0 (0x13800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- u"], [15, "data: every readable ditto copy failed verification: dva0 (0x15000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- u"], [16, "data: every readable ditto copy failed verification: dva0 (0x16800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- u"], [17, "data: every readable ditto copy failed verification: dva0 (0x18000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- u"], [18, "data: every readable ditto copy failed verification: dva0 (0x19800): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- u"], [19, "data: every readable ditto copy failed verification: dva0 (0x1b000): PQ row reconstruction attempted over held members [1, 3, 4, 6, 7] and was NOT possible: 3 columns unavailable in this row (devidx [0, 2, 5]) exceeds this vdev's nparity (2) -- u"]], "routes": {"unrecovered": 19, "column_partial_unverified": 19, "hole": 1}, "column_partial": [[0, 2560, [[0, 1024], [2560, 3072]]], [1, 3072, [[2048, 2560], [3072, 3584]]], [2, 2560, [[0, 1024], [2560, 3072]]], [3, 3072, [[2048, 2560], [3072, 3584]]], [4, 2560, [[0, 1024], [2560, 3072]]], [6, 3072, [[2048, 2560], [3072, 3584]]], [7, 2560, [[0, 1024], [2560, 3072]]], [8, 3072, [[2048, 2560], [3072, 3584]]], [9, 2560, [[0, 1024], [2560, 3072]]], [10, 3072, [[2048, 2560], [3072, 3584]]], [11, 2560, [[0, 1024], [2560, 3072]]], [12, 3072, [[2048, 2560], [3072, 3584]]], [13, 2560, [[0, 1024], [2560, 3072]]], [14, 3072, [[2048, 2560], [3072, 3584]]], [15, 2560, [[0, 1024], [2560, 3072]]], [16, 3072, [[2048, 2560], [3072, 3584]]], [17, 2560, [[0, 1024], [2560, 3072]]], [18, 3072, [[2048, 2560], [3072, 3584]]], [19, 2560, [[0, 1024], [2560, 3072]]]], "sha256": "04e12dd8586d990e4ae5f0ddc8b46be839ce6b30ce4801ddd225dba96db03419"}, {"path": "sub/b.bin", "object": 5, "dsobj": 3, "failed": [], "routes": {"data_columns": 1}, "column_partial": null, "sha256": "332711ab6e9db712502bd76a30ae1ea0fd80e50dbe1043520648403f7469ffee"}, {"path": "sub/c.bin", "object": 6, "dsobj": 3, "failed": [], "routes": {"embedded": 1}, "column_partial": null, "sha256": "3671c48c9cbaf601e086b3a990fd5fe3b06ade1930645e6de5de6871ab3621f6"}, {"path": "<orphan>/ds3/obj7", "object": 7, "dsobj": 3, "failed": [], "routes": {"pq_reconstructed": 1}, "column_partial": null, "sha256": "1d1197d49c7df59db2037526607a4f51614959cbb1233cb686b80f81ddfe6dca"}]})J";
const char *EXPECTED_PARSE_ALL = R"J({"p":"a.bin","s":80920,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"f21cd27ebe5fa17e520a6d739511c116a5aaad91127e80071df962448b134b42","segs":[[0,0,80920]],"gaps":[],"bs":4096,"nl0":20,"routes":{"data_columns":19,"hole":1},"fail_reasons":[]}
{"p":"sub/b.bin","s":300,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"862b0bacce92a2a3cb7eec33ad8f242098689bae6c295ee0761098ec4ad7ff1c","segs":[[0,80920,300]],"gaps":[],"bs":512,"nl0":1,"routes":{"data_columns":1},"fail_reasons":[]}
{"p":"sub/c.bin","s":100,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"0bba2cf884220f7e1c423509378f028a64ffd99843adc21248946d1cfd55f21a","segs":[[0,81220,100]],"gaps":[],"bs":512,"nl0":1,"routes":{"embedded":1},"fail_reasons":[]}
)J";
const char *EXPECTED_PARSE_0 = R"J({"p":"a.bin","s":80920,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"3ce8da68a662ba390bbc46c6e564061244fa5efbba457426f3c2f41d2bba25ad","segs":[[0,0,80920]],"gaps":[[0,4096],[4096,4096],[8192,4096],[12288,4096],[16384,4096],[20480,4096],[24576,4096],[28672,4096],[32768,4096],[36864,4096],[40960,4096],[45056,4096],[49152,4096],[53248,4096],[57344,4096],[61440,4096],[65536,4096],[69632,4096],[73728,4096],[77824,3096]],"bs":4096,"nl0":20,"routes":{"address_unreadable":8,"unrecovered":12},"fail_reasons":["address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT p","address: L1 indirect block unreadable: every readable ditto copy failed verification: dva0 (0x2ae00): PQ row reconstruction attempted over held members [0] and was NOT p"]}
{"p":"sub/b.bin","s":300,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"862b0bacce92a2a3cb7eec33ad8f242098689bae6c295ee0761098ec4ad7ff1c","segs":[[0,80920,300]],"gaps":[],"bs":512,"nl0":1,"routes":{"parity_mirror":1},"fail_reasons":[]}
{"p":"sub/c.bin","s":100,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"0bba2cf884220f7e1c423509378f028a64ffd99843adc21248946d1cfd55f21a","segs":[[0,81220,100]],"gaps":[],"bs":512,"nl0":1,"routes":{"embedded":1},"fail_reasons":[]}
)J";
const char *EXPECTED_PARSE_PROBE_0 = R"J({"a.bin": {"verified": [], "unverified": [0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]}})J";
const char *EXPECTED_PARSE_RAIDZ_E2 = R"J({"p":"a.bin","s":80920,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"da1611f9a2786d1d9656a1add2e5e743d86cb87ca02f227d2dd9e7bb58321ec2","segs":[[0,0,80920]],"gaps":[[40960,4096]],"bs":4096,"nl0":20,"routes":{"data_columns":6,"tolerant:columns on devidx [1] failed to read; reconstructed around them":1,"tolerant:columns on devidx [1, 2] failed to read; reconstructed around them":9,"hole":1,"unrecovered":1,"tolerant:columns on devidx [2] failed to read; reconstructed around them":2},"fail_reasons":["data: dva0: 1 unrecoverable span(s): sector 0+ of data column devidx 1: 3 columns unavailable in this row (devidx [1, 2, 3]) exceeds this vdev's nparity (2) -- unreco"]}
{"p":"sub/b.bin","s":300,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"862b0bacce92a2a3cb7eec33ad8f242098689bae6c295ee0761098ec4ad7ff1c","segs":[[0,80920,300]],"gaps":[],"bs":512,"nl0":1,"routes":{"data_columns":1},"fail_reasons":[]}
{"p":"sub/c.bin","s":100,"ss":"sa_bonus(ZPL_MODE,ZPL_SIZE)","h":"0bba2cf884220f7e1c423509378f028a64ffd99843adc21248946d1cfd55f21a","segs":[[0,81220,100]],"gaps":[],"bs":512,"nl0":1,"routes":{"embedded":1},"fail_reasons":[]}
)J";

void check_eq(const Json &got, const char *expected) {
    const Json want = Json::parse(expected);
    INFO("got:  " << got.dump());
    INFO("want: " << want.dump());
    CHECK(got.dump() == want.dump());
}

} // namespace

TEST_CASE("zfs_walk helpers: utf8 replace, ZLE, LZ4 framing, truncated LZ4 prefix", "[zfs_walk]") {
    using namespace tsk_raid::zfswalk;
    /* Python: b"...".decode("utf-8", "replace") */
    CHECK(utf8_replace("abc") == "abc");
    CHECK(utf8_replace("\xC3\xA9t\xC3\xA9") == "\xC3\xA9t\xC3\xA9");
    CHECK(utf8_replace("a\xFF" "b") == "a\xEF\xBF\xBD" "b");
    CHECK(utf8_replace("\xE2\x82") == "\xEF\xBF\xBD");                      /* truncated 3-byte: one U+FFFD */
    CHECK(utf8_replace("\xE2\x82x") == "\xEF\xBF\xBD" "x");
    CHECK(utf8_replace("\xED\xA0\x80") == "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"); /* surrogate: 3 */
    CHECK(utf8_replace("\xF0\x9F\x98\x80") == "\xF0\x9F\x98\x80");
    CHECK(utf8_replace("\xC0\xAF") == "\xEF\xBF\xBD\xEF\xBF\xBD");

    /* zle (level 64): 0x02 -> 3 literals; 0x45 -> 70-64+... (run 70 > 64: 6 zeros) */
    const Bytes z = zle_decompress(Bytes{0x02, 'a', 'b', 'c', 0x45, 0x00, 'z'}, 100);
    CHECK(z == Bytes({'a', 'b', 'c', 0, 0, 0, 0, 0, 0, 'z'}));
    CHECK(zle_decompress(Bytes{0x45}, 4) == Bytes(4, 0));

    const Bytes payload = rnd(300, 3);
    const Bytes framed = lz4_literal(payload);
    CHECK(lz4_decompress(framed, 300) == payload);
    CHECK(lz4_decompress(framed, 400) == payload); /* the output is what was written */
    CHECK_THROWS(lz4_decompress(framed, 299));     /* LZ4BlockError: insufficient space */
    CHECK_THROWS(lz4_decompress(Bytes{0, 0}, 10)); /* truncated frame (caught by the readers) */
    /* a stream with a match (expected values from an independent LZ4 decoder,
     * full and truncated decode, on the same bytes) */
    auto unhex = [](const std::string &h) {
        Bytes b;
        for (size_t i = 0; i < h.size(); i += 2)
            b.push_back(uint8_t(std::stoi(h.substr(i, 2), nullptr, 16)));
        return b;
    };
    const Bytes fr2 = unhex("0000002af4054142434445464748494a4b4c4d4e4f50515253540400f0016162636465666768696a6b6c6d6e6f70");
    const std::string want = "ABCDEFGHIJKLMNOPQRSTQRSTQRSTabcdefghijklmnop";
    CHECK(lz4_decompress(fr2, 44) == Bytes(want.begin(), want.end()));
    CHECK(lz4_decompress(fr2, 60) == Bytes(want.begin(), want.end()));
    CHECK_THROWS(lz4_decompress(fr2, 43));
    auto tr = [&](size_t n, size_t dlen) {
        auto r = lz4_decompress_truncated(Bytes(fr2.begin(), fr2.begin() + long(n)), dlen);
        return std::string(r.first.begin(), r.first.end()) + "|" + r.second;
    };
    CHECK(tr(46, 44) == want + "|truncated before a match offset");
    CHECK(tr(10, 44) == "ABCD|truncated mid-literal");
    CHECK(tr(26, 44) == "ABCDEFGHIJKLMNOPQRST|truncated before a match offset");
    CHECK(tr(27, 44) == "ABCDEFGHIJKLMNOPQRST|truncated before a match offset");
    CHECK(tr(30, 44) == "ABCDEFGHIJKLMNOPQRSTQRSTQRST|truncated mid-literal");
    CHECK(tr(40, 44) == "ABCDEFGHIJKLMNOPQRSTQRSTQRSTabcdefghij|truncated mid-literal");
    CHECK(tr(46, 30) == want + "|truncated before a match offset");
}

TEST_CASE("zfs_walk: synthetic 4-wide RAID-Z2, survivor-read / LZ4-prefix forms vs the Dissect readers", "[zfs_walk]") {
    const auto img = build_pool("w4", 4, 2);
    const std::map<std::string, std::string> cp{{"column_partial", "1"}};
    SECTION("all members (+ block map)") {
        Run r = walk(img, {0, 1, 2, 3}, {{"column_partial", "1"}, {"block_map", "1"}});
        check_eq(summary(r.fr), EXPECTED_W4_ALL);
        const Json &a = r.fr.stats.at("files")[0];
        CHECK(a.at("block_map").size() == 19); /* 20 blocks, one hole */
        CHECK(r.fr.stats.at("geometry").dump() == "{\"ashift\": 9, \"nparity\": 2, \"dcols\": 4, \"type\": \"raidz\"}");
        CHECK(r.fr.stats.at("failures").is_null()); /* the CLI's file-mode keys: not measured in this form */
    }
    SECTION("survivors {1, 3}: P+Q reconstruction") { check_eq(summary(walk(img, {3, 1}, cp).fr), EXPECTED_W4_13); }
    SECTION("survivor {0}: parity mirrors, union, refusals, column partial") {
        check_eq(summary(walk(img, {0}, cp).fr), EXPECTED_W4_0);
    }
    SECTION("survivor {2}, no union, no orphans") {
        check_eq(summary(walk(img, {2}, {{"column_partial", "1"}, {"ditto_union", "0"}, {"orphans", "0"}}).fr),
                 EXPECTED_W4_2_NOUNION);
    }
    SECTION("LZ4 prefix: routes none / suffix_only / prefix") {
        check_eq(summary(walk(img, {0}, {{"column_partial", "1"}, {"indirect_prefix", "lz4"}}).fr), EXPECTED_W4_0_PREFIX);
        check_eq(summary(walk(img, {2}, {{"column_partial", "1"}, {"indirect_prefix", "lz4"}}).fr), EXPECTED_W4_2_PREFIX);
        /* {1} holds data column 0 of the LZ4 L1: the prefix route (7 whole blkptrs of 8) */
        check_eq(summary(walk(img, {1}, {{"column_partial", "1"}, {"indirect_prefix", "lz4"}}).fr), EXPECTED_W4_1_PREFIX);
    }
    if (!std::getenv("RAID_TEST_KEEP"))
        for (const auto &p : img)
            std::remove(p.c_str());
}

TEST_CASE("zfs_walk: synthetic 8-wide RAID-Z2, 3 members gone: the ditto-copy union", "[zfs_walk]") {
    const auto img = build_pool("w8", 8, 2);
    check_eq(summary(walk(img, {0, 2, 4, 5, 7}, {{"column_partial", "1"}}).fr), EXPECTED_W8_02457);
    check_eq(summary(walk(img, {1, 3, 4, 6, 7}, {{"column_partial", "1"}}).fr), EXPECTED_W8_13467);
    {
        Run r = walk(img, {1, 3, 4, 6, 7}, {{"column_partial", "1"}, {"e3b_counters", "af84876"}});
        CHECK(!r.fr.stats.has("union_checksum_rejected"));
    }
    if (!std::getenv("RAID_TEST_KEEP"))
        for (const auto &p : img)
            std::remove(p.c_str());
}

TEST_CASE("zfs_walk: parse form (walk_out, dump_blkptrs, probe; raidz and raidz_e2)", "[zfs_walk]") {
    const auto img = build_pool("e4", 4, 2);
    const std::string d = tmpdir();
    SECTION("raidz (DittoReader), all members and {0}") {
        Run all = walk(img, {0, 1, 2, 3}, {{"block_reader", "raidz"}, {"walk_out", d + "/zw_e4_all.jsonl"},
                                           {"dump_blkptrs", d + "/zw_e4_bps.json"}});
        CHECK(all.walk_out == EXPECTED_PARSE_ALL);
        CHECK(all.fr.pr.data.size() == all.fr.stats.at("blob_bytes").as_uint());
        Run one = walk(img, {0}, {{"block_reader", "raidz"}, {"walk_out", d + "/zw_e4_0.jsonl"}});
        CHECK(one.walk_out == EXPECTED_PARSE_0);
        /* probe: the reference's blkptrs of a.bin, read with survivor {0} */
        const Json bps = Json::parse_file(d + "/zw_e4_bps.json");
        Json todo = Json::object();
        todo["a.bin"] = bps.at("a.bin");
        { std::ofstream(d + "/zw_probe_in.json") << todo.dump(); }
        walk(img, {0}, {{"block_reader", "raidz"}, {"probe", d + "/zw_probe_in.json"}, {"probe_out", d + "/zw_probe_out.json"}});
        CHECK(Json::parse_file(d + "/zw_probe_out.json").dump() == Json::parse(EXPECTED_PARSE_PROBE_0).dump());
        for (const char *f : {"/zw_e4_all.jsonl", "/zw_e4_bps.json", "/zw_e4_0.jsonl", "/zw_probe_in.json", "/zw_probe_out.json"})
            std::remove((d + f).c_str());
    }
    SECTION("raidz_e2: every member, mapfiles with bad sectors on three members") {
        /* member image offsets: partition at 1 MiB, vdev data at +4 MiB */
        const uint64_t v = 2048 * 512 + 4 * 1024 * 1024;
        const std::string m1 = d + "/zw_e2_disk1.map", m2 = d + "/zw_e2_disk2.map", m3 = d + "/zw_e2_disk3.map";
        auto mapfile = [](const std::string &p, uint64_t size, uint64_t bs, uint64_t bl) {
            char b[512];
            std::snprintf(b, sizeof b,
                          "# test\n0x00000000     +               1\n0x%08llx  0x%08llx  +\n0x%08llx  0x%08llx  -\n0x%08llx  0x%08llx  +\n",
                          0ULL, (unsigned long long)bs, (unsigned long long)bs, (unsigned long long)bl,
                          (unsigned long long)(bs + bl), (unsigned long long)(size - bs - bl));
            std::ofstream(p) << b;
        };
        const uint64_t isz = 2048 * 512 + 8 * 1024 * 1024;
        mapfile(m1, isz, v + 0x1000, 0x6000);
        mapfile(m2, isz, v + 0x2000, 0x8000);
        mapfile(m3, isz, v + 0x5000, 0x400); /* three members bad at 0x5000: sector-granular, some unsolvable */
        Run r = walk(img, {0, 1, 2, 3}, {{"block_reader", "raidz_e2"}, {"walk_out", d + "/zw_e2.jsonl"}}, {"-", m1, m2, m3});
        CHECK(r.walk_out == EXPECTED_PARSE_RAIDZ_E2);
        std::remove((d + "/zw_e2.jsonl").c_str());
        std::remove(m1.c_str());
        std::remove(m2.c_str());
        std::remove(m3.c_str());
    }
    if (!std::getenv("RAID_TEST_KEEP"))
        for (const auto &p : img)
            std::remove(p.c_str());
}

TEST_CASE("zfs_walk: argument contract and refusals", "[zfs_walk]") {
    Request req;
    req.format = "zfs";
    req.images = {"/nonexistent/a.raw"};
    req.mapfiles = {"-"};
    auto stage = [&](std::map<std::string, std::string> o) {
        req.opts = std::move(o);
        try {
            zfs_read_file(req);
        } catch (const Refusal &e) {
            return e.stage() + ": " + e.what();
        }
        return std::string("no refusal");
    };
    CHECK(stage({{"walk", "all_files"}, {"bogus", "1"}}).rfind("arguments: unknown --opt key", 0) == 0);
    CHECK(stage({{"walk", "tree"}}).rfind("arguments:", 0) == 0);
    CHECK(stage({{"walk", "all_files"}, {"ditto_union", "2"}}).rfind("arguments:", 0) == 0);
    CHECK(stage({{"walk", "all_files"}, {"walk_out", "x"}, {"column_partial", "1"}}).rfind("arguments:", 0) == 0);
    CHECK(stage({{"walk", "all_files"}, {"dump_blkptrs", "x"}}).rfind("arguments:", 0) == 0);
    CHECK(stage({{"walk", "all_files"}, {"probe", "x"}}).rfind("arguments:", 0) == 0);
    /* an unreadable member: the vdev_label_roles refusal, word for word */
    CHECK(stage({{"walk", "all_files"}}).rfind("vdev_label_roles: ValueError: no member of ['/nonexistent/a.raw'] has a "
                                              "readable GPT", 0) == 0);
    CHECK(stage({{"walk", "all_files"}, {"walk_out", tmpdir() + "/zw_ref.jsonl"}})
              .rfind("vdev_label_roles_or_geometry: ValueError: no member of", 0) == 0);
    std::remove((tmpdir() + "/zw_ref.jsonl").c_str());
    req.mapfiles = {"x.map"};
    CHECK(stage({{"walk", "all_files"}}).rfind("arguments: the walk-form reader takes member images only", 0) == 0);
    req.mapfiles = {"-"};
    /* block_reader=draid is the parse form's dRAID walk: it gets as far as the member roles */
    CHECK(stage({{"walk", "all_files"}, {"block_reader", "draid"}, {"walk_out", tmpdir() + "/zw_ref.jsonl"}})
              .rfind("vdev_label_roles_or_geometry: ValueError: no member of", 0) == 0);
    std::remove((tmpdir() + "/zw_ref.jsonl").c_str());
    CHECK(stage({{"walk", "all_files"}, {"block_reader", "bogus"}, {"walk_out", "x"}})
              .rfind("arguments: --opt block_reader= must be raidz, raidz_e2 or draid", 0) == 0);
    try { /* e2_raidz's tolerant rows over a dRAID row are not implemented in the walk */
        req.opts = {{"walk", "all_files"}, {"block_reader", "draid"}, {"walk_out", "x"}, {"e2_raidz", "tolerant"}};
        zfs_read_file(req);
        FAIL("no NotImplemented");
    } catch (const NotImplemented &) {
    }
}

TEST_CASE("zfs_walk (label fallback): backup GPT, then the vdev-label probe, when no member's primary GPT reads",
          "[zfs_walk][label_fallback]") {
    const auto img = build_pool("zf", 4, 2, true);
    const std::string d = tmpdir();
    const uint64_t part = 8 * 1024 * 1024, isz = 1024 * 1024 + part + 1024 * 1024, last = isz / 512 - 1,
                   L = 256 * 1024, s0 = 1024 * 1024;
    auto zero = [](const std::string &p, uint64_t off, uint64_t n) {
        std::fstream f(p, std::ios::in | std::ios::out | std::ios::binary);
        f.seekp(long(off));
        const Bytes z(n, 0);
        f.write(reinterpret_cast<const char *>(z.data()), long(n));
    };
    auto flip = [](const std::string &p, uint64_t off) {
        std::fstream f(p, std::ios::in | std::ios::out | std::ios::binary);
        f.seekg(long(off));
        char c = 0;
        f.read(&c, 1);
        c = char(c ^ 0xFF);
        f.seekp(long(off));
        f.write(&c, 1);
    };
    std::string names = "[";
    for (size_t k = 0; k < img.size(); k++)
        names += (k ? ", '" : "'") + img[k] + "'";
    names += "]";
    const std::map<std::string, std::string> e4{{"block_reader", "raidz"}, {"walk_out", d + "/zf.jsonl"}};
    /* intact members: the pre-fix path, no fallback key */
    const Run ref = walk(img, {0, 1, 2, 3}, e4);
    CHECK(ref.fr.stats.at("walk_reached").as_string() == "files");
    CHECK(!ref.fr.stats.at("provenance").has("partition_fallback"));
    const ZfsRoles z0 = zfs_tolerant_roles(img);
    CHECK(z0.part_offset == std::vector<uint64_t>(4, s0));
    CHECK(z0.part_size == std::vector<uint64_t>(4, part));
    SECTION("the primary GPT unreadable on every member: each member's own backup GPT") {
        for (const auto &p : img)
            zero(p, 0, 34 * 512);
        const Run r = walk(img, {0, 1, 2, 3}, e4);
        CHECK(r.walk_out == ref.walk_out);
        CHECK(r.fr.stats.at("provenance").at("partition_fallback").as_string() == "backup_gpt");
        const ZfsRoles z = zfs_tolerant_roles(img);
        CHECK(z.part_offset == z0.part_offset);
        CHECK(z.part_size == z0.part_size);
        CHECK(z.provenance.at("partition_geometry_source").as_string().rfind(
                  "disk 0: own BACKUP GPT at the last LBA (header and entry-array CRC32 verified); the primary GPT is "
                  "unreadable: ValueError: Not a GPT header at LBA1 of " + img[0] + " (got b'\\x00\\x00\\x00\\x00"
                  "\\x00\\x00\\x00\\x00')",
                  0) == 0);
        /* the backup header CRC broken too: the vdev-label probe */
        for (const auto &p : img)
            flip(p, last * 512 + 24);
        const Run q = walk(img, {0, 1, 2, 3}, e4);
        CHECK(q.walk_out == ref.walk_out);
        CHECK(q.fr.stats.at("provenance").at("partition_fallback").as_string() == "label_probe");
        const ZfsRoles zq = zfs_tolerant_roles(img);
        CHECK(zq.part_offset == z0.part_offset);
        CHECK(zq.part_size == z0.part_size);
        CHECK(zq.provenance.at("partition_geometry_source").as_string().rfind(
                  "disk 0: vdev-label probe: start byte 1048576 (L0 label checksum verified), size 8388608 (L2 and L3 "
                  "label checksums verified); no GPT readable on any member (primary: ValueError: Not a GPT header at "
                  "LBA1 of ",
                  0) == 0);
        CHECK(zq.provenance.at("partition_geometry_source").as_string().find(
                  "; backup GPT: ValueError: backup GPT header CRC32 mismatch)") != std::string::npos);
        /* the probe placed the partitions but no uberblock verifies: the parse form refuses (the walk check); the
         * survivor-read form (no walk check) opens to no_uberblock */
        for (const auto &p : img)
            for (uint64_t lo : {uint64_t(0), L, part - 2 * L, part - L})
                zero(p, s0 + lo + 128 * 1024, 128 * 1024);
        try {
            walk(img, {0, 1, 2, 3}, e4);
            FAIL("no refusal");
        } catch (const Refusal &e) {
            CHECK(e.stage() == "vdev_label_roles_or_geometry");
            CHECK(std::string(e.what()) ==
                  "ValueError: no member of " + names + " has a readable GPT; the vdev-label probe placed the "
                  "partitions but the walk's blocks did not verify (no_uberblock: no valid uberblock on any member)");
        }
        const Run e3b = walk(img, {0, 1, 2, 3}, {{"column_partial", "1"}});
        CHECK(e3b.fr.stats.at("walk_reached").as_string() == "no_uberblock");
        /* L3 unreadable on every member: one end region fits two vdev sizes, no probe; the pre-fix refusal */
        for (const auto &p : img)
            zero(p, s0 + part - L + 16 * 1024, 112 * 1024);
        try {
            walk(img, {0, 1, 2, 3}, {});
            FAIL("no refusal");
        } catch (const Refusal &e) {
            CHECK(e.stage() == "vdev_label_roles");
            CHECK(std::string(e.what()) == "ValueError: no member of " + names + " has a readable GPT");
        }
    }
    SECTION("one member's primary GPT readable: the pre-fix borrowing, no fallback") {
        for (size_t k = 1; k < img.size(); k++)
            zero(img[k], 0, 34 * 512);
        const Run r = walk(img, {0, 1, 2, 3}, e4);
        CHECK(r.walk_out == ref.walk_out);
        CHECK(!r.fr.stats.at("provenance").has("partition_fallback"));
        CHECK(r.fr.stats.at("provenance").at("partition_geometry_source").as_string().rfind(
                  "disk 0: own GPT at LBA1; disk 1: borrowed from a peer member (identical `zpool create` layout); "
                  "this member's own GPT is unreadable: ValueError: Not a GPT header at LBA1 of ",
                  0) == 0);
    }
    std::remove((d + "/zf.jsonl").c_str());
    if (!std::getenv("RAID_TEST_KEEP"))
        for (const auto &p : img)
            std::remove(p.c_str());
}

TEST_CASE("zfs_walk (label fallback): dRAID geometry from the labelled members when one member has no label",
          "[zfs_walk][label_fallback]") {
    /* labels that carry dRAID's geometry keys (5 children, 2 parity, 3 data, 1 group); the blocks are RAID-Z laid
     * out, so the dRAID walk verifies none -- what is pinned is the member-role / geometry stage */
    const auto img = build_pool("zd", 5, 2, true, true);
    const std::string d = tmpdir();
    const std::map<std::string, std::string> o{{"block_reader", "draid"}, {"walk_out", d + "/zd.jsonl"}};
    const Run all = walk(img, {0, 1, 2, 3, 4}, o);
    CHECK(!all.fr.stats.has("draid_geometry_source"));
    /* member 0: every label's config region unreadable (L0, L1, L2, L3) -> placed by elimination */
    {
        std::fstream f(img[0], std::ios::in | std::ios::out | std::ios::binary);
        const Bytes z(112 * 1024, 0);
        const uint64_t s0 = 1024 * 1024, part = 8 * 1024 * 1024, L = 256 * 1024;
        for (uint64_t lo : {uint64_t(0), L, part - 2 * L, part - L}) {
            f.seekp(long(s0 + lo + 16 * 1024));
            f.write(reinterpret_cast<const char *>(z.data()), long(z.size()));
        }
    }
    const Run r = walk(img, {0, 1, 2, 3, 4}, o); /* pre-fix: vdev_label_roles_or_geometry TypeError */
    CHECK(r.fr.stats.at("draid_geometry_source").as_string() ==
          "the agreeing labels of devidx [1, 2, 3, 4]; devidx [0] carried no readable label (placed by elimination), "
          "so its geometry is theirs");
    CHECK(r.fr.stats.at("draid").dump() == all.fr.stats.at("draid").dump());
    std::remove((d + "/zd.jsonl").c_str());
    if (!std::getenv("RAID_TEST_KEEP"))
        for (const auto &p : img)
            std::remove(p.c_str());
}

TEST_CASE("zfs_walk --eof-known: corpus 8-wide RAID-Z2, 3 members gone, tail blocks whose missing columns are padding "
          "(RAID_CORPUS; skipped when unset)",
          "[zfs_walk][eof_known]") {
    const char *c = std::getenv("RAID_CORPUS");
    if (!c || !*c) {
        WARN("RAID_CORPUS unset: corpus test skipped");
        return;
    }
    std::vector<std::string> imgs;
    for (int i = 0; i < 8; i++)
        imgs.push_back(std::string(c) + "/c4_zfs_raidz2_8disk/clean_realistic/disk" + std::to_string(i) + ".raw");
    const std::vector<int> held{0, 1, 2, 3, 5};
    Run plain = walk(imgs, held, {{"column_partial", "1"}});
    Run eof = walk(imgs, held, {{"column_partial", "1"}, {"eof_known", "1"}});
    /* the Dissect extension's walk on the same members, without and with its known zeros past EOF */
    CHECK(sha_hex(plain.fr.pr.data.data(), plain.fr.pr.data.size()) ==
          "e3aac3cb03ca89419aba201d511ddcebb5f466bcfa23c3794e41c330a8ea32dc");
    CHECK(sha_hex(eof.fr.pr.data.data(), eof.fr.pr.data.size()) ==
          "902615b29c48ba09c3d7dd9f48fedee0b3c85e6a2bb0d154876c67e896d02154");
    REQUIRE(eof.fr.stats.has("route_totals"));
    const Json &rt = eof.fr.stats.at("route_totals");
    REQUIRE(rt.has("eof_known_zero"));
    CHECK(rt.at("eof_known_zero").as_int() > 0);
    CHECK_FALSE(plain.fr.stats.at("route_totals").has("eof_known_zero"));
    CHECK(eof.fr.stats.at("eof_known").as_bool());
}

/* ---- --opt per_position=1: the per-position read of refused L0 data blocks ---- */

/* every rebuilt range carries a verdict of the closed set */
static bool pp_verdict_ok(const std::string &v) {
    return v == "block checksum verified" || v == "parity cross-check agrees" || v == "unverifiable rebuild";
}

/* E3b form: every byte of `pp` outside its failed blocks and per-position gaps equals the all-member read */
static void pp_check_e3b(const Run &pp, const Run &all, uint64_t *outside, uint64_t *gap_bytes, uint64_t *wrong) {
    std::map<std::string, const Json *> ref;
    uint64_t bad_reason = 0, bad_verdict = 0, bad_record = 0;
    for (const auto &f : all.fr.stats.at("files").items())
        ref[f.at("path").as_string()] = &f;
    for (const auto &f : pp.fr.stats.at("files").items()) {
        auto it = ref.find(f.at("path").as_string());
        if (it == ref.end())
            continue;
        const uint64_t bs = f.at("datablksz").as_uint(), span = f.at("n_l0").as_uint() * bs;
        std::vector<bool> gm(size_t(span), false);
        for (const auto &x : f.at("failed").items())
            for (uint64_t b = x[0].as_uint() * bs; b < (x[0].as_uint() + 1) * bs && b < span; b++)
                gm[size_t(b)] = true;
        if (!f.has("gaps") || !f.has("rebuilt") || !f.has("size")) {
            bad_record++;
            continue;
        }
        if (!f.at("size").is_null() && it->second->has("blob_offset"))
            bad_record += f.at("size").as_uint() > span;
        for (const auto &g : f.at("gaps").items()) {
            bad_reason += g[2].as_string().rfind("data: per_position: ", 0) != 0;
            for (uint64_t b = g[0].as_uint(); b < g[0].as_uint() + g[1].as_uint() && b < span; b++)
                gm[size_t(b)] = true;
        }
        for (const auto &r : f.at("rebuilt").items())
            bad_verdict += !pp_verdict_ok(r[2].as_string());
        const uint64_t a = f.at("blob_offset").as_uint(), b = it->second->at("blob_offset").as_uint();
        for (uint64_t k = 0; k < span; k++) {
            if (gm[size_t(k)]) {
                (*gap_bytes)++;
                continue;
            }
            (*outside)++;
            if (pp.fr.pr.data[size_t(a + k)] != all.fr.pr.data[size_t(b + k)])
                (*wrong)++;
        }
    }
    CHECK(bad_record == 0);
    CHECK(bad_reason == 0);
    CHECK(bad_verdict == 0);
}

TEST_CASE("zfs_walk --opt per_position: synthetic 8-wide RAID-Z2, 3 members gone, E3b form",
          "[zfs_walk][per_position]") {
    const auto img = build_pool("pp8", 8, 2);
    const Run all = walk(img, {0, 1, 2, 3, 4, 5, 6, 7}, {{"column_partial", "1"}});
    for (const std::vector<int> &held : {std::vector<int>{0, 2, 4, 5, 7}, std::vector<int>{1, 3, 4, 6, 7}}) {
        const Run plain = walk(img, held, {{"column_partial", "1"}});
        const Run off = walk(img, held, {{"column_partial", "1"}, {"per_position", "0"}});
        const Run pp = walk(img, held, {{"column_partial", "1"}, {"per_position", "1"}});
        /* flag off: byte for byte the read without the option */
        CHECK(off.fr.pr.data == plain.fr.pr.data);
        CHECK(summary(off.fr).dump() == summary(plain.fr).dump());
        CHECK(!off.fr.stats.has("per_position"));
        /* flag on: blocks no longer failed whole; every byte outside the gaps is the all-member byte */
        CHECK(pp.fr.stats.at("per_position").as_bool());
        const Json &rt = pp.fr.stats.at("route_totals");
        REQUIRE(rt.has("per_position"));
        CHECK(rt.at("per_position").as_int() > 0);
        CHECK(pp.fr.stats.at("per_position_totals").at("blocks").as_int() == rt.at("per_position").as_int());
        uint64_t out_pp = 0, gap_pp = 0, wrong_pp = 0;
        pp_check_e3b(pp, all, &out_pp, &gap_pp, &wrong_pp);
        CHECK(wrong_pp == 0);
        /* the plain read's served bytes (outside its failed blocks) */
        uint64_t plain_served = 0;
        for (const auto &f : plain.fr.stats.at("files").items())
            plain_served += (f.at("n_l0").as_uint() - f.at("failed").size()) * f.at("datablksz").as_uint();
        CHECK(out_pp > plain_served);
        uint64_t failed_pp = 0, failed_plain = 0;
        for (const auto &f : pp.fr.stats.at("files").items())
            failed_pp += f.at("failed").size();
        for (const auto &f : plain.fr.stats.at("files").items())
            failed_plain += f.at("failed").size();
        CHECK(failed_pp + uint64_t(rt.at("per_position").as_int()) == failed_plain);
        /* the reason of a per-position gap names the unknown columns against nparity */
        bool seen = false;
        for (const auto &f : pp.fr.stats.at("files").items())
            for (const auto &g : f.at("gaps").items())
                seen = seen || g[2].as_string().find("exceeds this vdev's nparity (2)") != std::string::npos;
        CHECK(seen);
    }
    /* all members: nothing refused, per_position changes nothing */
    const Run allpp = walk(img, {0, 1, 2, 3, 4, 5, 6, 7}, {{"column_partial", "1"}, {"per_position", "1"}});
    CHECK(allpp.fr.pr.data == all.fr.pr.data);
    CHECK(!allpp.fr.stats.at("route_totals").has("per_position"));
    if (!std::getenv("RAID_TEST_KEEP"))
        for (const auto &p : img)
            std::remove(p.c_str());
}

TEST_CASE("zfs_walk --opt per_position: E4 parse form, walk_out gaps and reasons", "[zfs_walk][per_position]") {
    const auto img = build_pool("pp4e", 4, 2);
    const std::string d = tmpdir();
    const Run all = walk(img, {0, 1, 2, 3}, {{"block_reader", "raidz"}, {"walk_out", d + "/pp_all.jsonl"}});
    const Run plain = walk(img, {0}, {{"block_reader", "raidz"}, {"walk_out", d + "/pp_plain.jsonl"}});
    const Run off = walk(img, {0}, {{"block_reader", "raidz"}, {"walk_out", d + "/pp_off.jsonl"}, {"per_position", "0"}});
    const Run pp = walk(img, {0}, {{"block_reader", "raidz"}, {"walk_out", d + "/pp_on.jsonl"}, {"per_position", "1"}});
    CHECK(off.walk_out == plain.walk_out);
    CHECK(off.fr.pr.data == plain.fr.pr.data);
    auto lines = [](const std::string &s) {
        std::vector<Json> v;
        std::stringstream ss(s);
        std::string l;
        while (std::getline(ss, l))
            if (!l.empty())
                v.push_back(Json::parse(l));
        return v;
    };
    std::map<std::string, Json> ref;
    for (const auto &j : lines(all.walk_out))
        ref[j.at("p").as_string()] = j;
    uint64_t outside = 0, wrong = 0, gapb = 0, plain_gapb = 0, tail_unverified_wrong = 0, bad_verdict = 0;
    for (const auto &j : lines(plain.walk_out))
        for (const auto &g : j.at("gaps").items())
            plain_gapb += g[1].as_uint();
    size_t nfiles = 0;
    for (const auto &j : lines(pp.walk_out)) {
        REQUIRE(j.has("gap_reasons"));
        REQUIRE(j.has("rebuilt"));
        CHECK(j.at("gap_reasons").size() == j.at("gaps").size());
        auto it = ref.find(j.at("p").as_string());
        if (it == ref.end())
            continue;
        nfiles++;
        const uint64_t pos = j.at("segs")[0][1].as_uint(), size = j.at("s").as_uint();
        const uint64_t rpos = it->second.at("segs")[0][1].as_uint();
        std::vector<bool> gm(size_t(size), false), unv(size_t(size), false);
        for (const auto &g : j.at("gaps").items())
            for (uint64_t b = g[0].as_uint() - pos; b < g[0].as_uint() - pos + g[1].as_uint(); b++)
                gm[size_t(b)] = true;
        for (const auto &r : j.at("rebuilt").items())
            bad_verdict += !pp_verdict_ok(r[2].as_string());
        for (const auto &r : j.at("rebuilt").items())
            if (r[2].as_string() != "block checksum verified")
                for (uint64_t b = r[0].as_uint() - pos; b < r[0].as_uint() - pos + r[1].as_uint(); b++)
                    unv[size_t(b)] = true;
        const uint64_t bs = j.at("bs").as_uint(), tail = (size ? size - 1 : 0) / bs * bs;
        for (uint64_t k = 0; k < size; k++) {
            if (gm[size_t(k)]) {
                gapb++;
                continue;
            }
            outside++;
            if (pp.fr.pr.data[size_t(pos + k)] == all.fr.pr.data[size_t(rpos + k)])
                continue;
            /* the fixture writes random bytes past a.bin's EOF in its tail block, where ZFS writes zeros: a
             * position rebuilt there with the padding taken as zero (no checksum can confirm it while other
             * positions stay unsolved) is wrong on this fixture only, and it is tagged an unverified rebuild */
            if (k >= tail && unv[size_t(k)])
                tail_unverified_wrong++;
            else
                wrong++;
        }
    }
    CHECK(nfiles > 0);
    CHECK(bad_verdict == 0);
    CHECK(wrong == 0);
    CHECK(tail_unverified_wrong == 505); /* block 19, bytes +1536..+2047: one 512-byte piece */
    CHECK(gapb < plain_gapb);
    CHECK(pp.fr.stats.at("route_totals").has("per_position"));
    for (const char *f : {"/pp_all.jsonl", "/pp_plain.jsonl", "/pp_off.jsonl", "/pp_on.jsonl"})
        std::remove((d + f).c_str());
    if (!std::getenv("RAID_TEST_KEEP"))
        for (const auto &p : img)
            std::remove(p.c_str());
}

TEST_CASE("zfs_walk --opt per_position: argument contract", "[zfs_walk][per_position]") {
    Request req;
    req.format = "zfs";
    req.images = {"/nonexistent/a.raw"};
    req.mapfiles = {"-"};
    req.opts = {{"walk", "all_files"}, {"per_position", "2"}};
    try {
        zfs_read_file(req);
        FAIL("no refusal");
    } catch (const Refusal &e) {
        CHECK(e.stage() == "arguments");
        CHECK(std::string(e.what()).find("per_position") != std::string::npos);
    }
}

TEST_CASE("zfs_walk --opt per_position: corpus 8-wide RAID-Z2, 3 members gone (RAID_CORPUS; skipped when unset)",
          "[zfs_walk][per_position]") {
    const char *c = std::getenv("RAID_CORPUS");
    if (!c || !*c) {
        WARN("RAID_CORPUS unset: corpus test skipped");
        return;
    }
    std::vector<std::string> imgs;
    for (int i = 0; i < 8; i++)
        imgs.push_back(std::string(c) + "/c4_zfs_raidz2_8disk/clean_realistic/disk" + std::to_string(i) + ".raw");
    const std::vector<int> held{0, 1, 2, 3, 5};
    const Run all = walk(imgs, {0, 1, 2, 3, 4, 5, 6, 7}, {{"column_partial", "1"}, {"eof_known", "1"}});
    const Run off = walk(imgs, held, {{"column_partial", "1"}, {"eof_known", "1"}, {"per_position", "0"}});
    const Run pp = walk(imgs, held, {{"column_partial", "1"}, {"eof_known", "1"}, {"per_position", "1"}});
    /* flag off: the read of the same members without the option (the --eof-known pin above) */
    CHECK(sha_hex(off.fr.pr.data.data(), off.fr.pr.data.size()) ==
          "902615b29c48ba09c3d7dd9f48fedee0b3c85e6a2bb0d154876c67e896d02154");
    uint64_t outside = 0, gapb = 0, wrong = 0;
    pp_check_e3b(pp, all, &outside, &gapb, &wrong);
    CHECK(wrong == 0);
    CHECK(pp.fr.stats.at("route_totals").at("per_position").as_int() > 0);
}
