/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * btrfs backend.
 *
 * Chunk stream, B-tree, filesystem walk and file reads for Btrfs. See btrfs_chunk.hpp for the
 * member-read semantics.
 */
#include "btrfs_chunk.hpp"

#include "backend.hpp"
#include "gf256.hpp"
#include "raidz.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>
#include <tuple>
#if __has_include(<zlib.h>)
#include <zlib.h>
#define BTRFS_HAVE_ZLIB 1
#endif

namespace tsk_raid {
namespace btrfs {

/* ------------------------------------------------------------------------------ small helpers */

static inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t le64(const uint8_t *p) { return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32); }

std::string hex(uint64_t v) {
    char b[24];
    snprintf(b, sizeof(b), "0x%llx", (unsigned long long)v);
    return b;
}

std::string uuid_str(const uint8_t *b) {
    char s[40];
    snprintf(s, sizeof(s), "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1],
             b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return s;
}

std::string profile_name(uint64_t type) {
    switch (type & BG_PROFILE_MASK) {
    case 0: return "SINGLE";
    case BG_RAID0: return "RAID0";
    case BG_RAID1: return "RAID1";
    case BG_RAID1C3: return "RAID1C3";
    case BG_RAID1C4: return "RAID1C4";
    case BG_DUP: return "DUP";
    case BG_RAID10: return "RAID10";
    case BG_RAID5: return "RAID5";
    case BG_RAID6: return "RAID6";
    default: return "UNKNOWN(" + hex(type & BG_PROFILE_MASK) + ")";
    }
}

std::string block_group_kind(uint64_t type) {
    std::string s;
    auto add = [&](uint64_t f, const char *n) {
        if (type & f) {
            if (!s.empty()) s += "|";
            s += n;
        }
    };
    add(BG_DATA, "DATA");
    add(BG_SYSTEM, "SYSTEM");
    add(BG_METADATA, "METADATA");
    return s;
}

void raid_attributes(uint64_t type, int &ncopies, int &nparity, int &tolerated) {
    /* BTRFS_RAID_ATTRIBUTES: (ncopies, nparity, tolerated_failures) */
    switch (type & BG_PROFILE_MASK) {
    case 0: ncopies = 1; nparity = 0; tolerated = 0; return;
    case BG_RAID0: ncopies = 1; nparity = 0; tolerated = 0; return;
    case BG_RAID1: ncopies = 2; nparity = 0; tolerated = 1; return;
    case BG_DUP: ncopies = 2; nparity = 0; tolerated = 0; return;
    case BG_RAID10: ncopies = 2; nparity = 0; tolerated = 1; return;
    case BG_RAID5: ncopies = 1; nparity = 1; tolerated = 1; return;
    case BG_RAID6: ncopies = 1; nparity = 2; tolerated = 2; return;
    case BG_RAID1C3: ncopies = 3; nparity = 0; tolerated = 2; return;
    case BG_RAID1C4: ncopies = 4; nparity = 0; tolerated = 3; return;
    default: throw Error("unknown block group profile " + hex(type & BG_PROFILE_MASK));
    }
}

const uint64_t PARTIAL_SUBBLOCK_SIZES[2] = {4096, 512};
const char *const REBUILD_CSUM_MISMATCH = "rebuild_csum_mismatch";

static bool starts_with(const std::string &s, const char *p) { return s.compare(0, strlen(p), p) == 0; }

/* ---------------------------------------------------------------------------------- crc32c */

static uint32_t g_crc_table[256];
static bool g_crc_init = false;

static void crc_init() {
    if (g_crc_init) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) c = (c & 1) ? (c >> 1) ^ 0x82F63B78u : (c >> 1);
        g_crc_table[i] = c;
    }
    g_crc_init = true;
}

static uint32_t crc_raw(uint32_t reg, const uint8_t *d, size_t n) {
    crc_init();
    for (size_t i = 0; i < n; i++) reg = g_crc_table[(reg ^ d[i]) & 0xFF] ^ (reg >> 8);
    return reg;
}

uint32_t crc32c(const uint8_t *data, size_t len) { return crc_raw(0xFFFFFFFFu, data, len) ^ 0xFFFFFFFFu; }

uint32_t name_hash(const std::string &name) {
    /* (crc32c.update(1, part) ^ 0xFFFFFFFF): update() starts the register at 1 ^ ~0 = ~1 and
     * returns reg ^ ~0; the second xor undoes that: the raw register from ~1, as the kernel. */
    return crc_raw(0xFFFFFFFEu, (const uint8_t *)name.data(), name.size());
}

/* --------------------------------------------------------------------------------- Device */

MetadataError::MetadataError(uint64_t o, uint64_t l, const std::string &r)
    : std::runtime_error("metadata read [" + std::to_string(o) + ":" + std::to_string(o + l) +
                         ") unrecoverable: " + r),
      off(o), len(l), reason(r) {}

Device::Device(SourcePtr src, std::string name)
    : m_src(std::move(src)), m_member(dynamic_cast<const MemberSource *>(m_src.get())), m_name(std::move(name)) {
    if (m_name.empty()) m_name = m_src->describe();
}

std::vector<uint8_t> Device::read(uint64_t off, size_t len) const {
    if (len == 0) return {};
    if (m_member) {
        /* the first (lowest) mapfile range overlapping [start, end) */
        const auto &bad = m_member->bad_ranges();
        auto it = std::upper_bound(bad.begin(), bad.end(), off,
                                   [](uint64_t o, const MapRange &r) { return o < r.off + r.len; });
        if (it != bad.end() && it->off < off + len) {
            throw OsError("simulated bad sector: read [" + std::to_string(off) + ":" + std::to_string(off + len) +
                          ") overlaps [" + std::to_string(it->off) + ":" + std::to_string(it->off + it->len) + ")");
        }
    }
    /* a raw file read past EOF is short, not an error */
    uint64_t end_of_image = m_member ? m_member->image_size() : m_src->size();
    size_t avail = off >= end_of_image ? 0 : (size_t)std::min<uint64_t>(len, end_of_image - off);
    if (avail == 0) return {};
    PartialRead pr = m_src->read_partial(off, avail);
    for (const Gap &g : pr.failures)
        if (g.off < off + avail) throw OsError(g.reason);
    pr.data.resize(avail);
    return std::move(pr.data);
}

/* ---------------------------------------------------------------------------- ChunkStream */

void ChunkStream::add_chunk(Chunk c) {
    /* skip a chunk we already have for this offset */
    auto idx = std::upper_bound(m_offsets.begin(), m_offsets.end(), c.offset) - m_offsets.begin();
    if (idx > 0) {
        const Chunk &ex = m_chunks[idx - 1];
        if (ex.offset <= c.offset && ex.offset + ex.length > c.offset) return;
    }
    int ncopies, nparity, tolerated;
    raid_attributes(c.type, ncopies, nparity, tolerated);
    c.data_stripes = (uint16_t)((c.num_stripes - nparity) / ncopies);
    /* RAID10 survives any number of
     * missing devices as long as no mirror group (sub_stripes consecutive stripes) loses every copy,
     * and even then only that group's stripes are lost: the per-group check is at read time
     * (copy_order / raid10_group), where read_partial lists a fully-missing group as a
     * failure. So a RAID10 chunk is never refused here and never flagged beyond tolerance. */
    const bool is_raid10 = (c.type & BG_RAID10) != 0;
    int missing = 0;
    for (const Stripe &s : c.stripes) {
        if (!s.dev) {
            /* beyond-tolerance opt-in: count every missing device; throw past the tolerance unless opted in */
            missing++;
            if (missing > tolerated && !is_raid10 && !m_allow_beyond)
                throw Error("Missing stripe disk for chunk offset " + hex(c.offset) + ": " + std::to_string(s.devid) +
                            " (" + s.dev_uuid + ")");
        }
    }
    c.beyond_tolerance = missing > tolerated && !is_raid10;
    m_offsets.insert(m_offsets.begin() + idx, c.offset);
    m_chunks.insert(m_chunks.begin() + idx, std::move(c));
}

void ChunkStream::add(uint64_t offset, const uint8_t *item, size_t item_len,
                      const std::map<uint64_t, DevicePtr> &devices) {
    if (item_len < 48) throw Error("chunk item too short at " + hex(offset));
    Chunk c;
    c.offset = offset;
    c.length = le64(item + 0);
    c.stripe_length = le64(item + 16);
    c.type = le64(item + 24);
    c.num_stripes = le16(item + 44);
    c.sub_stripes = le16(item + 46);
    c.data_stripes = 0;
    if (item_len < 48 + 32 * (size_t)c.num_stripes) throw Error("chunk item too short at " + hex(offset));
    for (uint16_t i = 0; i < c.num_stripes; i++) {
        const uint8_t *s = item + 48 + 32 * i;
        Stripe st;
        st.devid = le64(s);
        st.offset = le64(s + 8);
        st.dev_uuid = uuid_str(s + 16);
        auto it = devices.find(st.devid);
        st.dev = it == devices.end() ? nullptr : it->second;
        c.stripes.push_back(std::move(st));
    }
    if (c.stripe_length == 0) throw Error("chunk at " + hex(offset) + " has stripe_len 0");
    add_chunk(std::move(c));
}

uint64_t ChunkStream::size() const {
    uint64_t e = 0;
    for (const Chunk &c : m_chunks) e = std::max(e, c.offset + c.length);
    return e;
}

const Chunk *ChunkStream::chunk_at(uint64_t logical) const {
    auto idx = std::upper_bound(m_offsets.begin(), m_offsets.end(), logical) - m_offsets.begin();
    if (idx == 0) return nullptr;
    const Chunk &c = m_chunks[idx - 1];
    return logical < c.offset + c.length ? &c : nullptr;
}

namespace {

struct ReadInfo {
    uint64_t stripe_num;
    uint64_t stripe_idx;
    uint64_t stripe_offset;
    uint64_t stripe_remaining;
};

/* maps a chunk offset to its stripe (reference: __btrfs_map_block) */
ReadInfo get_stripe_read_info(const Chunk &c, uint64_t offset) {
    ReadInfo r;
    r.stripe_num = offset / c.stripe_length;
    r.stripe_offset = offset % c.stripe_length;
    r.stripe_idx = 0;
    if (c.type & BG_RAID0) {
        r.stripe_idx = r.stripe_num % c.num_stripes;
        r.stripe_num = r.stripe_num / c.num_stripes;
    } else if (c.type & BG_RAID1_MASK) {
        r.stripe_idx = 0; /* we don't care from which mirror we read */
    } else if (c.type & BG_DUP) {
        r.stripe_idx = 0;
    } else if (c.type & BG_RAID10) {
        /* The pair index is NOT the stripe index: with more than one mirror pair
         * (num_stripes > sub_stripes) column k is stripe k * sub_stripes, not stripe k (which
         * holds a copy of an earlier column). As the kernel's __btrfs_map_block:
         * stripe_index = (stripe_nr % factor) * sub_stripes; stripe_nr /= factor. With
         * num_stripes == sub_stripes (2-device RAID10) both readings coincide. */
        uint64_t factor = c.num_stripes / (c.sub_stripes ? c.sub_stripes : 2);
        uint64_t sub = c.sub_stripes ? c.sub_stripes : 2;
        r.stripe_idx = (r.stripe_num % factor) * sub;
        r.stripe_num = r.stripe_num / factor;
    } else if (c.type & BG_RAID56_MASK) {
        uint64_t sn = r.stripe_num / c.data_stripes;
        uint64_t si = r.stripe_num % c.data_stripes;
        r.stripe_num = sn;
        r.stripe_idx = (sn + si) % c.num_stripes;
    } else {
        r.stripe_idx = r.stripe_num % c.num_stripes;
        r.stripe_num = r.stripe_num / c.num_stripes;
    }
    if (c.type & BG_STRIPE_MASK)
        r.stripe_remaining = c.stripe_length - r.stripe_offset;
    else
        r.stripe_remaining = c.length - offset;
    return r;
}

std::vector<uint8_t> reconstruct_raid56(const Chunk &c, uint64_t row, int missing_idx, uint64_t stripe_offset,
                                        size_t length, const std::vector<int> &extra_missing = {});

/* the profile flag (chunk.type & BTRFS_BLOCK_GROUP_PROFILE_MASK) as text,
 * e.g. "<BTRFS_BLOCK_GROUP.RAID1: 16>"; SINGLE is "<BTRFS_BLOCK_GROUP: 0>" */
std::string profile_repr(uint64_t type) {
    uint64_t p = type & BG_PROFILE_MASK;
    if (p == 0) return "<BTRFS_BLOCK_GROUP: 0>";
    return "<BTRFS_BLOCK_GROUP." + profile_name(type) + ": " + std::to_string(p) + ">";
}

/* Reads a stripe whose device is missing, in a chunk with more
 * missing devices than its profile tolerates. Bytes only from a genuine surviving copy:
 * RAID1/RAID1C3/RAID1C4/DUP any present stripe (in chunk order), RAID5/6 parity reconstruction
 * (itself throwing when too few peers survive); RAID0/SINGLE throw. RAID10 never reaches this
 * function: it is read per mirror group (read_mirrored / mirror_unit). */
std::vector<uint8_t> read_stripe_beyond_tolerance(const Chunk &c, uint64_t stripe_num, uint64_t stripe_idx,
                                                  uint64_t stripe_offset, size_t length, int *served = nullptr) {
    const int idx = (int)(stripe_idx % c.num_stripes);
    const Stripe &missing = c.stripes[idx];
    if (c.type & BG_RAID56_MASK) return reconstruct_raid56(c, stripe_num, idx, stripe_offset, length);
    if (c.type & (BG_RAID1_MASK | BG_DUP)) {
        for (size_t k = 0; k < c.stripes.size(); k++) {
            const Stripe &copy = c.stripes[k];
            if (!copy.dev) continue;
            if (served) *served = (int)k;
            return copy.dev->read(copy.offset + stripe_offset + stripe_num * c.stripe_length, length);
        }
        throw Error("No surviving copy for chunk " + hex(c.offset) + " (" + profile_repr(c.type) + "): all " +
                    std::to_string(c.num_stripes) + " stripes missing");
    }
    throw Error("Stripe " + std::to_string(idx) + " of chunk " + hex(c.offset) + " (" + profile_repr(c.type) +
                ") is on missing device " + std::to_string(missing.devid) + " (" + missing.dev_uuid +
                ") and the profile holds no other copy of it");
}

/* the RAID10 mirror group of physical stripe `si` (__btrfs_map_block: the sub_stripes
 * consecutive stripes starting at si - si % sub_stripes are copies of one another), starting at si */
std::vector<int> raid10_group(const Chunk &c, uint64_t stripe_idx) {
    const int n = c.num_stripes, sub = c.sub_stripes ? c.sub_stripes : 2;
    const int si = (int)(stripe_idx % n), base = si - si % sub;
    std::vector<int> g;
    for (int i = 0; i < sub; i++) g.push_back(base + (si - base + i) % sub);
    return g;
}

/* read_mirrored: a RAID10 stripe.
 * A RAID10 stripe is read from the first present copy of its own mirror group whose read succeeds
 * (the kernel retries the next mirror on a failed read); Error when no copy of the group is
 * readable. It never steps into the next group (the generic `stripe_idx += 1` would read another
 * stripe's data) and it does not depend on how many devices the CHUNK misses: in earlier versions a
 * RAID10 chunk missing more devices than its tolerance (1) raised for every stripe whose target
 * device was absent, even with the stripe's mirror partner present (c4_btrfs_raid10 survivors
 * {0,3}, {1,2}, {1,3} refused, {0,2} served with an 872 MB gap). */
std::vector<uint8_t> read_mirrored(const Chunk &c, uint64_t stripe_num, uint64_t stripe_idx, uint64_t stripe_offset,
                                   size_t length) {
    std::string reasons;
    for (int idx : raid10_group(c, stripe_idx)) {
        if (idx >= (int)c.stripes.size()) continue;
        const Stripe &s = c.stripes[idx];
        if (!s.dev) {
            reasons += (reasons.empty() ? "" : "; ") + ("stripe " + std::to_string(idx) + " (devid " +
                                                        std::to_string(s.devid) + ") missing");
            continue;
        }
        try {
            return s.dev->read(s.offset + stripe_offset + stripe_num * c.stripe_length, length);
        } catch (const OsError &e) {
            reasons += (reasons.empty() ? "" : "; ") + ("stripe " + std::to_string(idx) + " (devid " +
                                                        std::to_string(s.devid) + ") read failed: " + e.what());
        }
    }
    throw Error("No readable copy for chunk offset " + hex(c.offset) + " row " + std::to_string(stripe_num) + ": " +
                reasons);
}

std::vector<uint8_t> read_stripe(const Chunk &c, uint64_t stripe_num, uint64_t stripe_idx, uint64_t stripe_offset,
                                 size_t length) {
    if (c.type & BG_RAID10) /* only the copies of this stripe's own mirror group */
        return read_mirrored(c, stripe_num, stripe_idx, stripe_offset, length);
    const Stripe *s = &c.stripes[stripe_idx % c.num_stripes];
    if (!s->dev && c.beyond_tolerance)
        /* beyond tolerance: the fallbacks below assume add() guaranteed a surviving copy; here nothing does
         * (the generic "stripe_idx += 1" would return the NEXT device's bytes for RAID0/SINGLE) */
        return read_stripe_beyond_tolerance(c, stripe_num, stripe_idx, stripe_offset, length);
    int guard = 0;
    while (!s->dev) {
        /* "We already checked for the maximum amount of tolerated failures when adding the chunk,
         * so looping here should be safe" */
        if (c.type & BG_DUP)
            stripe_idx = 1;
        else if (c.type & BG_RAID56_MASK)
            return reconstruct_raid56(c, stripe_num, (int)(stripe_idx % c.num_stripes), stripe_offset, length);
        else
            stripe_idx += 1;
        s = &c.stripes[stripe_idx % c.num_stripes];
        if (++guard > (int)c.num_stripes + 1) throw Error("no present stripe for chunk offset " + hex(c.offset));
    }
    return s->dev->read(s->offset + stripe_offset + stripe_num * c.stripe_length, length);
}

std::vector<uint8_t> reconstruct_raid56(const Chunk &c, uint64_t row, int missing_idx, uint64_t stripe_offset,
                                        size_t length, const std::vector<int> &extra_missing) {
    const int num_stripes = c.num_stripes;
    const int data_stripes = c.data_stripes;
    const bool is_raid6 = (c.type & BG_RAID6) != 0;

    auto column_of = [&](int p) -> int {
        return (int)(((int64_t)p - (int64_t)(row % num_stripes) + num_stripes) % num_stripes);
    };
    auto read_physical = [&](int p) -> std::vector<uint8_t> {
        const Stripe &s = c.stripes[p];
        std::vector<uint8_t> got = s.dev->read(s.offset + stripe_offset + row * c.stripe_length, length);
        if (got.size() != length)
            throw OsError("short read on stripe " + std::to_string(p) + ": wanted " + std::to_string(length) +
                          ", got " + std::to_string(got.size()));
        return got;
    };

    const int target_col = column_of(missing_idx);
    if (target_col >= data_stripes)
        throw Error("Cannot reconstruct non-data stripe column " + std::to_string(target_col) +
                    " for chunk offset " + hex(c.offset));

    std::vector<bool> missing_phys(num_stripes, false);
    for (int p = 0; p < num_stripes; p++)
        if (!c.stripes[p].dev) missing_phys[p] = true;
    missing_phys[missing_idx] = true;
    for (int p : extra_missing) missing_phys[p] = true;
    std::vector<bool> missing_col(num_stripes, false);
    for (int p = 0; p < num_stripes; p++)
        if (missing_phys[p]) missing_col[column_of(p)] = true;
    std::vector<int> missing_data_cols;
    for (int col = 0; col < data_stripes; col++)
        if (missing_col[col]) missing_data_cols.push_back(col);
    const bool p_missing = missing_col[data_stripes];
    const bool q_missing = is_raid6 && missing_col[data_stripes + 1];

    /* the present data columns, read in column order */
    std::vector<std::pair<int, std::vector<uint8_t>>> present_data;
    for (int col = 0; col < data_stripes; col++)
        if (!missing_col[col]) present_data.emplace_back(col, read_physical((int)((row + col) % num_stripes)));

    if (missing_data_cols.size() == 1) {
        const int missing_c = missing_data_cols[0];
        if (!p_missing) {
            std::vector<uint8_t> result = read_physical((int)((row + data_stripes) % num_stripes));
            for (auto &pd : present_data) gf::xor_acc(result.data(), pd.second.data(), length);
            return result;
        }
        if (is_raid6 && !q_missing) {
            std::vector<uint8_t> acc = read_physical((int)((row + data_stripes + 1) % num_stripes));
            for (auto &pd : present_data) gf::mul_acc(acc.data(), pd.second.data(), length, gf::pow_g(pd.first));
            std::vector<uint8_t> out(length);
            gf::mul_buf(out.data(), acc.data(), length, gf::inv(gf::pow_g(missing_c)));
            return out;
        }
        throw Error("Cannot reconstruct chunk offset " + hex(c.offset) +
                    ": missing data stripe with no surviving parity to reconstruct it from");
    }

    if (missing_data_cols.size() == 2 && is_raid6 && !p_missing && !q_missing) {
        const int x = missing_data_cols[0], y = missing_data_cols[1];
        std::vector<uint8_t> pxy = read_physical((int)((row + data_stripes) % num_stripes));
        std::vector<uint8_t> qxy = read_physical((int)((row + data_stripes + 1) % num_stripes));
        for (auto &pd : present_data) {
            gf::xor_acc(pxy.data(), pd.second.data(), length);
            gf::mul_acc(qxy.data(), pd.second.data(), length, gf::pow_g(pd.first));
        }
        const uint8_t gx = gf::pow_g(x), gy = gf::pow_g(y);
        /* dx = (qxy ^ pxy*gy) * inv(gx ^ gy); dy = dx ^ pxy */
        std::vector<uint8_t> t = qxy;
        gf::mul_acc(t.data(), pxy.data(), length, gy);
        std::vector<uint8_t> dx(length);
        gf::mul_buf(dx.data(), t.data(), length, gf::inv((uint8_t)(gx ^ gy)));
        if (target_col == x) return dx;
        gf::xor_acc(dx.data(), pxy.data(), length);
        return dx;
    }

    throw Error("Cannot reconstruct chunk offset " + hex(c.offset) + ": too many missing stripes to recover");
}

/* the stripes of this row that are missing or do not read whole (except `exclude`) */
std::vector<int> probe_unavailable(const Chunk &c, uint64_t row, uint64_t stripe_offset, size_t length, int exclude) {
    std::vector<int> bad;
    for (int p = 0; p < (int)c.stripes.size(); p++) {
        if (p == exclude) continue;
        const Stripe &s = c.stripes[p];
        if (!s.dev) {
            bad.push_back(p);
            continue;
        }
        try {
            std::vector<uint8_t> got = s.dev->read(s.offset + stripe_offset + row * c.stripe_length, length);
            if (got.size() != length) bad.push_back(p);
        } catch (const OsError &) {
            bad.push_back(p);
        }
    }
    return bad;
}

std::string short_read_msg(int phys, size_t want, size_t got) {
    return "short read on stripe " + std::to_string(phys) + ": wanted " + std::to_string(want) + ", got " +
           std::to_string(got);
}

/* `first` empty = a formally missing stripe */
std::pair<std::vector<uint8_t>, std::string> rebuild_unit(const Chunk &c, uint64_t stripe_num, int phys,
                                                          uint64_t stripe_offset, size_t length,
                                                          const std::string *first) {
    std::string detail;
    if (!first) {
        detail = "stripe " + std::to_string(phys) + " missing";
    } else {
        detail = "stripe read failed (" + *first + "), reconstructed";
        try {
            return {reconstruct_raid56(c, stripe_num, phys, stripe_offset, length), detail};
        } catch (const Error &) {
        } catch (const OsError &) {
        }
    }
    std::vector<int> extra = probe_unavailable(c, stripe_num, stripe_offset, length, phys);
    return {reconstruct_raid56(c, stripe_num, phys, stripe_offset, length, extra), detail};
}

/* one read unit, RAID5/6 path (the non-RAID5/6 path is mirror_unit below) */
std::pair<std::vector<uint8_t>, std::optional<std::string>> read_unit_raid56(const Chunk &c, uint64_t stripe_num,
                                                                             uint64_t stripe_idx,
                                                                             uint64_t stripe_offset, size_t length) {
    const int phys = (int)(stripe_idx % c.num_stripes);
    const bool was_missing = !c.stripes[phys].dev;
    std::string first;
    try {
        std::vector<uint8_t> data = read_stripe(c, stripe_num, stripe_idx, stripe_offset, length);
        if (data.size() != length) throw OsError(short_read_msg(phys, length, data.size()));
        if (was_missing) return {std::move(data), "stripe " + std::to_string(phys) + " missing"};
        return {std::move(data), std::nullopt};
    } catch (const Error &e) {
        first = e.what();
    } catch (const OsError &e) {
        first = e.what();
    }
    auto r = rebuild_unit(c, stripe_num, phys, stripe_offset, length, was_missing ? nullptr : &first);
    return {std::move(r.first), std::move(r.second)};
}

/* For a non-RAID5/6 chunk, read_partial never throws for a media error and never accepts a
 * short read as data. It tries the chunk's copies in stripe order (skipping missing devices),
 * and on a failed or short read of a PRESENT copy falls back to the next copy. Bytes served by a
 * copy other than the first of copy_order (its device missing or its read failed) are recorded
 * as a Rebuilt with Verdict::UnverifiedCopy, as the md RAID1/RAID10 reader does: nothing checked
 * the served copy (the csum pass of read_partial covers parity rebuilds only); the bytes are the
 * same either way. When no copy reads, the span is split like a RAID5/6
 * span and only the unreadable sub-blocks become Gaps. */
std::vector<int> copy_order(const Chunk &c, uint64_t stripe_idx) {
    std::vector<int> order;
    const int n = c.num_stripes;
    if (c.type & BG_DUP) {
        order = {0, 1};
    } else if (c.type & BG_RAID1_MASK) {
        for (int i = 0; i < n; i++) order.push_back(i);
    } else if (c.type & BG_RAID10) {
        order = raid10_group(c, stripe_idx); /* the stripe's own mirror group, never the next */
    } else {
        order.push_back((int)(stripe_idx % n));
    }
    return order;
}

/* served: the stripe index whose copy was returned; first: the first stripe of copy_order */
std::vector<uint8_t> mirror_unit(const Chunk &c, uint64_t stripe_num, uint64_t stripe_idx, uint64_t stripe_offset,
                                 size_t length, int &served, int &first_copy) {
    const bool raid10 = (c.type & BG_RAID10) != 0;
    first_copy = copy_order(c, stripe_idx).front();
    if (c.beyond_tolerance && !raid10 && !c.stripes[stripe_idx % c.num_stripes].dev)
        /* beyond-tolerance semantics for a missing target in a beyond-tolerance chunk: only a genuine
         * surviving copy (RAID1/RAID1C3/RAID1C4/DUP, chunk order -- the same order copy_order gives them), else
         * Error. A failed read of that surviving copy is an OsError.
         * RAID10 is not refused here when its mirror partner is present: it is read per mirror group
         * below, whatever the chunk's count of missing devices, and fails only when every copy of
         * the group is absent (or unreadable). */
        return read_stripe_beyond_tolerance(c, stripe_num, stripe_idx, stripe_offset, length, &served);
    std::vector<int> order = copy_order(c, stripe_idx);
    std::string first, reasons;
    for (int p : order) {
        if (p >= (int)c.stripes.size()) continue;
        const Stripe &s = c.stripes[p];
        if (!s.dev) {
            if (raid10)
                reasons += (reasons.empty() ? "" : "; ") + ("stripe " + std::to_string(p) + " (devid " +
                                                            std::to_string(s.devid) + ") missing");
            continue;
        }
        try {
            std::vector<uint8_t> d = s.dev->read(s.offset + stripe_offset + stripe_num * c.stripe_length, length);
            if (d.size() != length) throw OsError(short_read_msg(p, length, d.size()));
            served = p;
            return d;
        } catch (const OsError &e) {
            if (first.empty()) first = e.what();
        }
    }
    if (first.empty()) {
        if (raid10) /* every copy of the mirror group is absent */
            throw Error("No readable copy for chunk offset " + hex(c.offset) + " row " + std::to_string(stripe_num) +
                        ": " + reasons);
        throw Error("no present stripe for chunk offset " + hex(c.offset));
    }
    throw OsError(first);
}

void add_failure(std::vector<Gap> &failures, uint64_t pos, uint64_t length, const std::string &reason) {
    /* coalesce with an adjacent preceding failure of the same kind */
    if (!failures.empty() && failures.back().off + failures.back().len == pos) {
        Gap &prev = failures.back();
        if (starts_with(prev.reason, REBUILD_CSUM_MISMATCH) == starts_with(reason, REBUILD_CSUM_MISMATCH)) {
            prev.len += length;
            return;
        }
    }
    failures.push_back(Gap{pos, length, reason});
}

struct SpanCtx {
    const Chunk &c;
    std::vector<uint8_t> &buf;
    uint64_t base;
    std::vector<Gap> &failures;
    std::vector<Rebuilt> &recovered;
    /* mirror-copy ranges (Verdict::UnverifiedCopy), kept apart from the parity rebuilds: the csum pass
     * (verify_rebuilt) would zero a mismatching sector, and a copy read changes no byte */
    std::vector<Rebuilt> &copies;
};

void read_span_partial(SpanCtx &x, uint64_t stripe_num, uint64_t stripe_idx, uint64_t stripe_offset, size_t length,
                       uint64_t pos, int level);
void split_unit(SpanCtx &x, uint64_t stripe_num, uint64_t stripe_idx, uint64_t stripe_offset, size_t length,
                uint64_t pos, int level);

void split_span(SpanCtx &x, uint64_t stripe_num, uint64_t stripe_idx, uint64_t stripe_offset, size_t length,
                uint64_t pos, int level) {
    const uint64_t granule = PARTIAL_SUBBLOCK_SIZES[level];
    uint64_t off = stripe_offset;
    const uint64_t end = stripe_offset + length;
    while (off < end) {
        uint64_t nxt = std::min(end, (off / granule + 1) * granule);
        read_span_partial(x, stripe_num, stripe_idx, off, (size_t)(nxt - off), pos + (off - stripe_offset), level + 1);
        off = nxt;
    }
}

void read_span_partial(SpanCtx &x, uint64_t stripe_num, uint64_t stripe_idx, uint64_t stripe_offset, size_t length,
                       uint64_t pos, int level) {
    const Chunk &c = x.c;
    const bool raid56 = (c.type & BG_RAID56_MASK) != 0;
    const bool can_split = level < 2 && length > PARTIAL_SUBBLOCK_SIZES[level < 2 ? level : 1];
    const int phys = (int)(stripe_idx % c.num_stripes);

    std::vector<uint8_t> data;
    std::optional<std::string> detail;
    int served = -1, first_copy = -1;
    try {
        if (raid56 && c.stripes[phys].dev) {
            std::string first;
            bool failed = false;
            try {
                data = read_stripe(c, stripe_num, stripe_idx, stripe_offset, length);
                if (data.size() != length) /* truncated device image: the tail is unavailable */
                    throw OsError(short_read_msg(phys, length, data.size()));
            } catch (const OsError &e) {
                failed = true;
                first = e.what();
            }
            if (failed) {
                if (can_split) {
                    split_unit(x, stripe_num, stripe_idx, stripe_offset, length, pos, level);
                    return;
                }
                auto r = rebuild_unit(c, stripe_num, phys, stripe_offset, length, &first);
                data = std::move(r.first);
                detail = std::move(r.second);
            }
        } else if (raid56) {
            auto r = read_unit_raid56(c, stripe_num, stripe_idx, stripe_offset, length);
            data = std::move(r.first);
            detail = std::move(r.second);
        } else {
            data = mirror_unit(c, stripe_num, stripe_idx, stripe_offset, length, served, first_copy);
        }
    } catch (const std::exception &e) {
        /* Error or OsError: split, or record at the finest size */
        if (!dynamic_cast<const Error *>(&e) && !dynamic_cast<const OsError *>(&e)) throw;
        if (can_split) {
            split_unit(x, stripe_num, stripe_idx, stripe_offset, length, pos, level);
            return;
        }
        add_failure(x.failures, pos, length, e.what());
        return;
    }
    std::memcpy(x.buf.data() + (pos - x.base), data.data(), length);
    /* a parity rebuild: nothing has checked it yet (verify_rebuilt upgrades it when the csum tree can) */
    if (detail) x.recovered.push_back(Rebuilt{pos, length, Verdict::UnverifiableRebuild, *detail});
    /* a later mirror copy served the unit (the first copy's device missing or its read failed) */
    if (served >= 0 && first_copy >= 0 && served != first_copy) {
        const Stripe &f = c.stripes[first_copy], &s = c.stripes[served];
        x.copies.push_back(Rebuilt{pos, length, Verdict::UnverifiedCopy,
                                   "primary stripe " + std::to_string(first_copy) + " (devid " + std::to_string(f.devid) +
                                       ") unavailable/unreadable, used mirror copy on stripe " + std::to_string(served) +
                                       " (devid " + std::to_string(s.devid) + ")"});
    }
}

/* split_span for one read unit; at level 0 the unit's mirror-copy ranges then coalesce among themselves
 * (adjacent ones, the first one's detail kept), never into a neighbouring unit's entry */
void split_unit(SpanCtx &x, uint64_t stripe_num, uint64_t stripe_idx, uint64_t stripe_offset, size_t length,
                uint64_t pos, int level) {
    const size_t first = x.copies.size();
    split_span(x, stripe_num, stripe_idx, stripe_offset, length, pos, level);
    if (level != 0) return;
    std::vector<Rebuilt> merged;
    for (size_t i = first; i < x.copies.size(); i++) {
        Rebuilt &r = x.copies[i];
        if (!merged.empty() && merged.back().off + merged.back().len == r.off)
            merged.back().len += r.len;
        else
            merged.push_back(std::move(r));
    }
    x.copies.resize(first);
    x.copies.insert(x.copies.end(), merged.begin(), merged.end());
}

} // namespace

PartialRead ChunkStream::read_partial(uint64_t offset, size_t length, bool verify_csum) {
    PartialRead out;
    if (length == 0) return out;
    out.data.assign(length, 0);
    std::vector<Gap> &failures = out.failures;
    std::vector<Rebuilt> &recovered = out.recovered;
    std::vector<Rebuilt> copies;

    uint64_t pos = offset;
    uint64_t remaining = length;
    size_t chunk_idx = std::upper_bound(m_offsets.begin(), m_offsets.end(), pos) - m_offsets.begin();
    const size_t chunks_len = m_chunks.size();

    while (remaining > 0) {
        if (chunk_idx > chunks_len || chunks_len == 0) {
            /* No chunk covers the rest of the request: zero AND flagged */
            failures.push_back(Gap{pos, remaining, "no chunk mapped for this offset"});
            break;
        }
        if (chunk_idx == 0) {
            /* legitimate sparse gap before the first chunk: zero, not a failure */
            uint64_t n = std::min(m_offsets[0] - pos, remaining);
            pos += n;
            remaining -= n;
        } else {
            const Chunk &chunk = m_chunks[chunk_idx - 1];
            if (pos < chunk.offset) {
                /* the request crosses an unmapped hole between two chunks: the hole is a Gap,
                 * like "no chunk" (never read through the next chunk at a negative offset). */
                uint64_t n = std::min(chunk.offset - pos, remaining);
                failures.push_back(Gap{pos, n, "no chunk mapped for this offset"});
                pos += n;
                remaining -= n;
                continue; /* same chunk, now at its start */
            }
            uint64_t chunk_offset = pos - chunk.offset;
            int64_t chunk_remaining = (int64_t)chunk.length - (int64_t)chunk_offset;
            SpanCtx x{chunk, out.data, offset, failures, recovered, copies};
            while (remaining > 0 && chunk_remaining > 0) {
                ReadInfo ri = get_stripe_read_info(chunk, chunk_offset);
                uint64_t stripe_read = std::min(ri.stripe_remaining, remaining);
                read_span_partial(x, ri.stripe_num, ri.stripe_idx, ri.stripe_offset, (size_t)stripe_read, pos, 0);
                pos += stripe_read;
                remaining -= stripe_read;
                chunk_offset += stripe_read;
                chunk_remaining -= (int64_t)stripe_read;
            }
        }
        chunk_idx += 1;
    }

    if (verify_csum && !recovered.empty()) {
        recovered = verify_rebuilt(offset, length, out.data, failures, recovered);
        std::stable_sort(failures.begin(), failures.end(), [](const Gap &a, const Gap &b) { return a.off < b.off; });
        std::vector<Gap> merged;
        for (const Gap &f : failures) add_failure(merged, f.off, f.len, f.reason);
        failures = std::move(merged);
    }
    if (!copies.empty()) {
        recovered.insert(recovered.end(), copies.begin(), copies.end());
        std::stable_sort(recovered.begin(), recovered.end(),
                         [](const Rebuilt &a, const Rebuilt &b) { return a.off < b.off; });
    }
    return out;
}

std::vector<Rebuilt> ChunkStream::verify_rebuilt(uint64_t offset, size_t length, std::vector<uint8_t> &buf,
                                                 std::vector<Gap> &failures, const std::vector<Rebuilt> &recovered) {
    if (!m_verifier) return recovered; /* a stream built without a filesystem has no csum tree */
    const uint64_t sector = m_verifier->sector_size();
    const uint64_t end = offset + length;
    struct Outcome {
        int kind; /* 0 ok, 1 bad, 2 unverified */
        std::string text;
        Verdict verdict = Verdict::UnverifiableRebuild; /* kind 0: BlockChecksumVerified */
    };
    std::map<uint64_t, Outcome> outcome;

    for (const Rebuilt &r : recovered) {
        uint64_t s = r.off / sector * sector;
        while (s < r.off + r.len) {
            if (!outcome.count(s)) {
                bool lost_here = false;
                for (const Gap &f : failures)
                    if (f.off < s + sector && s < f.off + f.len) {
                        lost_here = true;
                        break;
                    }
                bool whole;
                std::vector<uint8_t> data;
                if (lost_here) {
                    whole = false;
                } else if (s >= offset && s + sector <= end) {
                    data.assign(buf.begin() + (s - offset), buf.begin() + (s - offset + sector));
                    whole = true;
                } else {
                    /* the sector straddles the request: fetch the rest (unverified, no recursion) and
                     * overlay the bytes this request served */
                    PartialRead outer = read_partial(s, (size_t)sector, false);
                    whole = outer.failures.empty();
                    data = outer.data;
                    uint64_t lo = std::max(s, offset), hi = std::min(s + sector, end);
                    std::memcpy(data.data() + (lo - s), buf.data() + (lo - offset), hi - lo);
                }
                if (!whole) {
                    outcome[s] = Outcome{2, "unverified: part of the sector is unrecoverable"};
                } else {
                    std::optional<bool> ok;
                    std::string why;
                    try {
                        ok = m_verifier->verify_data_sector(s, data.data(), data.size());
                        why = ok.has_value() ? "" : m_verifier->csum_unverified_reason(s);
                    } catch (const std::exception &exc) {
                        ok.reset();
                        why = std::string("unverified: csum lookup failed (") + exc.what() + ")";
                    }
                    if (ok.has_value() && *ok)
                        outcome[s] = Outcome{0, "csum verified", Verdict::BlockChecksumVerified};
                    else if (ok.has_value())
                        outcome[s] = Outcome{1, std::string(REBUILD_CSUM_MISMATCH) + ": rebuilt data sector at logical " +
                                                    hex(s) +
                                                    " does not match its data checksum (stale or corrupt parity)"};
                    else
                        outcome[s] = Outcome{2, why};
                }
            }
            s += sector;
        }
    }

    std::vector<Rebuilt> nr;
    for (const Rebuilt &r : recovered) {
        uint64_t p = r.off;
        const uint64_t r_end = r.off + r.len;
        while (p < r_end) {
            uint64_t s = p / sector * sector;
            uint64_t q = std::min(r_end, s + sector);
            const Outcome &o = outcome[s];
            if (o.kind == 1) {
                std::fill(buf.begin() + (p - offset), buf.begin() + (q - offset), 0);
                failures.push_back(Gap{p, q - p, o.text});
            } else {
                std::string detail = r.how + "; " + o.text;
                if (!nr.empty() && nr.back().off + nr.back().len == p && nr.back().how == detail &&
                    nr.back().verdict == o.verdict)
                    nr.back().len += q - p;
                else
                    nr.push_back(Rebuilt{p, q - p, o.verdict, detail});
            }
            p = q;
        }
    }
    return nr;
}

std::vector<uint8_t> ChunkStream::read_strict(uint64_t off, size_t len) {
    /* A tree node is read through read_partial (the per-stripe dispatch with its mirror and
     * parity fallbacks), over exactly the node's bytes (no aligned 64 KiB window), and any Gap
     * fails the read: metadata is right or absent, never placeholder (StrictPartialView). */
    PartialRead pr = read_partial(off, len, false);
    if (!pr.failures.empty()) throw MetadataError(off, len, pr.failures.front().reason);
    return std::move(pr.data);
}

/* ---------------------------------------------------------------------------- superblock */

/* superblock fallback: the mirror copies inside the device (64 MiB,
 * 256 GiB; btrfs_sb_offset), each valid only with the magic, its own offset as bytenr and, for
 * crc32c, a matching checksum over [32, 4096); the highest generation wins (btrfs-progs
 * btrfs_read_dev_super, SBREAD_RECOVER). nullopt when no copy is valid. */
std::optional<Superblock> read_superblock_mirror(const Device &d, const std::string &why, std::string &fallback) {
    static const uint64_t mirrors[] = {uint64_t(64) << 20, uint64_t(256) << 30};
    std::optional<Superblock> best;
    uint64_t best_off = 0;
    for (uint64_t off : mirrors) {
        std::vector<uint8_t> raw;
        try {
            raw = d.read(off, 4096);
        } catch (const OsError &) {
            continue;
        }
        if (raw.size() != 4096)
            break; /* the copy does not fit on the device */
        if (std::memcmp(raw.data() + 0x40, "_BHRfS_M", 8) != 0)
            continue;
        Superblock sb = Superblock::parse(raw);
        if (sb.bytenr != off)
            continue;
        if (sb.csum_type == 0 && crc32c(raw.data() + 32, 4096 - 32) != le32(raw.data()))
            continue;
        if (!best || sb.generation > best->generation) {
            best = sb;
            best_off = off;
        }
    }
    if (best) {
        char hx[32];
        std::snprintf(hx, sizeof hx, "%#llx", (unsigned long long)best_off);
        fallback = std::string("superblock copy at ") + hx + " used; primary superblock at 0x10000 not used: " + why;
    }
    return best;
}

Superblock Superblock::parse(const std::vector<uint8_t> &raw) {
    Superblock sb;
    sb.raw = raw;
    const uint8_t *p = raw.data();
    std::memcpy(sb.fsid, p + 0x20, 16);
    sb.bytenr = le64(p + 0x30);
    sb.generation = le64(p + 0x48);
    sb.root = le64(p + 0x50);
    sb.chunk_root = le64(p + 0x58);
    sb.total_bytes = le64(p + 0x70);
    sb.num_devices = le64(p + 0x88);
    sb.sectorsize = le32(p + 0x90);
    sb.nodesize = le32(p + 0x94);
    sb.stripesize = le32(p + 0x9c);
    sb.sys_chunk_array_size = le32(p + 0xa0);
    sb.csum_type = le16(p + 0xc4);
    sb.devid = le64(p + 0xc9);
    std::memcpy(sb.dev_uuid, p + 0xc9 + 66, 16);
    const char *lab = (const char *)p + 0x12b;
    sb.label.assign(lab, strnlen(lab, 256));
    return sb;
}

/* --------------------------------------------------------------------------------- Cursor */

int cmp_key(const Key &k, std::optional<uint64_t> objectid, std::optional<uint8_t> type,
            std::optional<uint64_t> offset) {
    if (objectid) {
        if (k.objectid > *objectid) return 1;
        if (k.objectid < *objectid) return -1;
    }
    if (type) {
        if (k.type > *type) return 1;
        if (k.type < *type) return -1;
    }
    if (offset) {
        if (k.offset > *offset) return 1;
        if (k.offset < *offset) return -1;
    }
    return 0;
}

static const size_t HEADER_SIZE = 101; /* btrfs_header */
static const size_t ITEM_SIZE = 25;    /* btrfs_item */
static const size_t KEYPTR_SIZE = 33;  /* btrfs_key_ptr */

static Key parse_key(const uint8_t *p) { return Key{le64(p), p[8], le64(p + 9)}; }

Cursor::Cursor(Fs &fs, uint64_t root) : m_fs(fs), m_root(root) { reset(); }

void Cursor::reset() {
    m_node.reset();
    m_index.reset();
    m_path.clear();
    push(m_root);
}

void Cursor::push(uint64_t address) {
    m_path.emplace_back(m_node, m_index);
    m_node = m_fs.read_node(address);
    m_index = 0;
}

void Cursor::pop() {
    m_node = m_path.back().first;
    m_index = m_path.back().second;
    m_path.pop_back();
}

Key Cursor::read_key(int64_t index) const {
    size_t sz = m_node->level ? KEYPTR_SIZE : ITEM_SIZE;
    size_t off = HEADER_SIZE + sz * (size_t)index;
    if (index < 0 || off + 17 > m_node->raw.size()) throw Error("tree node item index out of range");
    return parse_key(m_node->raw.data() + off);
}

uint64_t Cursor::blockptr(int64_t index) const {
    size_t off = HEADER_SIZE + KEYPTR_SIZE * (size_t)index;
    if (index < 0 || off + 25 > m_node->raw.size()) throw Error("tree node key pointer out of range");
    return le64(m_node->raw.data() + off + 17);
}

bool Cursor::next_node() {
    while (m_index.has_value() && m_node && *m_index + 1 >= (int64_t)m_node->nritems) pop();
    if (!m_index.has_value() || !m_node) return false; /* "Reached end" */
    *m_index += 1;
    if (m_node->level) push(blockptr(*m_index));
    return true;
}

bool Cursor::next() {
    if (!next_node()) return false;
    while (m_node->level) push(blockptr(*m_index));
    return true;
}

Key Cursor::key() const { return read_key(*m_index); }

uint32_t Cursor::item_size() const {
    size_t off = HEADER_SIZE + ITEM_SIZE * (size_t)*m_index;
    return le32(m_node->raw.data() + off + 21);
}

std::vector<uint8_t> Cursor::data() const {
    if (m_node->level) throw Error("Cursor not set to a leaf");
    size_t off = HEADER_SIZE + ITEM_SIZE * (size_t)*m_index;
    uint32_t ioff = le32(m_node->raw.data() + off + 17);
    uint32_t isz = le32(m_node->raw.data() + off + 21);
    size_t start = HEADER_SIZE + ioff;
    if (start + isz > m_node->raw.size()) throw Error("tree item data out of range");
    return std::vector<uint8_t>(m_node->raw.begin() + start, m_node->raw.begin() + start + isz);
}

bool Cursor::search(std::optional<uint64_t> objectid, std::optional<uint8_t> type, std::optional<uint64_t> offset) {
    const std::optional<uint64_t> off0 = offset.has_value() ? offset : std::optional<uint64_t>(0);
    while (true) {
        if (m_node->nritems == 0) {
            m_index.reset();
            return false;
        }
        int64_t min_idx = 0, max_idx = (int64_t)m_node->nritems - 1;
        while (min_idx != max_idx) {
            int64_t test = (min_idx + max_idx) / 2;
            if (cmp_key(read_key(test), objectid, type, off0) < 0)
                min_idx = test + 1;
            else
                max_idx = test;
        }
        int result = cmp_key(read_key(min_idx), objectid, type, offset);
        if (m_node->level) {
            /* at a node level, if the key is larger than what we search, go down the previous one */
            if (result > 0 && min_idx > 0) min_idx -= 1;
            m_index = min_idx;
            push(blockptr(min_idx));
            continue;
        }
        if (result >= 0) {
            m_index = min_idx;
            return true;
        }
        if (min_idx == (int64_t)m_node->nritems - 1) {
            /* all keys in this leaf are smaller: travel to the next node */
            m_index = min_idx;
            if (next_node()) continue;
            m_index.reset();
            return false;
        }
        break;
    }
    m_index.reset();
    return false;
}

/* ------------------------------------------------------------------------------------ Fs */

/* ------------------------------------------------------------ member-set identity */

namespace {

/* Member-set identity: group the inputs by filesystem, select one set, verify and deduplicate. */

static const uint8_t DEV_ITEM_KEY = 216;
static const uint64_t DEV_ITEMS_OBJECTID = 1;

/* sys_chunk_stripe_pairs: (devid, dev_uuid hex) of every stripe of this superblock's own
 * sys_chunk_array; nullopt if it cannot be parsed or lists no stripe */
std::optional<std::set<std::pair<uint64_t, std::string>>> sys_chunk_stripe_pairs(const Superblock &sb) {
    const size_t size = sb.sys_chunk_array_size;
    if (size == 0 || size > 2048) return std::nullopt;
    const uint8_t *arr = sb.raw.data() + 0x32b;
    std::set<std::pair<uint64_t, std::string>> pairs;
    size_t pos = 0;
    while (pos < size) {
        if (pos + 17 > size) return std::nullopt;
        if (arr[pos + 8] != CHUNK_ITEM_KEY) return std::nullopt;
        pos += 17;
        if (pos + 48 > size) return std::nullopt;
        const size_t nst = le16(arr + pos + 44);
        pos += 48;
        for (size_t k = 0; k < nst; k++) {
            if (pos + 32 > size) return std::nullopt;
            pairs.emplace(le64(arr + pos), mix::hex_bytes(arr + pos + 16, 16));
            pos += 32;
        }
    }
    if (pairs.empty()) return std::nullopt;
    return pairs;
}

std::string devset_digest(const std::set<std::pair<uint64_t, std::string>> &pairs) {
    std::set<std::string> strs;
    for (const auto &p : pairs) strs.insert(std::to_string(p.first) + ":" + p.second);
    std::string text;
    for (const auto &x : strs) text += (text.empty() ? "" : "\n") + x;
    return mix::sha256_hex(text).substr(0, 16);
}

struct MemberSet {
    mix::Info info;
    std::vector<int> placed, pending; /* input indices, sorted */
    std::map<int, std::string> verification;
    std::map<int, std::string> excluded; /* assigned to info.excluded at the end */
    std::map<int, uint64_t> devid;
    std::map<int, std::string> uuid;
};

/* unreadable: inputs none of whose superblock copies could be read; their sb_fhs entry is
 * a placeholder. Listed with every identity field null and excluded member_metadata_unreadable (an
 * absent device, never placed). */
MemberSet select_member_set(const std::vector<std::pair<Superblock, DevicePtr>> &sb_fhs,
                            const std::optional<std::string> &configuration, const std::set<int> &unreadable) {
    MemberSet ms;
    std::vector<std::optional<std::set<std::pair<uint64_t, std::string>>>> pairs_by_input;
    std::vector<std::optional<std::string>> cids;
    for (size_t i = 0; i < sb_fhs.size(); i++) {
        if (unreadable.count(int(i))) {
            pairs_by_input.push_back(std::nullopt);
            cids.push_back(std::nullopt);
            ms.info.member(int(i)); /* every field null */
            continue;
        }
        const Superblock &sb = sb_fhs[i].first;
        auto pairs = sys_chunk_stripe_pairs(sb);
        std::optional<std::string> cid;
        if (pairs) cid = "btrfs:" + mix::hex_bytes(sb.fsid, 16) + "/devset:" + devset_digest(*pairs);
        pairs_by_input.push_back(pairs);
        cids.push_back(cid);
        mix::Member &m = ms.info.member(int(i));
        m.configuration_id = cid;
        m.slot = int64_t(sb.devid);
        m.member_id = mix::hex_bytes(sb.dev_uuid, 16);
        m.generation = sb.generation;
        ms.devid[int(i)] = sb.devid;
        ms.uuid[int(i)] = *m.member_id;
    }
    const auto ids = ms.info.configuration_ids();
    if (ids.empty()) {
        /* no parsable sys_chunk_array anywhere: the behaviour without identity checks (every input a device) */
        for (size_t i = 0; i < sb_fhs.size(); i++)
            if (!unreadable.count(int(i))) ms.placed.push_back(int(i));
        for (int i : unreadable) ms.info.exclude(i, "member_metadata_unreadable");
        return ms;
    }
    std::string list;
    for (size_t k = 0; k < ids.size(); k++) list += (k ? ", " : "") + ids[k];
    if (configuration) {
        if (std::find(ids.begin(), ids.end(), *configuration) == ids.end())
            mix::refuse(ms.info, "configuration_not_found(" + *configuration + "; present: " + list + ")");
        ms.info.selected = *configuration;
        ms.info.selected_by = "caller";
    } else if (ids.size() > 1) {
        mix::refuse(ms.info, "multiple_configurations(n=" + std::to_string(ids.size()) + ": " + list + ")");
    } else {
        ms.info.selected = ids[0];
        ms.info.selected_by = "only_one";
    }
    std::vector<int> selected;
    for (size_t i = 0; i < cids.size(); i++) {
        if (!cids[i])
            ms.excluded[int(i)] = unreadable.count(int(i)) ? "member_metadata_unreadable" : "unlabeled_unplaced";
        else if (*cids[i] != *ms.info.selected)
            ms.excluded[int(i)] = "other_configuration(" + *cids[i] + ")";
        else
            selected.push_back(int(i));
    }
    std::map<int, uint64_t> gen;
    for (int i : selected) gen[i] = sb_fhs[size_t(i)].first.generation;
    int anchor = selected.front();
    for (int i : selected)
        if (gen[i] > gen[anchor]) anchor = i; /* min over (-gen, i) */
    std::map<uint64_t, std::string> anchor_map; /* setdefault over the sorted pairs */
    for (const auto &p : *pairs_by_input[size_t(anchor)]) anchor_map.emplace(p.first, p.second);

    std::vector<int> candidates;
    for (int i : selected) {
        auto it = anchor_map.find(ms.devid[i]);
        if (it != anchor_map.end()) {
            if (ms.uuid[i] != it->second) {
                ms.excluded[i] = "foreign_member(input " + std::to_string(i) + ": dev_uuid " + ms.uuid[i] +
                                 " != anchor " + it->second + ")";
                continue;
            }
            ms.verification[i] = "sys_chunk_array";
        } else {
            ms.verification[i] = "pending_chunk_tree";
        }
        candidates.push_back(i);
    }
    /* duplicates of one (devid, dev_uuid): the newest generation wins, never the oldest */
    std::vector<std::pair<std::pair<uint64_t, std::string>, std::vector<int>>> groups; /* insertion order */
    for (int i : candidates) {
        auto key = std::make_pair(ms.devid[i], ms.uuid[i]);
        auto it = std::find_if(groups.begin(), groups.end(), [&](const auto &g) { return g.first == key; });
        if (it == groups.end())
            groups.push_back({key, {i}});
        else
            it->second.push_back(i);
    }
    std::set<int> keep;
    for (const auto &g : groups) {
        const uint64_t d = g.first.first;
        const auto &members = g.second;
        if (members.size() == 1) {
            keep.insert(members[0]);
            continue;
        }
        uint64_t top = 0;
        for (int i : members) top = std::max(top, gen[i]);
        std::vector<int> tops;
        for (int i : members)
            if (gen[i] == top) tops.push_back(i);
        std::sort(tops.begin(), tops.end());
        const int winner = tops[0];
        for (size_t k = 1; k < tops.size(); k++) {
            const int j = tops[k];
            if (sb_fhs[size_t(j)].first.raw != sb_fhs[size_t(winner)].first.raw)
                mix::refuse(ms.info, "slot_claimed_twice(devid " + std::to_string(d) + ": inputs " +
                                         std::to_string(winner) + ", " + std::to_string(j) + ")");
            ms.excluded[j] = "identical_duplicate(devid " + std::to_string(d) + ": input " + std::to_string(j) +
                             " == input " + std::to_string(winner) + ")";
        }
        for (int j : members)
            if (gen[j] < top)
                ms.excluded[j] = "superseded_duplicate(devid " + std::to_string(d) + " generation " +
                                 std::to_string(gen[j]) + " < " + std::to_string(top) + ")";
        keep.insert(winner);
    }
    /* two dev_uuids for one devid the sys_chunk_array does not list: neither is placed before the
     * chunk tree says which one is genuine */
    std::map<uint64_t, std::vector<int>> by_devid;
    for (int i : keep) by_devid[ms.devid[i]].push_back(i);
    for (int i : keep)
        if (by_devid[ms.devid[i]].size() == 1) ms.placed.push_back(i);
    for (int i : keep)
        if (ms.verification[i] == "pending_chunk_tree") ms.pending.push_back(i);
    std::sort(ms.placed.begin(), ms.placed.end());
    std::sort(ms.pending.begin(), ms.pending.end());
    for (const auto &e : ms.excluded) {
        ms.info.exclude(e.first, e.second);
        ms.verification.erase(e.first);
    }
    return ms;
}

/* apply_chunk_tree_verification: true if `placed` changed */
bool apply_chunk_tree_verification(MemberSet &ms, const std::optional<std::map<uint64_t, std::string>> &dev_items,
                                   const std::string &error) {
    if (ms.pending.empty()) return false;
    if (!dev_items) {
        std::map<uint64_t, std::vector<int>> held;
        for (int i : ms.pending)
            if (std::find(ms.placed.begin(), ms.placed.end(), i) == ms.placed.end()) held[ms.devid[i]].push_back(i);
        for (const auto &h : held)
            mix::refuse(ms.info, "slot_claimed_twice(devid " + std::to_string(h.first) + ": inputs " +
                                     std::to_string(h.second[0]) + ", " + std::to_string(h.second[1]) + ")");
        for (int i : ms.pending) ms.verification[i] = "unverified(chunk tree DEV_ITEM read failed: " + error + ")";
        ms.pending.clear();
        return false;
    }
    bool changed = false;
    std::set<int> placed(ms.placed.begin(), ms.placed.end());
    for (int i : ms.pending) {
        const uint64_t d = ms.devid[i];
        const std::string &u = ms.uuid[i];
        std::string reason;
        auto it = dev_items->find(d);
        if (it == dev_items->end()) {
            reason = "foreign_member(input " + std::to_string(i) + ": devid " + std::to_string(d) +
                     " not in anchor chunk tree)";
        } else if (it->second != u) {
            reason = "foreign_member(input " + std::to_string(i) + ": dev_uuid " + u + " != anchor " + it->second + ")";
        } else {
            ms.verification[i] = "chunk_tree_dev_item";
            if (!placed.count(i)) {
                placed.insert(i);
                changed = true;
            }
            continue;
        }
        ms.excluded[i] = reason;
        ms.info.exclude(i, reason);
        ms.verification.erase(i);
        if (placed.count(i)) {
            placed.erase(i);
            changed = true;
        }
    }
    ms.placed.assign(placed.begin(), placed.end());
    ms.pending.clear();
    return changed;
}

} // namespace

std::map<uint64_t, std::string> Fs::chunk_tree_dev_items() {
    std::map<uint64_t, std::string> out;
    Cursor cur(*this, m_sb.chunk_root);
    if (!cur.search(DEV_ITEMS_OBJECTID, DEV_ITEM_KEY, 0)) return out;
    while (cmp_key(cur.key(), DEV_ITEMS_OBJECTID, DEV_ITEM_KEY, std::nullopt) == 0) {
        std::vector<uint8_t> d = cur.data();
        if (d.size() < 66 + 16) throw Error("short DEV_ITEM in the chunk tree");
        out[le64(d.data())] = mix::hex_bytes(d.data() + 66, 16);
        if (!cur.next()) break;
    }
    return out;
}

Fs::Fs(std::vector<DevicePtr> members, bool allow_missing_beyond_tolerance,
       const std::optional<std::string> &configuration)
    : m_members(std::move(members)) {
    if (m_members.empty()) throw std::invalid_argument("At least one file-like object is required");
    std::vector<std::pair<Superblock, DevicePtr>> sb_fhs;
    std::set<int> unreadable;
    std::string first_unreadable;
    for (size_t i = 0; i < m_members.size(); i++) {
        auto &d = m_members[i];
        /* the superblock at BTRFS_SUPER_INFO_OFFSET */
        std::vector<uint8_t> raw;
        try {
            raw = d->read(0x10000, 4096);
        } catch (const OsError &e) {
            /* superblock fallback (member_set.read_superblock): the primary is unreadable -> the valid mirror
             * copy with the highest generation; none -> an absent device */
            const std::string why = std::string("OSError: ") + e.what();
            std::string fallback;
            if (auto msb = read_superblock_mirror(*d, why, fallback)) {
                m_superblock_fallback[int(i)] = fallback;
                sb_fhs.emplace_back(*msb, d);
                continue;
            }
            unreadable.insert(int(i));
            m_superblock_unreadable[int(i)] = "superblock unreadable on every copy: " + why;
            if (first_unreadable.empty())
                first_unreadable = m_superblock_unreadable[int(i)];
            sb_fhs.emplace_back(Superblock{}, d);
            continue;
        }
        if (raw.size() != 4096)
            throw std::runtime_error("EOFError: superblock of " + d->name() + " is truncated (" +
                                     std::to_string(raw.size()) + " of 4096 bytes)");
        if (std::memcmp(raw.data() + 0x40, "_BHRfS_M", 8) != 0) throw Error("Invalid btrfs superblock");
        sb_fhs.emplace_back(Superblock::parse(raw), d);
    }
    if (!unreadable.empty() && unreadable.size() == m_members.size())
        /* no device has a readable superblock: the reader refuses (SuperblockUnreadableError, a
         * MetadataError) */
        throw MetadataError(0x10000, 4096, first_unreadable);
    for (auto &x : sb_fhs) m_member_sbs.push_back(x.first);

    /* member-set identity: group by configuration ID, select one, verify membership, newest duplicate wins
     * (replaces the blanket mixed-fsid refusal: two fsids are two configurations) */
    MemberSet ms = select_member_set(sb_fhs, configuration, unreadable);
    const std::vector<std::pair<Superblock, DevicePtr>> all_sb_fhs = sb_fhs;
    sb_fhs.clear();
    for (int i : ms.placed) sb_fhs.push_back(all_sb_fhs[size_t(i)]);
    if (sb_fhs.empty()) throw std::out_of_range("list index out of range (no member placed)");

    /* newest generation first; a stable sort, so ties keep the caller's order */
    std::stable_sort(sb_fhs.begin(), sb_fhs.end(),
                     [](const auto &a, const auto &b) { return a.first.generation > b.first.generation; });
    m_sb = sb_fhs[0].first;
    for (auto &x : sb_fhs) m_devices[x.first.devid] = x.second;

    m_stream = std::make_shared<ChunkStream>();
    m_stream->set_verifier(this);
    m_stream->set_allow_missing_beyond_tolerance(allow_missing_beyond_tolerance);
    initialize_chunks();

    if (!ms.pending.empty()) {
        /* members whose devid holds no SYSTEM chunk: verified against the chunk tree's DEV_ITEMs
         * (read from SYSTEM chunks, i.e. only from members already verified) */
        std::optional<std::map<uint64_t, std::string>> dev_items;
        std::string error;
        try {
            dev_items = chunk_tree_dev_items();
        } catch (const std::exception &e) {
            error = py_exc(e);
        }
        if (apply_chunk_tree_verification(ms, dev_items, error)) {
            m_devices.clear();
            for (int i : ms.placed) m_devices[all_sb_fhs[size_t(i)].first.devid] = all_sb_fhs[size_t(i)].second;
            m_node_cache.clear();
            m_stream->set_verifier(nullptr);
            m_stream = std::make_shared<ChunkStream>();
            m_stream->set_verifier(this);
            m_stream->set_allow_missing_beyond_tolerance(allow_missing_beyond_tolerance);
            initialize_chunks();
        }
    }
    m_member_set = ms.info;
    m_member_verification = ms.verification;

    /* the default subvolume: the root tree's DIR_ITEM of ROOT_TREE_DIR_OBJECTID */
    auto di = find(m_sb.root, ROOT_TREE_DIR_OBJECTID, DIR_ITEM_KEY, std::nullopt);
    if (di.second.size() < 17) throw Error("short root dir item");
    m_default_subvol = le64(di.second.data());
    /* open the default subvolume's tree */
    tree_root(m_default_subvol);
}

Fs::~Fs() {
    if (m_stream) m_stream->set_verifier(nullptr);
}

void Fs::initialize_chunks() {
    const uint8_t *arr = m_sb.raw.data() + 0x32b;
    const size_t size = m_sb.sys_chunk_array_size;
    if (size > 2048) throw Error("sys_chunk_array_size " + std::to_string(size) + " exceeds the superblock");
    size_t pos = 0;
    while (true) {
        if (pos + 17 + 48 > size) throw Error("truncated sys_chunk_array");
        Key k = parse_key(arr + pos);
        if (k.type != CHUNK_ITEM_KEY) throw std::invalid_argument("Invalid item type in sys_chunk_array");
        pos += 17;
        size_t clen = 48 + 32 * (size_t)le16(arr + pos + 44);
        if (pos + clen > size) throw Error("truncated sys_chunk_array");
        m_stream->add(k.offset, arr + pos, clen, m_devices);
        pos += clen;
        if (pos == size) break;
    }
    Cursor cur(*this, m_sb.chunk_root);
    if (!cur.search(FIRST_CHUNK_TREE_OBJECTID, CHUNK_ITEM_KEY, 0)) return;
    while (cmp_key(cur.key(), FIRST_CHUNK_TREE_OBJECTID, CHUNK_ITEM_KEY, std::nullopt) == 0) {
        std::vector<uint8_t> d = cur.data();
        m_stream->add(cur.key().offset, d.data(), d.size(), m_devices);
        if (!cur.next()) break;
    }
}

NodeP Fs::read_node(uint64_t address) {
    auto it = m_node_cache.find(address);
    if (it != m_node_cache.end()) return it->second;
    std::vector<uint8_t> raw;
    try {
        raw = m_stream->read_strict(address, m_sb.nodesize);
    } catch (const MetadataError &e) {
        m_meta_failures.push_back(Gap{e.off, e.len, e.reason});
        throw;
    }
    if (raw.size() < HEADER_SIZE) throw Error("short tree node at " + hex(address));
    auto n = std::make_shared<Node>();
    n->nritems = le32(raw.data() + 0x60);
    n->level = raw[0x64];
    size_t per = n->level ? KEYPTR_SIZE : ITEM_SIZE;
    if (HEADER_SIZE + per * (size_t)n->nritems > raw.size())
        throw Error("tree node at " + hex(address) + " claims " + std::to_string(n->nritems) + " items");
    n->raw = std::move(raw);
    if (m_node_cache.size() >= 8192) m_node_cache.clear();
    m_node_cache[address] = n;
    return n;
}

static std::string py_opt(std::optional<uint64_t> v) { return v ? std::to_string(*v) : "None"; }

std::pair<Key, std::vector<uint8_t>> Fs::find(uint64_t root, std::optional<uint64_t> objectid,
                                              std::optional<uint8_t> type, std::optional<uint64_t> offset) {
    Cursor cur(*this, root);
    if (!cur.search(objectid, type, offset) || cmp_key(cur.key(), objectid, type, offset) != 0) {
        /* the message is the quoted text "Can't find item with key (objectid, type, offset)" */
        throw std::out_of_range("\"Can't find item with key (" + py_opt(objectid) + ", " +
                                (type ? std::to_string(*type) : std::string("None")) + ", " + py_opt(offset) +
                                ")\"");
    }
    return {cur.key(), cur.data()};
}

uint64_t Fs::tree_root(uint64_t objectid) {
    auto it = m_tree_roots.find(objectid);
    if (it != m_tree_roots.end()) return it->second;
    auto ri = find(m_sb.root, objectid, ROOT_ITEM_KEY, std::nullopt);
    if (ri.second.size() < 184) throw Error("short root item for tree " + std::to_string(objectid));
    uint64_t bytenr = le64(ri.second.data() + 176);
    m_tree_roots[objectid] = bytenr;
    m_tree_roots[(1ULL << 63) | objectid] = le64(ri.second.data() + 168); /* root_dirid */
    return bytenr;
}

Inode Fs::get(const std::string &path) {
    uint64_t subvol = m_default_subvol;
    uint64_t root = tree_root(subvol);
    uint64_t inum = m_tree_roots[(1ULL << 63) | subvol];
    uint8_t ftype = 2; /* BTRFS_FT_DIR */
    auto inode_mode = [&](uint64_t tr, uint64_t in) -> uint32_t {
        auto ii = find(tr, in, INODE_ITEM_KEY, std::nullopt);
        if (ii.second.size() < 56) throw Error("short inode item");
        return le32(ii.second.data() + 52);
    };
    size_t start = 0;
    while (start <= path.size()) {
        size_t slash = path.find('/', start);
        std::string part = path.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
        start = slash == std::string::npos ? path.size() + 1 : slash + 1;
        if (part.empty() || part == ".") continue;
        if (part == "..")
            throw NotImplemented("btrfs: '..' in the target path (not supported)");
        bool symlink = ftype == 7 || (ftype == 0 && (inode_mode(root, inum) & 0170000) == 0120000);
        if (symlink) throw NotImplemented("btrfs: symlink component in the target path (not supported)");
        uint32_t h = name_hash(part);
        std::pair<Key, std::vector<uint8_t>> di;
        try {
            di = find(root, inum, DIR_ITEM_KEY, h);
        } catch (const std::out_of_range &) {
            throw std::runtime_error("File not found: " + path);
        }
        const std::vector<uint8_t> &d = di.second;
        if (d.size() < 30) throw Error("short dir item");
        Key loc = parse_key(d.data());
        uint8_t dtype = d[29];
        if (loc.type == ROOT_ITEM_KEY) {
            subvol = loc.objectid;
            root = tree_root(subvol);
            inum = m_tree_roots[(1ULL << 63) | subvol];
            ftype = 2;
        } else if (loc.type == INODE_ITEM_KEY) {
            inum = loc.objectid;
            ftype = dtype;
        } else {
            throw NotImplemented("Unknown dir_item type: " + std::to_string(loc.type));
        }
    }
    auto ii = find(root, inum, INODE_ITEM_KEY, std::nullopt);
    if (ii.second.size() < 56) throw Error("short inode item");
    Inode ino;
    ino.tree_root = root;
    ino.subvol = subvol;
    ino.inum = inum;
    ino.size = le64(ii.second.data() + 16);
    ino.mode = le32(ii.second.data() + 52);
    return ino;
}

std::optional<std::vector<Extent>> Fs::extents(const Inode &ino) {
    /* no extents (nullopt) for a size-0 inode or inline data */
    if (!ino.size) return std::nullopt;
    std::vector<Extent> exts;
    uint64_t offset = 0;
    Cursor cur(*this, ino.tree_root);
    if (cur.search(ino.inum, EXTENT_DATA_KEY, 0)) {
        while (cmp_key(cur.key(), ino.inum, EXTENT_DATA_KEY, std::nullopt) == 0) {
            std::vector<uint8_t> d = cur.data();
            if (d.size() < 21) throw Error("short file extent item");
            uint8_t etype = d[20];
            if (etype == 0) return std::nullopt; /* BTRFS_FILE_EXTENT_INLINE */
            if (etype == 1) {                    /* BTRFS_FILE_EXTENT_REG; PREALLOC (2) is skipped */
                if (d.size() < 53) throw Error("short regular file extent item");
                uint64_t key_off = cur.key().offset;
                if (offset < key_off) {
                    exts.push_back(Extent{0, 0, 0, 0, 0, key_off - offset});
                    offset += key_off - offset;
                }
                Extent e{d[16], d[17], le64(d.data() + 21), le64(d.data() + 29), le64(d.data() + 37),
                         le64(d.data() + 45)};
                exts.push_back(e);
                offset += e.length;
            }
            if (!cur.next()) break;
        }
    }
    if (offset < ino.size) exts.push_back(Extent{0, 0, 0, 0, 0, ino.size - offset});
    return exts;
}

std::optional<std::vector<uint8_t>> Fs::data_csum(uint64_t logical) {
    static const std::map<uint16_t, size_t> sizes = {{0, 4}, {1, 8}, {2, 32}, {3, 32}};
    auto si = sizes.find(m_sb.csum_type);
    if (si == sizes.end()) return std::nullopt;
    const size_t csum_size = si->second;
    const uint64_t sector = m_sb.sectorsize;
    logical = logical / sector * sector;
    if (m_csum_cache_valid && m_csum_first <= logical && logical < m_csum_first + m_csum_n * sector) {
        size_t i = (size_t)((logical - m_csum_first) / sector);
        return std::vector<uint8_t>(m_csum_bytes.begin() + i * csum_size, m_csum_bytes.begin() + (i + 1) * csum_size);
    }
    uint64_t tree = tree_root(CSUM_TREE_OBJECTID);
    const uint64_t max_span = ((uint64_t)m_sb.nodesize / csum_size + 1) * sector;
    const uint64_t start = logical > max_span ? logical - max_span : 0;
    Cursor cur(*this, tree);
    if (!cur.search(EXTENT_CSUM_OBJECTID, EXTENT_CSUM_KEY, start)) return std::nullopt;
    while (cmp_key(cur.key(), EXTENT_CSUM_OBJECTID, EXTENT_CSUM_KEY, std::nullopt) == 0) {
        uint64_t first = cur.key().offset;
        if (first > logical) break;
        uint64_t n = cur.item_size() / csum_size;
        if (logical < first + n * sector) {
            std::vector<uint8_t> d = cur.data();
            m_csum_bytes.assign(d.begin(), d.begin() + n * csum_size);
            m_csum_first = first;
            m_csum_n = n;
            m_csum_cache_valid = true;
            size_t i = (size_t)((logical - first) / sector);
            return std::vector<uint8_t>(m_csum_bytes.begin() + i * csum_size,
                                        m_csum_bytes.begin() + (i + 1) * csum_size);
        }
        if (!cur.next()) break;
    }
    return std::nullopt;
}

std::optional<bool> Fs::verify_data_sector(uint64_t logical, const uint8_t *data, size_t len) {
    auto stored = data_csum(logical);
    if (!stored || m_sb.csum_type != 0) return std::nullopt;
    uint32_t c = crc32c(data, len);
    uint8_t le[4] = {(uint8_t)c, (uint8_t)(c >> 8), (uint8_t)(c >> 16), (uint8_t)(c >> 24)};
    return std::memcmp(le, stored->data(), 4) == 0;
}

std::string Fs::csum_unverified_reason(uint64_t) {
    if (m_sb.csum_type != 0) {
        static const char *names[] = {"crc32c", "xxhash64", "sha256", "blake2b"};
        std::string name = m_sb.csum_type < 4 ? names[m_sb.csum_type] : "type " + std::to_string(m_sb.csum_type);
        return "unverified: data csum type " + name + " not implemented";
    }
    return "unverified: no data checksum for this sector (nodatasum or not a checksummed extent)";
}


/* ------------------------------------------------------------- directories and whole inodes */

namespace {
/* zlib.error */
class ZlibError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};
} // namespace

std::string py_exc(const std::exception &e) {
    if (auto *m = dynamic_cast<const MetadataError *>(&e)) return "Error: " + m->reason;
    if (dynamic_cast<const Error *>(&e)) return std::string("Error: ") + e.what();
    if (dynamic_cast<const OsError *>(&e)) return std::string("OSError: ") + e.what();
    if (dynamic_cast<const std::out_of_range *>(&e)) return std::string("KeyError: ") + e.what();
    if (dynamic_cast<const NotImplemented *>(&e)) return std::string("NotImplementedError: ") + e.what();
    if (dynamic_cast<const std::invalid_argument *>(&e)) return std::string("ValueError: ") + e.what();
    if (dynamic_cast<const ZlibError *>(&e)) return std::string("error: ") + e.what();
    return std::string("RuntimeError: ") + e.what();
}

std::string block_group_str(uint64_t type) {
    static const std::pair<uint64_t, const char *> names[] = {
        {BG_DATA, "DATA"},   {BG_SYSTEM, "SYSTEM"}, {BG_METADATA, "METADATA"}, {BG_RAID0, "RAID0"},
        {BG_RAID1, "RAID1"}, {BG_DUP, "DUP"},       {BG_RAID10, "RAID10"},     {BG_RAID5, "RAID5"},
        {BG_RAID6, "RAID6"}, {BG_RAID1C3, "RAID1C3"}, {BG_RAID1C4, "RAID1C4"}};
    std::string s;
    for (const auto &n : names)
        if (type & n.first) s += (s.empty() ? "" : "|") + std::string(n.second);
    return s.empty() ? "BTRFS_BLOCK_GROUP(" + std::to_string(type) + ")" : "BTRFS_BLOCK_GROUP." + s;
}

std::vector<uint8_t> decode_extent(const std::vector<uint8_t> &buf, uint8_t compression, uint8_t encryption) {
    std::vector<uint8_t> out = buf;
    if (compression == 1) { /* BTRFS_COMPRESS_ZLIB: one zlib stream */
#ifdef BTRFS_HAVE_ZLIB
        z_stream zs;
        std::memset(&zs, 0, sizeof(zs));
        if (inflateInit(&zs) != Z_OK) throw ZlibError("Error while initializing decompression object");
        zs.next_in = const_cast<Bytef *>(buf.data());
        zs.avail_in = (uInt)buf.size();
        out.clear();
        uint8_t tmp[65536];
        int rc;
        do {
            zs.next_out = tmp;
            zs.avail_out = sizeof(tmp);
            rc = inflate(&zs, Z_NO_FLUSH);
            if (rc != Z_OK && rc != Z_STREAM_END) {
                inflateEnd(&zs);
                if (rc == Z_BUF_ERROR) throw ZlibError("Error -5 while decompressing data: incomplete or truncated stream");
                throw ZlibError("Error " + std::to_string(rc) + " while decompressing data" +
                                (zs.msg ? std::string(": ") + zs.msg : std::string()));
            }
            out.insert(out.end(), tmp, tmp + (sizeof(tmp) - zs.avail_out));
            if (rc != Z_STREAM_END && zs.avail_in == 0 && zs.avail_out != 0) {
                inflateEnd(&zs);
                throw ZlibError("Error -5 while decompressing data: incomplete or truncated stream");
            }
        } while (rc != Z_STREAM_END);
        inflateEnd(&zs);
#else
        throw NotImplemented("btrfs: zlib-compressed extent, built without zlib");
#endif
    } else if (compression == 2) {
        throw NotImplemented("btrfs: LZO-compressed extent: decompression not implemented");
    } else if (compression == 3) {
        throw NotImplemented("btrfs: ZSTD-compressed extent: decompression not implemented");
    }
    /* any other compression value: passed through, as decode_extent has no branch for it */
    if (encryption) throw NotImplemented("BTRFS extent encryption is not supported");
    return out;
}

Inode Fs::root_inode() {
    Inode r{};
    r.subvol = m_default_subvol;
    r.tree_root = tree_root(m_default_subvol);
    r.inum = m_tree_roots[(1ULL << 63) | m_default_subvol];
    return r;
}

std::vector<Fs::DirEntry> Fs::iterdir(const Inode &dir) {
    /* every DIR_INDEX item of the directory, from index 2 on, in index order */
    std::vector<DirEntry> out;
    Cursor cur(*this, dir.tree_root);
    if (cur.search(dir.inum, DIR_INDEX_KEY, 2)) {
        while (cmp_key(cur.key(), dir.inum, DIR_INDEX_KEY, std::nullopt) == 0) {
            std::vector<uint8_t> d = cur.data();
            if (d.size() < 30) throw Error("short dir item");
            Key loc = parse_key(d.data());
            const uint16_t name_len = le16(d.data() + 27);
            if (d.size() < 30u + name_len) throw Error("short dir item name");
            DirEntry e;
            e.name.assign(reinterpret_cast<const char *>(d.data() + 30), name_len);
            e.ino = Inode{};
            if (loc.type == ROOT_ITEM_KEY) {
                /* a subvolume entry: open that subvolume's tree */
                e.ino.subvol = loc.objectid;
                e.ino.tree_root = tree_root(loc.objectid);
                e.ino.inum = m_tree_roots[(1ULL << 63) | loc.objectid];
                e.dtype = 2;
            } else if (loc.type == INODE_ITEM_KEY) {
                e.ino.subvol = dir.subvol;
                e.ino.tree_root = dir.tree_root;
                e.ino.inum = loc.objectid;
                e.dtype = d[29];
            } else {
                throw NotImplemented("Unknown dir_item type: " + std::to_string(loc.type));
            }
            out.push_back(std::move(e));
            if (!cur.next()) break;
        }
    }
    return out;
}

void Fs::load_inode(Inode &ino) {
    auto ii = find(ino.tree_root, ino.inum, INODE_ITEM_KEY, std::nullopt);
    if (ii.second.size() < 56) throw Error("short inode item");
    ino.size = le64(ii.second.data() + 16);
    ino.mode = le32(ii.second.data() + 52);
}

namespace {
/* an all-or-nothing chunk-stream read: a Gap throws Error with the Gap's reason */
std::vector<uint8_t> strict_data(ChunkStream &s, uint64_t off, uint64_t len) {
    PartialRead pr = s.read_partial(off, (size_t)len, false);
    if (!pr.failures.empty()) throw Error(pr.failures.front().reason);
    return std::move(pr.data);
}
} // namespace

std::vector<uint8_t> Fs::read_inode(const Inode &ino) {
    if (!ino.size) return {};
    /* the first INLINE item: return the decoded inline data */
    Cursor cur(*this, ino.tree_root);
    if (cur.search(ino.inum, EXTENT_DATA_KEY, 0)) {
        while (cmp_key(cur.key(), ino.inum, EXTENT_DATA_KEY, std::nullopt) == 0) {
            std::vector<uint8_t> d = cur.data();
            if (d.size() < 21) throw Error("short file extent item");
            if (d[20] == 0) { /* BTRFS_FILE_EXTENT_INLINE */
                std::vector<uint8_t> raw(d.begin() + 21, d.end());
                std::vector<uint8_t> buf = decode_extent(raw, d[16], d[17]);
                if (buf.size() > ino.size) buf.resize(ino.size); /* clipped to the inode size */
                return buf;
            }
            if (!cur.next()) break;
        }
    }
    /* otherwise: the extents, from offset 0 to the inode size */
    std::optional<std::vector<Extent>> exts = extents(ino);
    std::vector<uint8_t> out;
    if (!exts) return out;
    uint64_t pos = 0;
    for (const Extent &x : *exts) {
        if (pos >= ino.size) break;
        const uint64_t rc = std::min(ino.size - pos, x.length);
        if (x.disk_offset == 0 && x.disk_length == 0) {
            out.insert(out.end(), rc, 0);
        } else if (x.compression == 0 && x.encryption == 0) {
            std::vector<uint8_t> b = strict_data(*m_stream, x.disk_offset + x.offset, rc);
            out.insert(out.end(), b.begin(), b.end());
        } else {
            std::vector<uint8_t> b = decode_extent(strict_data(*m_stream, x.disk_offset, x.disk_length), x.compression,
                                                   x.encryption);
            /* bytes [extent_pos, extent_pos + read_count) of the decoded extent, clamped to its size */
            const uint64_t s = std::min<uint64_t>(x.offset, b.size());
            const uint64_t e = std::min<uint64_t>(x.offset + rc, b.size());
            out.insert(out.end(), b.begin() + s, b.begin() + e);
        }
        pos += rc;
    }
    return out;
}

} // namespace btrfs

/* ================================================================================ backend */

namespace {

static const uint64_t READ_CHUNK = 8 * 1024 * 1024;

/* --opt allow_missing_beyond_tolerance=1: the filesystem constructor's switch (an examiner's
 * switch, not evidence). */
/* --opt keys this backend implements; any other key is a Refusal at stage "arguments" (it must
 * never be ignored: a misspelt or unimplemented switch would silently change what is read). */
void check_opts(const Request &req) {
    static const std::set<std::string> known = {"allow_missing_beyond_tolerance", "list_dir", "walk", "walk_out",
                                                "configuration"};
    for (const auto &kv : req.opts)
        if (!known.count(kv.first))
            throw Refusal("arguments", "btrfs: unknown --opt key '" + kv.first +
                                           "' (implemented: allow_missing_beyond_tolerance, list_dir, walk, walk_out, "
                                           "configuration)");
    const bool walk = req.opts.count("walk") > 0, walk_out = req.opts.count("walk_out") > 0;
    if (walk && req.opts.at("walk") != "all_files")
        throw Refusal("arguments", "btrfs: --opt walk=" + req.opts.at("walk") + ": only walk=all_files is implemented");
    if (walk != walk_out) throw Refusal("arguments", "btrfs: --opt walk=all_files and --opt walk_out=PATH go together");
    if (walk && !req.volume_mode) throw Refusal("arguments", "btrfs: --opt walk=all_files needs --volume");
    if (req.opts.count("list_dir")) {
        if (req.volume_mode) throw Refusal("arguments", "btrfs: --opt list_dir is a file-mode call (no --volume)");
        if (!req.target_path.empty())
            throw Refusal("arguments", "btrfs: --opt list_dir and --target-path are exclusive");
    }
}

bool allow_missing_beyond_tolerance(const Request &req) {
    auto it = req.opts.find("allow_missing_beyond_tolerance");
    if (it == req.opts.end()) return false;
    const std::string &v = it->second;
    if (v == "1" || v == "true" || v == "True") return true;
    if (v == "0" || v == "false" || v == "False") return false;
    throw std::invalid_argument("--opt allow_missing_beyond_tolerance=" + v + ": expected 1/0/true/false");
}

std::unique_ptr<btrfs::Fs> open_fs(const Request &req, std::vector<std::shared_ptr<MemberSource>> &members) {
    if (req.images.size() != req.mapfiles.size())
        throw std::invalid_argument("--images and --mapfiles must pair up (use '-' for no mapfile)");
    members = open_members(req.images, req.mapfiles);
    std::vector<btrfs::DevicePtr> devs;
    for (size_t i = 0; i < members.size(); i++)
        devs.push_back(std::make_shared<btrfs::Device>(members[i], req.images[i]));
    const bool beyond = allow_missing_beyond_tolerance(req);
    try {
        return std::make_unique<btrfs::Fs>(std::move(devs), beyond, mix::requested_configuration(req));
    } catch (const btrfs::Error &e) {
        throw Refusal("open", std::string("btrfs: ") + e.what());
    } catch (const btrfs::OsError &e) {
        throw Refusal("open", std::string("btrfs: superblock read failed: ") + e.what());
    } catch (const btrfs::MetadataError &e) {
        throw Refusal("metadata", std::string("btrfs: ") + e.what());
    }
}

Json fs_meta(btrfs::Fs &fs, const Request &req) {
    Json m = Json::object();
    m["btrfs_superblock_generation"] = Json(fs.sb().generation);
    m["btrfs_superblock_devid"] = Json(fs.sb().devid);
    m["btrfs_label"] = Json(fs.sb().label);
    m["btrfs_fsid"] = Json(btrfs::uuid_str(fs.sb().fsid));
    m["btrfs_num_devices"] = Json(fs.sb().num_devices);
    m["btrfs_superblock_selection"] =
        Json("highest generation of the primary superblock (64 KiB) across the members, ties in --images order"
             "; a member whose primary is unreadable uses its valid mirror copy (64 MiB / 256 GiB) "
             "of the highest generation, and a member with no readable copy is absent");
    Json gens = Json::array();
    for (size_t i = 0; i < fs.member_superblocks().size(); i++) {
        Json g = Json::object();
        g["image"] = Json(i < req.images.size() ? req.images[i] : std::string());
        if (fs.superblock_unreadable().count(int(i))) {
            g["devid"] = Json();
            g["generation"] = Json();
            g["superblock_unreadable"] = Json(fs.superblock_unreadable().at(int(i)));
        } else {
            g["devid"] = Json(fs.member_superblocks()[i].devid);
            g["generation"] = Json(fs.member_superblocks()[i].generation);
            if (fs.superblock_fallback().count(int(i)))
                g["superblock_fallback"] = Json(fs.superblock_fallback().at(int(i)));
        }
        gens.push_back(g);
    }
    m["btrfs_member_superblocks"] = gens;
    Json present = Json::array();
    for (auto &d : fs.devices()) present.push_back(Json(d.first));
    m["btrfs_devices_present"] = present;
    std::map<uint64_t, bool> missing;
    Json chunks = Json::array();
    for (const auto &c : fs.stream()->chunks()) {
        Json j = Json::object();
        j["offset"] = Json(c.offset);
        j["length"] = Json(c.length);
        j["kind"] = Json(btrfs::block_group_kind(c.type));
        j["profile"] = Json(btrfs::profile_name(c.type));
        j["stripe_len"] = Json(c.stripe_length);
        j["num_stripes"] = Json((unsigned)c.num_stripes);
        j["sub_stripes"] = Json((unsigned)c.sub_stripes);
        j["beyond_tolerance"] = Json(c.beyond_tolerance);
        Json st = Json::array();
        for (const auto &s : c.stripes) {
            Json sj = Json::object();
            sj["devid"] = Json(s.devid);
            sj["offset"] = Json(s.offset);
            sj["present"] = Json((bool)s.dev);
            if (!s.dev) missing[s.devid] = true;
            st.push_back(sj);
        }
        j["stripes"] = st;
        chunks.push_back(j);
    }
    Json miss = Json::array();
    for (auto &x : missing) miss.push_back(Json(x.first));
    m["btrfs_devices_missing"] = miss;
    m["btrfs_allow_missing_beyond_tolerance"] = Json(fs.stream()->allow_missing_beyond_tolerance());
    m["btrfs_chunks"] = chunks;
    /* the member-set identity, and how each placed member was verified */
    Json mv = Json::object();
    for (const auto &kv : fs.member_verification()) mv[std::to_string(kv.first)] = Json(kv.second);
    m["btrfs_member_verification"] = mv;
    fs.member_set().write(m);
    return m;
}

} // namespace

/*
 * File mode. The file's size from the inode (evidence); the inode's
 * extents in order; holes are zeros (not gaps); every regular extent read through
 * ChunkStream.read_partial in 8 MiB requests at disk_offset + offset + done; failures and
 * rebuilt ranges rebased to file offsets per request (not merged here: the CLI merges failures,
 * and n_recovered_ranges counts per-request ranges).
 */
namespace {
bool is_reg(uint32_t mode) { return (mode & 0170000) == 0100000; }
bool is_dir(uint32_t mode) { return (mode & 0170000) == 0040000; }

/* listing call (--opt list_dir): the open facts and the
 * one directory, sorted, not recursive. */
FileResult list_dir(const Request &req) {
    std::vector<std::shared_ptr<MemberSource>> members;
    std::unique_ptr<btrfs::Fs> fs = open_fs(req, members);
    FileResult r;
    r.reader_module = "tsk/raid/btrfs_raid.cpp";
    r.length_source = "list_dir: no file read";
    Json st = fs_meta(*fs, req);
    st["open_ok"] = Json(true);
    st["error"] = Json("");
    Json devids = Json::array();
    for (const auto &d : fs->devices()) devids.push_back(Json(d.first)); /* std::map: sorted */
    st["devices_present_devids"] = devids;
    Json chunks = Json::array();
    for (const auto &c : fs->stream()->chunks()) {
        Json j = Json::object();
        j["offset"] = Json(c.offset);
        j["length"] = Json(c.length);
        j["type"] = Json(btrfs::block_group_str(c.type));
        j["num_stripes"] = Json((unsigned)c.num_stripes);
        j["beyond_tolerance"] = Json(c.beyond_tolerance);
        Json sts = Json::array();
        for (const auto &s : c.stripes) {
            Json sj = Json::object();
            sj["devid"] = Json(s.devid);
            sj["offset"] = Json(s.offset);
            sj["present"] = Json((bool)s.dev);
            sts.push_back(sj);
        }
        j["stripes"] = sts;
        chunks.push_back(j);
    }
    st["chunks"] = chunks;
    Json listing = Json::array();
    try {
        btrfs::Inode d = fs->get(req.opts.at("list_dir"));
        std::vector<btrfs::Fs::DirEntry> ents = fs->iterdir(d);
        std::stable_sort(ents.begin(), ents.end(), [](const auto &a, const auto &b) { return a.name < b.name; });
        for (auto &e : ents) {
            Json j = Json::object();
            j["name"] = Json(e.name);
            j["inum"] = Json(e.ino.inum);
            /* a regular file: from the dir_item type, or, for an unknown type, from S_IFMT(inode.mode) */
            bool regular;
            if (e.dtype == 1) regular = true;
            else if (e.dtype >= 2 && e.dtype <= 7) regular = false;
            else {
                fs->load_inode(e.ino);
                regular = is_reg(e.ino.mode);
            }
            j["regular"] = Json(regular);
            listing.push_back(j);
        }
        st["list_ok"] = Json(true);
        st["list_error"] = Json("");
    } catch (const std::exception &e) {
        listing = Json::array();
        st["list_ok"] = Json(false);
        st["list_error"] = Json(btrfs::py_exc(e));
    }
    st["listing"] = listing;
    r.stats = st;
    return r;
}
} // namespace

FileResult btrfs_read_file(const Request &req) {
    check_opts(req);
    if (req.opts.count("list_dir")) return list_dir(req);
    if (req.target_path.empty()) throw std::invalid_argument("btrfs: --target-path is required");
    std::vector<std::shared_ptr<MemberSource>> members;
    std::unique_ptr<btrfs::Fs> fs = open_fs(req, members);
    FileResult r;
    r.reader_module = "tsk/raid/btrfs_raid.cpp";
    btrfs::Inode ino;
    std::optional<std::vector<btrfs::Extent>> exts;
    try {
        ino = fs->get(req.target_path);
        exts = fs->extents(ino);
    } catch (const btrfs::MetadataError &e) {
        throw Refusal("metadata", std::string("btrfs: ") + e.what());
    }
    const uint64_t length = apply_window(r, ino.size, req.read_window, "Btrfs inode size parsed from the evidence");
    Json ext_meta = Json::array(); /* per-extent records */
    if (!exts) {
        /* an inline (or empty) file has no extent list: it is read through the inode
         * (read_inode); an exception is
         * one failure over the whole file, "inline read: <Type>: <msg>". */
        r.pr.data.assign(length, 0);
        Json k = Json::object();
        k["kind"] = Json("inline_or_empty");
        ext_meta.push_back(k);
        try {
            std::vector<uint8_t> d = fs->read_inode(ino);
            std::memcpy(r.pr.data.data(), d.data(), std::min<size_t>(d.size(), (size_t)length));
        } catch (const std::exception &e) {
            if (length) r.pr.failures.push_back(Gap{0, length, "inline read: " + btrfs::py_exc(e)});
        }
        r.stats = fs_meta(*fs, req);
        r.stats["inum"] = Json(ino.inum);
        r.stats["extents"] = ext_meta;
        r.stats["error"] = Json("");
        return r;
    }
    {
        uint64_t pos = 0;
        for (const btrfs::Extent &ext : *exts) {
            const int64_t n = std::min<int64_t>((int64_t)ext.length, (int64_t)ino.size - (int64_t)pos);
            Json e = Json::object();
            e["file_offset"] = Json(pos);
            e["length"] = Json(ext.length);
            e["disk_offset"] = Json(ext.disk_offset);
            e["disk_length"] = Json(ext.disk_length);
            e["offset_in_extent"] = Json(ext.offset);
            e["compression"] = Json((unsigned)ext.compression);
            e["encryption"] = Json((unsigned)ext.encryption);
            e["kind"] = Json(n <= 0 ? "past_eof"
                             : (ext.disk_offset == 0 && ext.disk_length == 0) ? "sparse"
                             : (ext.compression == 0 && ext.encryption == 0) ? "regular"
                                                                               : "compressed");
            ext_meta.push_back(e);
            pos += n > 0 ? (uint64_t)n : 0;
        }
    }
    r.pr.data.assign(length, 0);
    auto stream = fs->stream();
    uint64_t file_off = 0;
    uint64_t n_rec = 0, rec_bytes = 0;
    for (const btrfs::Extent &ext : *exts) {
        if (file_off >= length) break;
        const uint64_t take = std::min(ext.length, length - file_off);
        if (!(ext.disk_offset == 0 && ext.disk_length == 0)) {
            if (ext.compression || ext.encryption)
                throw std::runtime_error("compressed/encrypted extent: not supported");
            uint64_t done = 0;
            while (done < take) {
                const uint64_t n = std::min(READ_CHUNK, take - done);
                const uint64_t logical = ext.disk_offset + ext.offset + done;
                PartialRead res = stream->read_partial(logical, (size_t)n);
                std::memcpy(r.pr.data.data() + file_off + done, res.data.data(), (size_t)n);
                rebase(res.failures, logical, file_off + done);
                rebase(res.recovered, logical, file_off + done);
                for (auto &g : res.failures) r.pr.failures.push_back(std::move(g));
                for (auto &x : res.recovered) {
                    n_rec++;
                    rec_bytes += x.len;
                    r.pr.recovered.push_back(std::move(x));
                }
                done += n;
            }
        }
        file_off += take;
    }
    r.stats = fs_meta(*fs, req);
    r.stats["inum"] = Json(ino.inum);
    r.stats["extents"] = ext_meta;
    r.stats["error"] = Json("");
    (void)n_rec;
    (void)rec_bytes;
    for (const Gap &g : fs->metadata_failures()) {
        Json f = Json::array();
        f.push_back(Json(g.off));
        f.push_back(Json(g.len));
        f.push_back(Json(g.reason));
        r.metadata_failures.push_back(f);
    }
    return r;
}

namespace {
/* keeps the Fs (and its members) alive as long as the volume Source */
class BtrfsVolume : public Source {
  public:
    BtrfsVolume(std::unique_ptr<btrfs::Fs> fs, std::vector<std::shared_ptr<MemberSource>> m)
        : m_fs(std::move(fs)), m_members(std::move(m)), m_stream(m_fs->stream()) {}
    uint64_t size() const override { return m_stream->size(); }
    PartialRead read_partial(uint64_t off, size_t len) override {
        /* The volume view of Btrfs is the logical dump, read
         * chunk by chunk: an unmapped hole between two chunks is never read, so it is zeros and
         * not a failure (ChunkStream itself flags a request that crosses one). */
        PartialRead pr = m_stream->read_partial(off, len, true);
        pr.failures.erase(std::remove_if(pr.failures.begin(), pr.failures.end(),
                                         [&](const Gap &g) {
                                             return g.reason == "no chunk mapped for this offset" &&
                                                    g.off + g.len <= m_stream->size();
                                         }),
                          pr.failures.end());
        return pr;
    }
    std::string describe() const override { return "btrfs ChunkStream (logical address space)"; }

  private:
    std::unique_ptr<btrfs::Fs> m_fs;
    std::vector<std::shared_ptr<MemberSource>> m_members;
    std::shared_ptr<btrfs::ChunkStream> m_stream;
};
} // namespace

namespace {
std::string sha256_hex(const uint8_t *d, size_t n) {
    const auto md = raidz::sha256(d, n);
    static const char *hx = "0123456789abcdef";
    std::string s;
    for (unsigned char c : md) {
        s += hx[c >> 4];
        s += hx[c & 15];
    }
    return s;
}

/* one walk record as compact JSON (no spaces after ',' and ':') */
std::string compact(const Json &j) {
    if (j.type() == Json::Type::Array) {
        std::string s = "[";
        bool first = true;
        for (const auto &x : j.items()) {
            s += (first ? "" : ",") + compact(x);
            first = false;
        }
        return s + "]";
    }
    if (j.type() == Json::Type::Object) {
        std::string s = "{";
        bool first = true;
        for (const auto &kv : j.members()) {
            s += (first ? "" : ",") + Json(kv.first).dump() + ":" + compact(kv.second);
            first = false;
        }
        return s + "}";
    }
    return j.dump();
}

/* the metadata walk (--opt walk): depth-first iterdir from the default subvolume root,
 * directories skipped when their inum was seen; one record per regular file. `h` is left null
 * for kind "extents": it is sha256 over the logical dump at segs, which the CLI writes after this
 * returns (a consumer may recompute it from stream.bin, as the contract allows). Inline /
 * empty and compressed files are hashed through a full inode read. */
void walk_all_files(btrfs::Fs &fs, const std::string &out_path, Json &meta) {
    std::ofstream out(out_path, std::ios::out | std::ios::trunc | std::ios::binary);
    if (!out) throw std::runtime_error("cannot write " + out_path);
    std::vector<std::string> problems;
    uint64_t n_files = 0;
    std::vector<std::pair<std::string, btrfs::Inode>> stack;
    stack.emplace_back("", fs.root_inode());
    std::set<uint64_t> seen;
    auto clip = [](std::string s, size_t n) { return s.size() > n ? s.substr(0, n) : s; };
    while (!stack.empty()) {
        auto [prefix, d] = stack.back();
        stack.pop_back();
        if (seen.count(d.inum)) continue;
        seen.insert(d.inum);
        std::vector<btrfs::Fs::DirEntry> ents;
        try {
            ents = fs.iterdir(d);
        } catch (const std::exception &e) {
            problems.push_back(clip((prefix.empty() ? "/" : prefix) + ": directory " + std::to_string(d.inum) +
                                        " unreadable: " + btrfs::py_exc(e), 400));
            continue;
        }
        for (auto &ent : ents) {
            std::string path = prefix + "/" + ent.name;
            path.erase(0, path.find_first_not_of('/'));
            btrfs::Inode ino = ent.ino;
            try {
                fs.load_inode(ino);
            } catch (const std::exception &e) {
                problems.push_back(clip(path + ": inode " + std::to_string(ino.inum) + " unreadable: " + btrfs::py_exc(e), 400));
                continue;
            }
            if (is_dir(ino.mode)) {
                stack.emplace_back(prefix + "/" + ent.name, ino);
                continue;
            }
            if (!is_reg(ino.mode)) continue;
            Json rec = Json::object();
            rec["p"] = Json(path);
            rec["i"] = Json(ino.inum);
            rec["s"] = Json(ino.size);
            rec["h"] = Json();
            rec["segs"] = Json();
            rec["e"] = Json("");
            rec["kind"] = Json("");
            try {
                std::optional<std::vector<btrfs::Extent>> exts = fs.extents(ino);
                bool compressed = false;
                if (exts)
                    for (const auto &x : *exts) compressed = compressed || x.compression || x.encryption;
                if (!exts) {
                    /* the inline item is decoded before
                     * the kind is set: a decode error leaves kind "" */
                    std::vector<uint8_t> data = fs.read_inode(ino);
                    rec["kind"] = Json("inline_or_empty");
                    rec["h"] = Json(sha256_hex(data.data(), data.size()));
                } else if (compressed) {
                    rec["kind"] = Json("compressed");
                    std::vector<uint8_t> data = fs.read_inode(ino);
                    rec["h"] = Json(sha256_hex(data.data(), data.size()));
                } else {
                    Json segs = Json::array();
                    uint64_t fo = 0;
                    for (const auto &x : *exts) {
                        if (fo >= ino.size) break;
                        const uint64_t ln = std::min(x.length, ino.size - fo);
                        Json sg = Json::array();
                        sg.push_back(Json(fo));
                        sg.push_back((x.disk_offset == 0 && x.disk_length == 0) ? Json() : Json(x.disk_offset + x.offset));
                        sg.push_back(Json(ln));
                        segs.push_back(sg);
                        fo += x.length;
                    }
                    if (fo < ino.size) {
                        Json sg = Json::array();
                        sg.push_back(Json(fo));
                        sg.push_back(Json());
                        sg.push_back(Json(ino.size - fo));
                        segs.push_back(sg);
                    }
                    rec["segs"] = segs;
                    rec["kind"] = Json("extents");
                }
            } catch (const std::exception &e) {
                rec["e"] = Json(clip(btrfs::py_exc(e), 300));
            }
            out << compact(rec) << "\n";
            n_files++;
        }
    }
    out.close();
    if (!out) throw std::runtime_error("write failed: " + out_path);
    meta["opened"] = Json(true);
    meta["n_files"] = Json(n_files);
    meta["n_problems"] = Json((uint64_t)problems.size());
    Json pj = Json::array();
    for (size_t i = 0; i < problems.size() && i < 3000; i++) pj.push_back(Json(problems[i]));
    meta["problems"] = pj;
    meta["parser"] = Json("tsk/raid/btrfs_raid.cpp Fs::iterdir/extents");
}
} // namespace

/* Volume mode: the Btrfs logical address space (ChunkStream) as a Source. */
VolumeHandle btrfs_open_volume(const Request &req) {
    check_opts(req);
    std::vector<std::shared_ptr<MemberSource>> members;
    std::unique_ptr<btrfs::Fs> fs = open_fs(req, members);
    VolumeHandle h;
    h.meta = fs_meta(*fs, req);
    h.meta["format"] = Json("btrfs");
    h.meta["stream_class"] = Json("ChunkStream");
    h.meta["reader_module"] = Json("tsk/raid/btrfs_raid.cpp");
    Json layers = Json::array();
    layers.push_back(Json("btrfs chunk tree (logical address space over the member devices)"));
    h.meta["layers"] = layers;
    h.meta["volume_size"] = Json(fs->stream()->size());
    if (req.opts.count("walk")) {
        /* the walk's meta keys besides the CLI's own (failures_merged, volume_size) */
        Json in = Json::array(), mf = Json::array();
        for (const auto &i : req.images) in.push_back(Json(i));
        for (const auto &m : req.mapfiles) mf.push_back(Json(m));
        h.meta["inputs"] = in;
        h.meta["mapfiles"] = mf;
        std::vector<std::tuple<uint64_t, uint64_t, uint64_t>> cs;
        std::set<uint64_t> sls;
        for (const auto &c : fs->stream()->chunks()) {
            cs.emplace_back(c.offset, c.length, c.type);
            sls.insert(c.stripe_length);
        }
        std::sort(cs.begin(), cs.end());
        Json sl = Json::array();
        for (uint64_t v : sls) sl.push_back(Json(v));
        h.meta["data_stripe_lengths"] = sl;
        Json cj = Json::array();
        for (const auto &c : cs) {
            Json x = Json::array();
            x.push_back(Json(std::get<0>(c)));
            x.push_back(Json(std::get<1>(c)));
            x.push_back(Json(std::get<2>(c)));
            cj.push_back(x);
        }
        h.meta["chunks"] = cj;
        h.meta["sector_size"] = Json((uint64_t)fs->sb().sectorsize);
        h.meta["label"] = Json(fs->sb().label);
        try {
            walk_all_files(*fs, req.opts.at("walk_out"), h.meta);
        } catch (const btrfs::MetadataError &e) {
            throw Refusal("metadata", std::string("btrfs: ") + e.what());
        }
    }
    h.volume = std::make_shared<BtrfsVolume>(std::move(fs), std::move(members));
    return h;
}

} // namespace tsk_raid
