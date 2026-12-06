/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * raid456.cpp: RAID4/5/6 (RAID456Stream).
 *
 * RAID456Stream with stale-parity handling, plus:
 *   - failure_ranges(), the geometry-only gap prediction;
 *   - past the limit by membership, a stripe unit whose own member is absent is
 *     failed without the sub-block retry (same bytes, same range, same reason as the retry).
 *
 * read_partial, per stripe unit (one chunk-column of one row, clipped to the request):
 *   - a present data member is read directly; if that fails, the unit is re-read in 4096-byte,
 *     then 512-byte sub-blocks BEFORE any parity is used, so readable bytes are served as read
 *     and only the finest unreadable sub-blocks are rebuilt;
 *   - an absent data member's unit is rebuilt whole, split only if that fails;
 *   - a rebuild on RAID6 with every other member readable is made from P and from Q
 *     independently: equal -> "P and Q rebuilds agree"; different -> the span is a failure with
 *     reason "parity_inconsistent: ..."; otherwise the rebuild is "unverified: ...";
 *   - a short read on a present member is "unavailable" and falls back to parity.
 * RecoveredRange details and failure reasons use the same wording as the Dissect extension,
 * so the two outputs can be compared.
 *
 * GF(2^8): gf256.hpp (0x11d, generator {02}), the field of Linux md's RAID6.
 */
#include "raidstreams.hpp"
#include "raidstreams_internal.hpp"

#include "backend.hpp"
#include "gf256.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <sstream>

namespace tsk_raid {

namespace {

/* floored modulo (result has the sign of b) for a possibly negative a and a positive b */
int64_t pymod(int64_t a, int64_t b) {
    int64_t r = a % b;
    return r < 0 ? r + b : r;
}

std::vector<uint8_t> gf_mul_bytes(uint8_t scalar, const std::vector<uint8_t> &data) {
    std::vector<uint8_t> out(data.size(), 0);
    if (scalar != 0)
        gf::mul_buf(out.data(), data.data(), data.size(), scalar);
    return out;
}

void xor_into(std::vector<uint8_t> &acc, const std::vector<uint8_t> &b) { gf::xor_acc(acc.data(), b.data(), acc.size()); }

/* a failed read of a source of the P reconstruction: internal, never escapes reconstruct_block */
struct XorSourceReadFailed {
    int disk_idx;
    std::string original; /* the member read error's text */
};

} // namespace

Raid456Stream::Raid456Stream(const VirtualDisk &vd) : m_vd(vd) {
    m_level = static_cast<int>(vd.level);
    m_algorithm = vd.layout;
    m_max_degraded = m_level == 6 ? 2 : 1;
    if (vd.stripe_size == 0)
        throw RAIDError("RAID" + std::to_string(m_level) + " set " + vd.uuid + " (" + vd.name + ") has a zero chunk size");
    validate_disk_sizes();
    /* an invalid level/algorithm is found at construction, so it is a refusal */
    (void)stripe_read_info(0);
}

std::string Raid456Stream::set_label() const {
    return "RAID" + std::to_string(m_level) + " set " + m_vd.uuid + " (" + m_vd.name + ")";
}

void Raid456Stream::validate_disk_sizes() const {
    /* Refuse a set whose present members differ in claimed size, or in underlying length (the
     * whole member Source), when one of them is too short for the array: every member must hold
     * rows * stripe_size bytes from its data offset. Members of different sizes, or images with
     * trailing space, are fine. A set whose members all have the same size is never refused here;
     * reads past their end are reported as unavailable. The sizes are printed as
     * "{0: 2147483648, 1: 2147483648}" in disk_map order. */
    auto repr = [](const std::vector<std::pair<int, uint64_t>> &v) {
        std::ostringstream o;
        o << "{";
        for (size_t i = 0; i < v.size(); i++)
            o << (i ? ", " : "") << v[i].first << ": " << v[i].second;
        o << "}";
        return o.str();
    };
    const uint64_t stripe_size = m_vd.stripe_size;
    const int data_disks = m_vd.num_disks - m_max_degraded;
    if (stripe_size == 0 || data_disks <= 0)
        return;
    const uint64_t row_bytes = static_cast<uint64_t>(data_disks) * stripe_size;
    const uint64_t needed = ((m_vd.size + row_bytes - 1) / row_bytes) * stripe_size;
    std::vector<std::pair<int, uint64_t>> sizes, lengths;
    bool size_short = false, length_short = false;
    for (const auto &kv : m_vd.disk_map) {
        const uint64_t length = kv.second.dev->size();
        sizes.push_back({kv.first, kv.second.size});
        lengths.push_back({kv.first, length});
        size_short = size_short || kv.second.size < needed;
        length_short = length_short || length < kv.second.offset + needed;
    }
    auto distinct = [](const std::vector<std::pair<int, uint64_t>> &v) {
        for (const auto &x : v)
            if (x.second != v.front().second)
                return true;
        return false;
    };
    if (!sizes.empty() && distinct(sizes) && size_short)
        throw RAIDError("Disks in " + set_label() + " have inconsistent claimed sizes: " + repr(sizes) +
                        ". This usually means one of the disk images is truncated or otherwise the wrong size for "
                        "this array (e.g. a front-truncated evidence image).");
    if (!lengths.empty() && distinct(lengths) && length_short)
        throw RAIDError("Disks in " + set_label() + " have inconsistent underlying file lengths: " + repr(lengths) +
                        ". This usually means one of the disk images is truncated (e.g. a front-truncated evidence "
                        "image).");
}

Raid456Stream::Info Raid456Stream::stripe_read_info(uint64_t offset) const {
    /* Maps a volume offset to its stripe, data disk and parity disks. Reference: raid5_compute_sector,
     * including RIGHT_ASYMMETRIC_6 setting Q only when dd_idx >= pd_idx (else qd stays -1). */
    const int64_t stripe_size = static_cast<int64_t>(m_vd.stripe_size);
    const int64_t raid_disks = m_vd.num_disks;
    const int64_t data_disks = raid_disks - m_max_degraded;
    const int64_t stripe_number = static_cast<int64_t>(offset / static_cast<uint64_t>(stripe_size));
    const int64_t offset_in_stripe = static_cast<int64_t>(offset % static_cast<uint64_t>(stripe_size));
    const int64_t stripe = stripe_number / data_disks;
    int64_t dd_idx = stripe_number % data_disks;
    int64_t pd_idx = -1, qd_idx = -1;
    bool ddf_layout = false;
    const int alg = m_algorithm;
    auto invalid_alg = [&]() { throw RAIDError("Invalid RAID algorithm: " + std::to_string(alg)); };

    if (m_level == 4) {
        pd_idx = data_disks;
    } else if (m_level == 5) {
        if (alg == static_cast<int>(Layout::LEFT_ASYMMETRIC)) {
            pd_idx = data_disks - pymod(stripe, raid_disks);
            if (dd_idx >= pd_idx)
                dd_idx += 1;
        } else if (alg == static_cast<int>(Layout::RIGHT_ASYMMETRIC)) {
            pd_idx = pymod(stripe, raid_disks);
            if (dd_idx >= pd_idx)
                dd_idx += 1;
        } else if (alg == static_cast<int>(Layout::LEFT_SYMMETRIC)) {
            pd_idx = data_disks - pymod(stripe, raid_disks);
            dd_idx = pymod(pd_idx + 1 + dd_idx, raid_disks);
        } else if (alg == static_cast<int>(Layout::RIGHT_SYMMETRIC)) {
            pd_idx = pymod(stripe, raid_disks);
            dd_idx = pymod(pd_idx + 1 + dd_idx, raid_disks);
        } else if (alg == static_cast<int>(Layout::PARITY_0)) {
            pd_idx = 0;
            dd_idx += 1;
        } else if (alg == static_cast<int>(Layout::PARITY_N)) {
            pd_idx = data_disks;
        } else {
            invalid_alg();
        }
    } else if (m_level == 6) {
        if (alg == static_cast<int>(Layout::LEFT_ASYMMETRIC)) {
            pd_idx = raid_disks - 1 - pymod(stripe, raid_disks);
            qd_idx = pd_idx + 1;
            if (pd_idx == raid_disks - 1) {
                dd_idx += 1; /* Q D D D P */
                qd_idx = 0;
            } else if (dd_idx >= pd_idx) {
                dd_idx += 2; /* D D P Q D */
            }
        } else if (alg == static_cast<int>(Layout::RIGHT_ASYMMETRIC)) {
            pd_idx = pymod(stripe, raid_disks);
            qd_idx = pd_idx + 1;
            if (pd_idx == raid_disks - 1) {
                dd_idx += 1;
                qd_idx = 0;
            } else if (dd_idx >= pd_idx) {
                dd_idx += 2;
            }
        } else if (alg == static_cast<int>(Layout::LEFT_SYMMETRIC)) {
            pd_idx = raid_disks - 1 - pymod(stripe, raid_disks);
            qd_idx = pymod(pd_idx + 1, raid_disks);
            dd_idx = pymod(pd_idx + 2 + dd_idx, raid_disks);
        } else if (alg == static_cast<int>(Layout::RIGHT_SYMMETRIC)) {
            pd_idx = pymod(stripe, raid_disks);
            qd_idx = pymod(pd_idx + 1, raid_disks);
            dd_idx = pymod(pd_idx + 2 + dd_idx, raid_disks);
        } else if (alg == static_cast<int>(Layout::PARITY_0)) {
            pd_idx = 0;
            qd_idx = 1;
            dd_idx += 2;
        } else if (alg == static_cast<int>(Layout::PARITY_N)) {
            pd_idx = data_disks;
            qd_idx = data_disks + 1;
        } else if (alg == static_cast<int>(Layout::ROTATING_ZERO_RESTART)) {
            pd_idx = pymod(stripe, raid_disks);
            qd_idx = pd_idx + 1;
            if (pd_idx == raid_disks - 1) {
                dd_idx += 1;
                qd_idx = 0;
            } else if (dd_idx >= pd_idx) {
                dd_idx += 2;
            }
            ddf_layout = true;
        } else if (alg == static_cast<int>(Layout::ROTATING_N_RESTART)) {
            pd_idx = raid_disks - 1 - pymod(stripe + 1, raid_disks);
            qd_idx = pd_idx + 1;
            if (pd_idx == raid_disks - 1) {
                dd_idx += 1;
                qd_idx = 0;
            } else if (dd_idx >= pd_idx) {
                dd_idx += 2;
            }
            ddf_layout = true;
        } else if (alg == static_cast<int>(Layout::ROTATING_N_CONTINUE)) {
            pd_idx = raid_disks - 1 - pymod(stripe, raid_disks);
            qd_idx = pymod(pd_idx + raid_disks - 1, raid_disks);
            dd_idx = pymod(pd_idx + 1 + dd_idx, raid_disks);
            ddf_layout = true;
        } else if (alg == static_cast<int>(Layout::LEFT_ASYMMETRIC_6)) {
            pd_idx = data_disks - pymod(stripe, raid_disks - 1);
            if (dd_idx >= pd_idx)
                dd_idx += 1;
            qd_idx = raid_disks - 1;
        } else if (alg == static_cast<int>(Layout::RIGHT_ASYMMETRIC_6)) {
            pd_idx = pymod(stripe, raid_disks - 1);
            if (dd_idx >= pd_idx) {
                dd_idx += 1;
                qd_idx = raid_disks - 1;
            }
        } else if (alg == static_cast<int>(Layout::LEFT_SYMMETRIC_6)) {
            pd_idx = data_disks - pymod(stripe, raid_disks - 1);
            dd_idx = pymod(pd_idx + 1 + dd_idx, raid_disks - 1);
            qd_idx = raid_disks - 1;
        } else if (alg == static_cast<int>(Layout::RIGHT_SYMMETRIC_6)) {
            pd_idx = pymod(stripe, raid_disks - 1);
            dd_idx = pymod(pd_idx + 1 + dd_idx, raid_disks - 1);
            qd_idx = raid_disks - 1;
        } else if (alg == static_cast<int>(Layout::PARITY_0_6)) {
            pd_idx = 0;
            dd_idx += 1;
            qd_idx = raid_disks - 1;
        } else {
            invalid_alg();
        }
    } else {
        throw RAIDError("Invalid RAID level: " + std::to_string(m_level));
    }
    return {static_cast<uint64_t>(stripe), static_cast<uint64_t>(offset_in_stripe), static_cast<int>(dd_idx),
            static_cast<int>(pd_idx), static_cast<int>(qd_idx), ddf_layout};
}

Raid456Stream::Row Raid456Stream::row_layout(uint64_t stripe) const {
    /* data slot i -> physical disk, from stripe_read_info for each slot */
    const uint64_t stripe_size = m_vd.stripe_size;
    const uint64_t data_disks = static_cast<uint64_t>(m_vd.num_disks - m_max_degraded);
    Row r{{}, {}, -1, -1};
    for (uint64_t slot = 0; slot < data_disks; slot++) {
        Info in = stripe_read_info((stripe * data_disks + slot) * stripe_size);
        r.slot_to_disk.push_back(in.dd);
        r.coef.push_back(in.ddf_layout ? in.dd : static_cast<int>(slot));
        r.pd = in.pd;
        r.qd = in.qd;
    }
    return r;
}

Raid456Stream::Block Raid456Stream::read_disk_block(int disk_idx, uint64_t offset_in_device, size_t length) const {
    /* a short read throws MemberOSError, the same as an unreadable sector */
    const DiskSlot &slot = m_vd.disk_map.at(disk_idx);
    RawRead rr = raw_read(slot, slot.offset + offset_in_device, length);
    if (rr.kind == RawRead::OSERR)
        throw MemberOSError(rr.err);
    if (rr.kind == RawRead::SHORT)
        throw MemberOSError("short read on disk " + std::to_string(disk_idx) + ": wanted " + std::to_string(length) +
                            " bytes at " + std::to_string(offset_in_device) + ", got " + std::to_string(rr.got));
    return std::move(rr.data);
}

Raid456Stream::Block Raid456Stream::reconstruct_block(int dd, int pd, int qd, uint64_t oid, size_t length) const {
    const int num_disks = m_vd.num_disks;
    std::vector<int> xor_missing;
    for (int idx = 0; idx < num_disks; idx++)
        if (idx != dd && idx != qd && !present(idx))
            xor_missing.push_back(idx);

    if (xor_missing.empty()) {
        try {
            return reconstruct_via_p(dd, pd, qd, oid, length);
        } catch (const XorSourceReadFailed &e) {
            Block fb;
            if (!retry_after_xor_source_failure(dd, pd, qd, e.disk_idx, oid, length, fb))
                throw MemberOSError(e.original); /* rethrow the source's original read error */
            return fb;
        }
    }
    if (xor_missing.size() > 1)
        throw RAIDError("Unable to reconstruct disk " + std::to_string(dd) + " of " + set_label() + ": disk(s) " +
                        py_list(xor_missing) + " required for XOR reconstruction are also missing");
    const int other = xor_missing[0];
    if (other == pd) {
        if (qd < 0 || !present(qd))
            throw RAIDError("Unable to reconstruct disk " + std::to_string(dd) + " of " + set_label() +
                            ": P is missing and Q is not available either");
        return reconstruct_via_q(dd, pd, qd, oid, length);
    }
    if (!present(pd) || qd < 0 || !present(qd))
        throw RAIDError("Unable to reconstruct disk " + std::to_string(dd) + " of " + set_label() + ": data disk " +
                        std::to_string(other) +
                        " is also missing, and P and/or Q are not both available to reconstruct via Reed-Solomon");
    return reconstruct_dual_data(dd, other, pd, qd, oid, length);
}

bool Raid456Stream::retry_after_xor_source_failure(int dd, int pd, int qd, int failed_idx, uint64_t oid,
                                                   size_t length, Block &out) const {
    if (m_level != 6 || qd < 0 || !present(qd) || qd == failed_idx)
        return false;
    if (failed_idx == pd) {
        out = reconstruct_via_q(dd, pd, qd, oid, length);
        return true;
    }
    if (pd >= 0 && present(pd)) {
        out = reconstruct_dual_data(dd, failed_idx, pd, qd, oid, length);
        return true;
    }
    return false;
}

Raid456Stream::Block Raid456Stream::reconstruct_via_p(int dd, int /*pd*/, int qd, uint64_t oid, size_t length) const {
    Block block;
    bool have = false;
    for (int idx = 0; idx < m_vd.num_disks; idx++) {
        if (idx == dd || idx == qd)
            continue;
        Block data;
        try {
            data = read_disk_block(idx, oid, length);
        } catch (const MemberOSError &e) {
            throw XorSourceReadFailed{idx, e.what()};
        }
        if (!have) {
            block = std::move(data);
            have = true;
        } else {
            xor_into(block, data);
        }
    }
    return block;
}

Raid456Stream::Block Raid456Stream::reconstruct_via_q(int dd, int /*pd*/, int qd, uint64_t oid, size_t length) const {
    /* Anvin section 2, eq. 3-5: Dx = (Q + Qx) * g**(-x) */
    const uint64_t stripe = oid / m_vd.stripe_size;
    Row row = row_layout(stripe);
    int x = -1;
    for (size_t s = 0; s < row.slot_to_disk.size(); s++)
        if (row.slot_to_disk[s] == dd)
            x = row.coef[s];
    Block q_x(length, 0);
    for (size_t slot = 0; slot < row.slot_to_disk.size(); slot++) {
        const int disk_idx = row.slot_to_disk[slot];
        if (disk_idx == dd)
            continue;
        Block data = read_disk_block(disk_idx, oid, length);
        xor_into(q_x, gf_mul_bytes(gf::pow_g(row.coef[slot]), data));
    }
    Block q = read_disk_block(qd, oid, length);
    xor_into(q, q_x);
    return gf_mul_bytes(gf::pow_g(-x), q);
}

Raid456Stream::Block Raid456Stream::reconstruct_dual_data(int dd, int other, int pd, int qd, uint64_t oid,
                                                          size_t length) const {
    /* Anvin section 2, eq. 6-20 */
    const uint64_t stripe = oid / m_vd.stripe_size;
    Row row = row_layout(stripe);
    int x = -1, y = -1;
    for (size_t s = 0; s < row.slot_to_disk.size(); s++) {
        if (row.slot_to_disk[s] == dd)
            x = row.coef[s];
        if (row.slot_to_disk[s] == other)
            y = row.coef[s];
    }
    Block p_xy(length, 0), q_xy(length, 0);
    for (size_t slot = 0; slot < row.slot_to_disk.size(); slot++) {
        const int disk_idx = row.slot_to_disk[slot];
        if (disk_idx == dd || disk_idx == other)
            continue;
        Block data = read_disk_block(disk_idx, oid, length);
        xor_into(p_xy, data);
        xor_into(q_xy, gf_mul_bytes(gf::pow_g(row.coef[slot]), data));
    }
    Block p = read_disk_block(pd, oid, length);
    Block q = read_disk_block(qd, oid, length);
    xor_into(p, p_xy);
    xor_into(q, q_xy);
    const uint8_t g_y_minus_x = gf::pow_g(y - x);
    const uint8_t inv_denom = gf::inv(static_cast<uint8_t>(g_y_minus_x ^ 1));
    const uint8_t a = gf::mul(g_y_minus_x, inv_denom);
    const uint8_t b = gf::mul(gf::pow_g(-x), inv_denom);
    Block term_p = gf_mul_bytes(a, p);
    xor_into(term_p, gf_mul_bytes(b, q));
    return term_p;
}

bool Raid456Stream::pq_rebuilds(int dd, int pd, int qd, uint64_t oid, size_t length, Block &via_p,
                                Block &via_q) const {
    /* (rebuild via P, rebuild via Q) of dd, or false if any other member (data, P or Q) is
     * absent, fails or short-reads at this span */
    const uint64_t stripe = oid / m_vd.stripe_size;
    Row row = row_layout(stripe);
    std::map<int, Block> blocks;
    std::vector<int> order = row.slot_to_disk;
    order.push_back(pd);
    order.push_back(qd);
    for (int idx : order) {
        if (idx == dd)
            continue;
        if (!present(idx))
            return false;
        try {
            blocks[idx] = read_disk_block(idx, oid, length);
        } catch (const MemberOSError &) {
            return false;
        }
    }
    via_p = blocks[pd];
    Block q_x(length, 0);
    int x = -1;
    for (size_t slot = 0; slot < row.slot_to_disk.size(); slot++) {
        const int disk = row.slot_to_disk[slot];
        if (disk == dd) {
            x = row.coef[slot];
            continue;
        }
        xor_into(via_p, blocks[disk]);
        xor_into(q_x, gf_mul_bytes(gf::pow_g(row.coef[slot]), blocks[disk]));
    }
    Block qq = blocks[qd];
    xor_into(qq, q_x);
    via_q = gf_mul_bytes(gf::pow_g(-x), qq);
    return true;
}

Raid456Stream::Block Raid456Stream::reconstruct_probed(int dd, int pd, int qd, uint64_t oid, size_t length) const {
    const int num_disks = m_vd.num_disks;
    std::map<int, Block> blocks;
    std::set<int> unavailable = {dd};
    for (int idx = 0; idx < num_disks; idx++) {
        if (idx == dd)
            continue;
        if (!present(idx)) {
            unavailable.insert(idx);
            continue;
        }
        try {
            blocks[idx] = read_disk_block(idx, oid, length);
        } catch (const MemberOSError &) {
            unavailable.insert(idx);
        }
    }
    auto sorted_unavail = [&]() { return py_list(std::vector<int>(unavailable.begin(), unavailable.end())); };
    if (static_cast<int>(unavailable.size()) > m_max_degraded)
        throw RAIDError("Unable to reconstruct disk " + std::to_string(dd) + " of " + set_label() +
                        " at device offset " + std::to_string(oid) + " (+" + std::to_string(length) + "): " +
                        std::to_string(unavailable.size()) + " members unavailable at this position (" +
                        sorted_unavail() + "), tolerance is " + std::to_string(m_max_degraded));

    std::vector<int> data_disks;
    for (int idx = 0; idx < num_disks; idx++)
        if (idx != pd && idx != qd)
            data_disks.push_back(idx);
    bool all_data = true;
    for (int idx : data_disks)
        if (idx != dd && !blocks.count(idx))
            all_data = false;
    if (pd >= 0 && !unavailable.count(pd) && all_data) {
        Block acc = blocks[pd];
        for (int idx : data_disks)
            if (idx != dd)
                xor_into(acc, blocks[idx]);
        return acc;
    }

    if (m_level == 6 && qd >= 0 && blocks.count(qd)) {
        const uint64_t stripe = oid / m_vd.stripe_size;
        Row row = row_layout(stripe);
        std::vector<int> missing_data;
        int x = -1;
        for (size_t s = 0; s < row.slot_to_disk.size(); s++) {
            if (unavailable.count(row.slot_to_disk[s]))
                missing_data.push_back(row.slot_to_disk[s]);
            if (row.slot_to_disk[s] == dd)
                x = row.coef[s];
        }
        if (missing_data.size() == 1 && missing_data[0] == dd) {
            Block q_x(length, 0);
            for (size_t slot = 0; slot < row.slot_to_disk.size(); slot++) {
                const int disk = row.slot_to_disk[slot];
                if (disk != dd)
                    xor_into(q_x, gf_mul_bytes(gf::pow_g(row.coef[slot]), blocks[disk]));
            }
            Block q = blocks[qd];
            xor_into(q, q_x);
            return gf_mul_bytes(gf::pow_g(-x), q);
        }
        if (missing_data.size() == 2 && blocks.count(pd)) {
            const int other = missing_data[1] == dd ? missing_data[0] : missing_data[1];
            int y = -1;
            for (size_t s = 0; s < row.slot_to_disk.size(); s++)
                if (row.slot_to_disk[s] == other)
                    y = row.coef[s];
            Block p_xy(length, 0), q_xy(length, 0);
            for (size_t slot = 0; slot < row.slot_to_disk.size(); slot++) {
                const int disk = row.slot_to_disk[slot];
                if (disk == dd || disk == other)
                    continue;
                xor_into(p_xy, blocks[disk]);
                xor_into(q_xy, gf_mul_bytes(gf::pow_g(row.coef[slot]), blocks[disk]));
            }
            const uint8_t g_y_minus_x = gf::pow_g(y - x);
            const uint8_t inv_denom = gf::inv(static_cast<uint8_t>(g_y_minus_x ^ 1));
            const uint8_t a = gf::mul(g_y_minus_x, inv_denom);
            const uint8_t b = gf::mul(gf::pow_g(-x), inv_denom);
            Block p = blocks[pd], q = blocks[qd];
            xor_into(p, p_xy);
            xor_into(q, q_xy);
            Block out = gf_mul_bytes(a, p);
            xor_into(out, gf_mul_bytes(b, q));
            return out;
        }
    }
    throw RAIDError("Unable to reconstruct disk " + std::to_string(dd) + " of " + set_label() + " at device offset " +
                    std::to_string(oid) + " (+" + std::to_string(length) + "): no strategy solves unavailable members " +
                    sorted_unavail() + " (P=" + (pd >= 0 ? std::to_string(pd) : "None") +
                    ", Q=" + (qd >= 0 ? std::to_string(qd) : "None") + ")");
}

Raid456Stream::Block Raid456Stream::reconstruct_checked(int dd, int pd, int qd, uint64_t oid, size_t length,
                                                        std::string &check, Verdict &verdict) const {
    if (m_level == 6 && pd >= 0 && qd >= 0) {
        Block via_p, via_q;
        if (pq_rebuilds(dd, pd, qd, oid, length, via_p, via_q)) {
            if (via_p != via_q) {
                size_t n_diff = 0;
                for (size_t i = 0; i < via_p.size(); i++)
                    n_diff += via_p[i] != via_q[i];
                throw ParityInconsistentError(std::string(PARITY_INCONSISTENT) +
                                              ": P and Q rebuilds disagree (disk " + std::to_string(dd) +
                                              ", device offset " + std::to_string(oid) + " +" + std::to_string(length) +
                                              ": " + std::to_string(n_diff) + " of " + std::to_string(length) +
                                              " bytes differ)");
            }
            check = "P and Q rebuilds agree";
            verdict = Verdict::ParityCrossCheckAgrees;
            return via_p;
        }
    }
    Block block;
    try {
        block = reconstruct_block(dd, pd, qd, oid, length);
    } catch (const RAIDError &) {
        block = reconstruct_probed(dd, pd, qd, oid, length);
    } catch (const MemberOSError &) {
        block = reconstruct_probed(dd, pd, qd, oid, length);
    }
    /* a rebuild with nothing left to check it against: RAID6 with a second member unavailable, or single parity */
    verdict = Verdict::UnverifiableRebuild;
    if (m_level == 6)
        check = "unverified: a second member is unavailable here, no independent parity to cross-check";
    else
        check = "unverified: single parity, a stale P cannot be detected";
    return block;
}

void Raid456Stream::add_failure(std::vector<Gap> &failures, uint64_t pos, size_t length, const std::string &reason) {
    auto starts = [](const std::string &s) { return s.rfind(PARITY_INCONSISTENT, 0) == 0; };
    if (!failures.empty() && failures.back().off + failures.back().len == pos) {
        Gap &prev = failures.back();
        if (starts(prev.reason) == starts(reason)) {
            prev.len += length;
            return;
        }
    }
    failures.push_back({pos, length, reason});
}

void Raid456Stream::read_span_partial(uint64_t pos, size_t length, uint64_t base, std::vector<uint8_t> &buf,
                                      std::vector<Gap> &failures, std::vector<Rebuilt> &recovered,
                                      size_t level) const {
    const auto &sizes = partial_subblock_sizes;
    const bool can_split = level < sizes.size() && length > sizes[level];
    const uint64_t stripe_size = m_vd.stripe_size;
    Info in = stripe_read_info(pos);
    const uint64_t oid = in.stripe * stripe_size + in.offset_in_stripe;
    std::string detail;

    if (present(in.dd)) {
        try {
            Block block = read_disk_block(in.dd, oid, length);
            std::copy(block.begin(), block.end(), buf.begin() + static_cast<size_t>(pos - base));
            return;
        } catch (const MemberOSError &ose) {
            if (can_split) {
                split_span(pos, length, base, buf, failures, recovered, level);
                return;
            }
            detail = "read of disk " + std::to_string(in.dd) + " failed (" + ose.what() + "), reconstructed";
        }
    } else {
        detail = "disk " + std::to_string(in.dd) + " missing from disk_map";
    }

    Block block;
    std::string check;
    Verdict verdict = Verdict::UnverifiableRebuild;
    try {
        block = reconstruct_checked(in.dd, in.pd, in.qd, oid, length, check, verdict);
    } catch (const RAIDError &e) {
        if (can_split) {
            split_span(pos, length, base, buf, failures, recovered, level);
            return;
        }
        add_failure(failures, pos, length, e.what());
        return;
    } catch (const MemberOSError &e) {
        if (can_split) {
            split_span(pos, length, base, buf, failures, recovered, level);
            return;
        }
        add_failure(failures, pos, length, e.what());
        return;
    }
    std::copy(block.begin(), block.end(), buf.begin() + static_cast<size_t>(pos - base));
    recovered.push_back({pos, length, verdict, detail + "; " + check});
}

void Raid456Stream::split_span(uint64_t pos, size_t length, uint64_t base, std::vector<uint8_t> &buf,
                               std::vector<Gap> &failures, std::vector<Rebuilt> &recovered, size_t level) const {
    const uint64_t granule = partial_subblock_sizes[level];
    uint64_t p = pos;
    const uint64_t end = pos + length;
    while (p < end) {
        const uint64_t nxt = std::min(end, (p / granule + 1) * granule);
        read_span_partial(p, static_cast<size_t>(nxt - p), base, buf, failures, recovered, level + 1);
        p = nxt;
    }
}

Raid456Stream::Block Raid456Stream::read_unit(uint64_t pos, size_t length, std::string &detail, bool &rebuilt) const {
    /* the whole-span read (the absent-member fast path uses it for its error text) */
    const uint64_t stripe_size = m_vd.stripe_size;
    Info in = stripe_read_info(pos);
    const uint64_t oid = in.stripe * stripe_size + in.offset_in_stripe;
    std::string check;
    Verdict verdict;
    if (!present(in.dd)) {
        Block b = reconstruct_checked(in.dd, in.pd, in.qd, oid, length, check, verdict);
        detail = "disk " + std::to_string(in.dd) + " missing from disk_map; " + check;
        rebuilt = true;
        return b;
    }
    try {
        rebuilt = false;
        return read_disk_block(in.dd, oid, length);
    } catch (const MemberOSError &ose) {
        Block b = reconstruct_checked(in.dd, in.pd, in.qd, oid, length, check, verdict);
        detail = "read of disk " + std::to_string(in.dd) + " failed (" + ose.what() + "), reconstructed; " + check;
        rebuilt = true;
        return b;
    }
}

bool Raid456Stream::fail_unsolvable_span(uint64_t pos, size_t length, std::vector<Gap> &failures) const {
    /* fails a whole span without splitting it: extends an adjacent preceding failure, or takes the
     * reason from a read of the span's first finest-size piece; false if that read succeeds */
    if (!failures.empty() && failures.back().off + failures.back().len == pos) {
        failures.back().len += length;
        return true;
    }
    uint64_t end = pos + length;
    const auto &sizes = partial_subblock_sizes;
    size_t level = 0;
    while (level < sizes.size() && end - pos > sizes[level]) {
        end = std::min(end, (pos / sizes[level] + 1) * sizes[level]);
        level++;
    }
    std::string detail;
    bool rebuilt;
    try {
        read_unit(pos, static_cast<size_t>(end - pos), detail, rebuilt);
    } catch (const RAIDError &e) {
        failures.push_back({pos, length, e.what()});
        return true;
    } catch (const MemberOSError &e) {
        failures.push_back({pos, length, e.what()});
        return true;
    }
    return false;
}

PartialRead Raid456Stream::read_partial(uint64_t offset, size_t length) {
    PartialRead out;
    /* the contract makes the tail past size() a
     * gap ("read past end of source"). Every caller here reads within the array. */
    size_t in_range = length;
    if (offset + length > size())
        in_range = offset >= size() ? 0 : static_cast<size_t>(size() - offset);
    out.data.assign(length, 0);

    int n_missing = 0;
    for (int i = 0; i < m_vd.num_disks; i++)
        n_missing += !present(i);
    const bool skip_split = partial_skip_unsolvable_split && n_missing > m_max_degraded;

    const uint64_t stripe_size = m_vd.stripe_size;
    uint64_t pos = offset;
    size_t remaining = in_range;
    while (remaining) {
        Info in = stripe_read_info(pos);
        const size_t read_length = static_cast<size_t>(std::min<uint64_t>(remaining, stripe_size - in.offset_in_stripe));
        if (!(skip_split && !present(in.dd) && fail_unsolvable_span(pos, read_length, out.failures)))
            read_span_partial(pos, read_length, offset, out.data, out.failures, out.recovered, 0);
        remaining -= read_length;
        pos += read_length;
    }
    if (in_range < length)
        out.failures.push_back({offset + in_range, length - in_range, "read past end of source"});
    return out;
}

std::vector<Gap> Raid456Stream::failure_ranges(uint64_t offset, uint64_t length) {
    int n_missing = 0;
    for (int i = 0; i < m_vd.num_disks; i++)
        n_missing += !present(i);
    const uint64_t stripe_size = m_vd.stripe_size;
    std::vector<Gap> predicted;
    uint64_t pos = offset, remaining = length;
    while (remaining > 0) {
        Info in = stripe_read_info(pos);
        const uint64_t step = std::min(remaining, stripe_size - in.offset_in_stripe);
        if (!present(in.dd) && n_missing > m_max_degraded)
            predicted.push_back({pos, step,
                                 "disk " + std::to_string(in.dd) + " missing and " + std::to_string(n_missing) +
                                     " > max_degraded=" + std::to_string(m_max_degraded) + " missing"});
        pos += step;
        remaining -= step;
    }
    return merge_join_reasons(predicted);
}

} // namespace tsk_raid
