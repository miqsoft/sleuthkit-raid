/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * raidstreams.cpp: the block-RAID streams other than RAID4/5/6 (raid456.cpp), open_stream()
 * and raid456_array_size().
 *
 * C++ port of dissect.volume raid/stream.py (LinearStream, RAID0Stream, RAID10Stream) and
 * raid/raid.py (VirtualDisk.open), with the RAID0 degraded construction, RAID0 read_partial
 * and the failure_ranges() of RAID0/RAID10.
 * RAID0 / RAID10 (and RAID1 as near-n RAID10) read_partial retry a failed span per 512-byte
 * sector, as dissect.volume's _read_member_partial does.
 * Every failure reason is Dissect's wording. Where this port deliberately differs from the
 * Python original, a comment says so and why.
 */
#include "raidstreams.hpp"
#include "raidstreams_internal.hpp"

#include "backend.hpp"
#include "member.hpp"

#include <algorithm>
#include <set>
#include <sstream>

namespace tsk_raid {

const char *const PARITY_INCONSISTENT = "parity_inconsistent";

/* ------------------------------------------------------------------------------- helpers */

std::string py_list(const std::vector<int> &v) {
    std::ostringstream o;
    o << "[";
    for (size_t i = 0; i < v.size(); i++)
        o << (i ? ", " : "") << v[i];
    o << "]";
    return o.str();
}

std::string py_list_u64(const std::vector<uint64_t> &v) {
    std::ostringstream o;
    o << "[";
    for (size_t i = 0; i < v.size(); i++)
        o << (i ? ", " : "") << v[i];
    o << "]";
    return o.str();
}

std::vector<Gap> merge_join_reasons(std::vector<Gap> v) {
    std::stable_sort(v.begin(), v.end(), [](const Gap &a, const Gap &b) { return a.off < b.off; });
    struct Acc {
        uint64_t off, len;
        std::vector<std::string> reasons;
    };
    std::vector<Acc> out;
    for (const auto &r : v) {
        if (!out.empty() && r.off <= out.back().off + out.back().len) {
            uint64_t end = std::max(out.back().off + out.back().len, r.off + r.len);
            out.back().len = end - out.back().off;
            auto &rs = out.back().reasons;
            if (std::find(rs.begin(), rs.end(), r.reason) == rs.end())
                rs.push_back(r.reason);
        } else {
            out.push_back({r.off, r.len, {r.reason}});
        }
    }
    std::vector<Gap> res;
    for (const auto &a : out) {
        std::string joined;
        for (size_t i = 0; i < a.reasons.size(); i++)
            joined += (i ? "; " : "") + a.reasons[i];
        res.push_back({a.off, a.len, joined});
    }
    return res;
}

RawRead raw_read(const DiskSlot &slot, uint64_t pos, size_t len) {
    RawRead rr;
    const Source &dev = *slot.dev;
    const uint64_t dev_size = dev.size();
    auto *ms = dynamic_cast<MemberSource *>(slot.dev.get());
    if (ms && ms->size() == ms->image_size()) {
        /* badrange.py FlakyFile.read: the overlap check comes BEFORE the read and does not look
         * at the end of the file; the first overlapping (sorted, merged) range is named. */
        const uint64_t end = pos + len;
        if (len > 0) {
            for (const auto &b : ms->bad_ranges()) {
                if (pos < b.off + b.len && end > b.off) {
                    rr.kind = RawRead::OSERR;
                    rr.err = "simulated bad sector: read [" + std::to_string(pos) + ":" + std::to_string(end) +
                             ") overlaps [" + std::to_string(b.off) + ":" + std::to_string(b.off + b.len) + ")";
                    return rr;
                }
            }
        }
    }
    if (pos >= dev_size && len > 0) {
        rr.kind = RawRead::SHORT;
        rr.got = 0;
        return rr;
    }
    const size_t n = static_cast<size_t>(std::min<uint64_t>(len, dev_size - pos));
    PartialRead pr = slot.dev->read_partial(pos, n);
    if (!pr.failures.empty()) {
        /* an EIO on the image, or a gap of a nested stream: str(OSError) is the gap's reason.
         * (In Python a nested RAID stream raises RAIDError from .read(), which is not an
         * OSError and escapes read_partial altogether; here it is a member read failure.) */
        rr.kind = RawRead::OSERR;
        rr.err = pr.failures.front().reason;
        return rr;
    }
    if (n < len) {
        rr.kind = RawRead::SHORT;
        rr.got = n;
        return rr;
    }
    rr.kind = RawRead::OK;
    rr.data = std::move(pr.data);
    return rr;
}

static std::string vd_label(const VirtualDisk &vd) { return vd.uuid + " (" + vd.name + ")"; }

static std::vector<int> missing_roles(const VirtualDisk &vd) {
    std::vector<int> m;
    for (int i = 0; i < vd.num_disks; i++)
        if (!vd.disk_map.count(i))
            m.push_back(i);
    return m;
}

/* Bytes of [off, off+len) at or past `size`, as the contract's "read past end of source" gap. */
static void clip_past_end(uint64_t size, uint64_t off, size_t len, size_t &in_range, Gap &tail, bool &has_tail) {
    has_tail = false;
    in_range = len;
    if (off + len > size) {
        in_range = off >= size ? 0 : static_cast<size_t>(size - off);
        tail = {off + in_range, len - in_range, "read past end of source"};
        has_tail = len > in_range;
    }
}

/* Port of dissect.volume's _append_coalesced: extend the last entry when it ends exactly where `g` starts (the first
 * entry's reason is kept), so a sector-by-sector retry does not turn one bad run into hundreds of
 * 512-byte entries. Sector results coalesce among themselves only. */
static const uint64_t RETRY_SECTOR = 512;

static void append_coalesced(std::vector<Gap> &v, const Gap &g) {
    if (!v.empty() && v.back().off + v.back().len == g.off)
        v.back().len += g.len;
    else
        v.push_back(g);
}

static void append_coalesced(std::vector<Rebuilt> &v, const Rebuilt &r) {
    if (!v.empty() && v.back().off + v.back().len == r.off)
        v.back().len += r.len;
    else
        v.push_back(r);
}

/* ---------------------------------------------------------------------------- LinearStream */

LinearStream::LinearStream(const VirtualDisk &vd) : m_vd(vd) {
    if (static_cast<int>(vd.disk_map.size()) != vd.num_disks)
        throw RAIDError("Missing disks in linear RAID set " + vd_label(vd));
    std::vector<SourcePtr> parts;
    for (const auto &kv : vd.disk_map)
        parts.push_back(std::make_shared<OffsetSource>(kv.second.dev, kv.second.offset, kv.second.size));
    m_concat = std::make_shared<ConcatSource>(parts);
}

PartialRead LinearStream::read_partial(uint64_t off, size_t len) {
    /* Python's MappingStream has no read_partial; the concatenation passes every member gap
     * through unchanged (linear has no redundancy, so there is nothing to rebuild). */
    size_t in_range;
    Gap tail;
    bool has_tail;
    clip_past_end(size(), off, len, in_range, tail, has_tail);
    PartialRead out;
    if (in_range)
        out = m_concat->read_partial(off, in_range);
    out.data.resize(len, 0);
    if (has_tail)
        out.failures.push_back(tail);
    return out;
}

/* ----------------------------------------------------------------------------- RAID0Stream */

Raid0Stream::Raid0Stream(const VirtualDisk &vd) : m_vd(vd) {
    const auto &disk_map = m_vd.disk_map; /* std::map: sorted by role, as dict(sorted(...)) */
    m_missing = missing_roles(vd);
    const uint64_t stripe_size = vd.stripe_size;
    if (stripe_size == 0)
        throw RAIDError("RAID0 set " + vd_label(vd) + " has a zero chunk size");

    if (!m_missing.empty()) {
        /* A degraded stream with one strip zone of num_disks members, assuming
         * the missing members match the present ones. */
        if (disk_map.empty())
            throw RAIDError("No disks present in RAID0 set " + vd_label(vd));
        std::set<uint64_t> present_sizes;
        for (const auto &kv : disk_map)
            present_sizes.insert((kv.second.size / stripe_size) * stripe_size);
        if (present_sizes.size() != 1)
            throw RAIDError("RAID0 set " + vd_label(vd) + " is missing disks " + py_list(m_missing) +
                            " and its present members differ in size (" +
                            py_list_u64(std::vector<uint64_t>(present_sizes.begin(), present_sizes.end())) +
                            "): the strip-zone layout cannot be inferred without the missing members' own sizes");
        const uint64_t member = *present_sizes.begin();
        m_degraded_member_size = member;
        m_zones.push_back({member * static_cast<uint64_t>(vd.num_disks), 0, disk_map});
        return;
    }

    /* Reference: create_strip_zones (ported as Dissect has it, including comparing a rounded
     * size with the other member's UNrounded size). */
    std::map<int, uint64_t> rounded;
    int num_strip_zones = 0;
    for (const auto &kv1 : disk_map) {
        rounded[kv1.first] = (kv1.second.size / stripe_size) * stripe_size;
        bool has_same_size = false;
        for (const auto &kv2 : disk_map) {
            if (kv1.first == kv2.first)
                break;
            if (rounded[kv1.first] == kv2.second.size) {
                has_same_size = true;
                break;
            }
        }
        if (!has_same_size)
            num_strip_zones++;
    }
    int smallest = -1;
    for (const auto &kv : disk_map)
        if (smallest < 0 || rounded[kv.first] < rounded[smallest])
            smallest = kv.first;

    m_zones.push_back({rounded[smallest] * disk_map.size(), 0, disk_map});
    uint64_t cur_zone_end = m_zones[0].zone_end;
    for (int z = 1; z < num_strip_zones; z++) {
        std::map<int, DiskSlot> zone_devices;
        const uint64_t dev_start = rounded[smallest];
        smallest = -1;
        for (const auto &kv : disk_map) {
            if (rounded[kv.first] <= dev_start)
                continue;
            zone_devices[kv.first] = kv.second;
            if (smallest < 0 || rounded[kv.first] < rounded[smallest])
                smallest = kv.first;
        }
        if (smallest < 0) /* Python: rounded_sizes[None] -> KeyError */
            throw RAIDError("RAID0 set " + vd_label(vd) + ": strip-zone construction failed (KeyError: None)");
        const uint64_t cur_size = (rounded[smallest] - dev_start) * zone_devices.size();
        cur_zone_end += cur_size;
        m_zones.push_back({cur_zone_end, dev_start, zone_devices});
    }
}

const Raid0Stream::Zone *Raid0Stream::find_zone(uint64_t offset, uint64_t &offset_in_zone) const {
    for (size_t i = 0; i < m_zones.size(); i++) {
        if (offset < m_zones[i].zone_end) {
            offset_in_zone = i ? offset - m_zones[i - 1].zone_end : offset;
            return &m_zones[i];
        }
    }
    return nullptr;
}

Raid0Stream::Mapped Raid0Stream::map(uint64_t offset) const {
    /* stream.py RAID0Stream._map, the historical _read arithmetic. Ported as is: the
     * member is looked up by KEY `stripe % width` in the zone's role-keyed device dict, and the
     * zone's dev_start is not added -- both only matter for multi-zone (unequal-size) sets. */
    const uint64_t stripe_size = m_vd.stripe_size;
    uint64_t offset_in_zone = 0;
    const Zone *zone = find_zone(offset, offset_in_zone);
    if (!zone)
        return {false, 0, nullptr, 0, 0};
    uint64_t read_offset = offset_in_zone;
    if (m_zones.size() == 1 || m_zones[1].devices.size() == 1)
        read_offset = offset;
    const uint64_t width = !m_missing.empty() ? static_cast<uint64_t>(m_vd.num_disks) : zone->devices.size();
    const uint64_t stripe = read_offset / stripe_size, offset_in_stripe = read_offset % stripe_size;
    const uint64_t chunk = offset_in_zone / (stripe_size * width);
    const uint64_t offset_in_device = chunk * stripe_size + offset_in_stripe;
    return {true, static_cast<int>(stripe % width), zone, offset_in_device, stripe_size - offset_in_stripe};
}

PartialRead Raid0Stream::read_partial(uint64_t offset, size_t length) {
    PartialRead out;
    if (length == 0)
        return out;
    out.data.assign(length, 0);
    uint64_t pos = offset;
    size_t remaining = length;
    while (remaining) {
        const size_t buf_offset = static_cast<size_t>(pos - offset);
        Mapped m = map(pos);
        if (!m.ok) {
            out.failures.push_back({pos, remaining, "beyond the end of the RAID0 set"});
            break;
        }
        const size_t read_length = static_cast<size_t>(std::min<uint64_t>(remaining, m.stripe_remaining));
        auto it = m.zone->devices.find(m.disk_idx);
        if (it == m.zone->devices.end()) {
            out.failures.push_back(
                {pos, read_length, "disk " + std::to_string(m.disk_idx) + " missing from disk_map (RAID0: no redundancy)"});
        } else {
            /* dissect.volume _read_member_partial: a present member whose read of the
             * stripe span fails (OSError or a short read) is re-read sector by sector (512 B,
             * aligned to the member), so only the sectors that do not read become failures and
             * every other byte of the span is served (without the retry, one bad sector would fail
             * its whole chunk span). This also localizes a failure of a stacked member, e.g. a RAID1
             * leg of a nested RAID10. A span of one sector or less stays one entry. */
            const uint64_t dev_pos = it->second.offset + m.offset_in_device;
            auto why_of = [&](const RawRead &rr, size_t n) {
                return rr.kind == RawRead::OSERR
                           ? "read of disk " + std::to_string(m.disk_idx) + " failed (" + rr.err + ") (RAID0: no redundancy)"
                           : "short read on disk " + std::to_string(m.disk_idx) + ": wanted " + std::to_string(n) +
                                 ", got " + std::to_string(rr.got);
            };
            RawRead rr = raw_read(it->second, dev_pos, read_length);
            if (rr.kind == RawRead::OK) {
                std::copy(rr.data.begin(), rr.data.end(), out.data.begin() + buf_offset);
            } else if (read_length > RETRY_SECTOR) {
                std::vector<Gap> local;
                size_t done = 0;
                while (done < read_length) {
                    const size_t step = static_cast<size_t>(
                        std::min<uint64_t>(read_length - done, RETRY_SECTOR - (dev_pos + done) % RETRY_SECTOR));
                    RawRead sr = raw_read(it->second, dev_pos + done, step);
                    if (sr.kind == RawRead::OK)
                        std::copy(sr.data.begin(), sr.data.end(), out.data.begin() + buf_offset + done);
                    else
                        append_coalesced(local, Gap{pos + done, step, why_of(sr, step)});
                    done += step;
                }
                out.failures.insert(out.failures.end(), local.begin(), local.end());
            } else {
                out.failures.push_back({pos, read_length, why_of(rr, read_length)});
            }
        }
        remaining -= read_length;
        pos += read_length;
    }
    return out;
}

std::vector<Gap> Raid0Stream::failure_ranges(uint64_t offset, uint64_t length) {
    std::vector<Gap> predicted;
    uint64_t pos = offset, remaining = length;
    while (remaining > 0) {
        Mapped m = map(pos);
        if (!m.ok) {
            predicted.push_back({pos, remaining, "beyond the end of the RAID0 set"});
            break;
        }
        const uint64_t step = std::min(remaining, m.stripe_remaining);
        if (!m.zone->devices.count(m.disk_idx))
            predicted.push_back({pos, step, "disk " + std::to_string(m.disk_idx) + " missing from disk_map"});
        pos += step;
        remaining -= step;
    }
    return merge_join_reasons(predicted);
}

/* ---------------------------------------------------------------------------- RAID10Stream */

Raid10Stream::Raid10Stream(const VirtualDisk &vd, bool raid1_as_near_n) : m_vd(vd) {
    m_raid_disks = vd.num_disks;
    int layout = vd.layout;
    m_stripe_size = vd.stripe_size;
    if (raid1_as_near_n) {
        /* Deliberate difference: Dissect's VirtualDisk.open() serves RAID1 as a plain RangeStream
         * over the FIRST present member (no read_partial, no fallback). Here RAID1 is a near-n
         * RAID10 (n = num_disks, far 1): the same bytes from the same (lowest-role present)
         * member whenever it reads, and the other mirrors as fallback when it does not, with
         * RAID10Stream's own failure/recovered wording. md RAID1 has no chunk size, so a 64 KiB
         * dispatch unit is used; it only sets the granularity of failure/recovered ranges. */
        layout = (1 << 8) | (m_raid_disks & 0xFF);
        m_vd.layout = layout;
        if (m_stripe_size == 0)
            m_stripe_size = 65536;
        m_vd.stripe_size = m_stripe_size;
    }
    if (m_stripe_size == 0)
        throw RAIDError("RAID10 set " + vd_label(vd) + " has a zero chunk size");
    /* Reference: setup_geo */
    m_near = layout & 0xFF;
    m_far = (layout >> 8) & 0xFF;
    m_far_offset = (layout & (1 << 16)) != 0;
    const int use_far_sets = layout >> 17;
    if (use_far_sets == 0)
        m_far_set_size = m_raid_disks;
    else if (use_far_sets == 1)
        m_far_set_size = m_far ? m_raid_disks / m_far : 0;
    else if (use_far_sets == 2)
        m_far_set_size = m_far * m_near;
    else /* Python's message is not an f-string: the braces are literal */
        throw std::invalid_argument("Invalid RAID10 layout: {layout:#x}");
    if (m_raid_disks <= 0)
        throw RAIDError("RAID10 set " + vd_label(vd) + " has no members");
}

std::vector<int> Raid10Stream::candidates(int dev) const {
    std::vector<int> c;
    if (m_far == 1) {
        for (int k = 0; k < m_near; k++)
            c.push_back((dev + k) % m_raid_disks);
    } else {
        c.push_back(dev);
    }
    return c;
}

bool Raid10Stream::read_stripe_copy(int dev, uint64_t off_on_disk_stripe, size_t read_length,
                                    std::vector<uint8_t> &data, int &used_dev, std::string &last_error) const {
    /* _read_stripe_copy: near-copies-only fallback; far/offset layouts read the primary only. */
    last_error = "None";
    for (int cand : candidates(dev)) {
        auto it = m_vd.disk_map.find(cand);
        if (it == m_vd.disk_map.end()) {
            last_error = std::to_string(cand); /* str(KeyError(candidate_dev)) */
            continue;
        }
        RawRead rr = raw_read(it->second, it->second.offset + off_on_disk_stripe, read_length);
        if (rr.kind == RawRead::OSERR) {
            last_error = rr.err;
            continue;
        }
        if (rr.kind == RawRead::SHORT) {
            last_error = "short read on device " + std::to_string(cand) + ": wanted " + std::to_string(read_length) +
                         ", got " + std::to_string(rr.got);
            continue;
        }
        data = std::move(rr.data);
        used_dev = cand;
        return true;
    }
    return false;
}

PartialRead Raid10Stream::read_partial(uint64_t offset, size_t length) {
    PartialRead out;
    if (length == 0)
        return out;
    size_t in_range;
    Gap tail;
    bool has_tail;
    clip_past_end(size(), offset, length, in_range, tail, has_tail);
    out.data.assign(length, 0);
    uint64_t pos = offset;
    size_t remaining = in_range;
    while (remaining) {
        const uint64_t stripe_number = pos / m_stripe_size, offset_in_stripe = pos % m_stripe_size;
        const uint64_t t = stripe_number * static_cast<uint64_t>(m_near);
        uint64_t stripe = t / static_cast<uint64_t>(m_raid_disks);
        const int dev = static_cast<int>(t % static_cast<uint64_t>(m_raid_disks));
        if (m_far_offset)
            stripe *= static_cast<uint64_t>(m_far);
        const size_t read_length = static_cast<size_t>(std::min<uint64_t>(remaining, m_stripe_size - offset_in_stripe));
        const uint64_t off_on_disk_stripe = stripe * m_stripe_size + offset_in_stripe;
        const size_t buf_offset = static_cast<size_t>(pos - offset);
        std::vector<uint8_t> data;
        int used_dev = -1;
        std::string last_error;
        if (!read_stripe_copy(dev, off_on_disk_stripe, read_length, data, used_dev, last_error)) {
            if (read_length <= RETRY_SECTOR) {
                out.failures.push_back({pos, read_length,
                                        "No surviving copy for stripe (primary device " + std::to_string(dev) +
                                            "): " + last_error});
            } else {
                /* dissect.volume: no single replica serves the span whole (each fails
                 * somewhere in it): re-read it sector by sector (512 B, aligned to the member), each
                 * sector from any replica that reads it, so only the sectors no replica can serve
                 * become failures (without the retry, bad sectors on both copies of a near-copy
                 * pair, at different places, would fail the whole chunk span). */
                std::vector<Gap> sfail;
                std::vector<Rebuilt> srec;
                size_t p = 0;
                while (p < read_length) {
                    const size_t step = static_cast<size_t>(std::min<uint64_t>(
                        read_length - p, RETRY_SECTOR - (off_on_disk_stripe + p) % RETRY_SECTOR));
                    std::vector<uint8_t> sdata;
                    int sdev = -1;
                    std::string serr;
                    if (!read_stripe_copy(dev, off_on_disk_stripe + p, step, sdata, sdev, serr)) {
                        append_coalesced(sfail, Gap{pos + p, step,
                                                    "No surviving copy for stripe (primary device " +
                                                        std::to_string(dev) + "): " + serr});
                    } else {
                        std::copy(sdata.begin(), sdata.end(), out.data.begin() + buf_offset + p);
                        if (sdev != dev)
                            append_coalesced(srec, Rebuilt{pos + p, step, Verdict::Unstated,
                                                           "primary device " + std::to_string(dev) +
                                                               " unavailable/unreadable, used mirror copy on device " +
                                                               std::to_string(sdev)});
                    }
                    p += step;
                }
                out.failures.insert(out.failures.end(), sfail.begin(), sfail.end());
                out.recovered.insert(out.recovered.end(), srec.begin(), srec.end());
            }
        } else {
            std::copy(data.begin(), data.end(), out.data.begin() + buf_offset);
            if (used_dev != dev)
                out.recovered.push_back({pos, read_length, Verdict::Unstated,
                                         "primary device " + std::to_string(dev) +
                                             " unavailable/unreadable, used mirror copy on device " +
                                             std::to_string(used_dev)});
        }
        remaining -= read_length;
        pos += read_length;
    }
    if (has_tail)
        out.failures.push_back(tail);
    return out;
}

std::vector<Gap> Raid10Stream::failure_ranges(uint64_t offset, uint64_t length) {
    std::vector<Gap> predicted;
    uint64_t pos = offset, remaining = length;
    while (remaining > 0) {
        const uint64_t stripe_number = pos / m_stripe_size, offset_in_stripe = pos % m_stripe_size;
        const int dev = static_cast<int>((stripe_number * static_cast<uint64_t>(m_near)) % static_cast<uint64_t>(m_raid_disks));
        const uint64_t step = std::min(remaining, m_stripe_size - offset_in_stripe);
        auto c = candidates(dev);
        bool any = false;
        for (int x : c)
            any = any || m_vd.disk_map.count(x);
        if (!any)
            predicted.push_back({pos, step, "no replica present (devices " + py_list(c) + ")"});
        pos += step;
        remaining -= step;
    }
    return merge_join_reasons(predicted);
}

bool Raid10Stream::any_unit_without_replica() const {
    /* the primary device of stripe unit s is (s * near) % raid_disks: periodic in s with a
     * period dividing raid_disks, so the first raid_disks units (or fewer) decide it */
    const uint64_t n_units = (m_vd.size + m_stripe_size - 1) / m_stripe_size;
    const uint64_t lim = std::min<uint64_t>(n_units, static_cast<uint64_t>(m_raid_disks));
    for (uint64_t s = 0; s < lim; s++) {
        const int dev = static_cast<int>((s * static_cast<uint64_t>(m_near)) % static_cast<uint64_t>(m_raid_disks));
        bool any = false;
        for (int x : candidates(dev))
            any = any || m_vd.disk_map.count(x);
        if (!any)
            return true;
    }
    return false;
}

/* ------------------------------------------------------------------------- open_stream etc. */

std::string past_limit_reason(const VirtualDisk &vd) {
    const auto missing = missing_roles(vd);
    const int level = static_cast<int>(vd.level);
    switch (vd.level) {
    case Level::RAID0:
        if (!missing.empty())
            return "Missing disks in RAID0 set " + vd_label(vd) + " (disks " + py_list(missing) +
                   "; RAID0 has no redundancy): a read past the redundancy limit needs an explicit --past-limit";
        return "";
    case Level::RAID4:
    case Level::RAID5:
    case Level::RAID6: {
        const int max_degraded = vd.level == Level::RAID6 ? 2 : 1;
        if (static_cast<int>(missing.size()) > max_degraded)
            return "RAID" + std::to_string(level) + " set " + vd_label(vd) + ": " + std::to_string(missing.size()) +
                   " members missing (" + py_list(missing) + "), more than max_degraded=" +
                   std::to_string(max_degraded) + ": a read past the redundancy limit needs an explicit --past-limit";
        return "";
    }
    default:
        return "";
    }
}

static const char *const STAGE = "stream_construction";

SourcePtr open_stream(const VirtualDisk &vd) {
    try {
        switch (vd.level) {
        case Level::LINEAR:
            return std::make_shared<LinearStream>(vd);
        case Level::RAID0: {
            std::string why = past_limit_reason(vd);
            if (!why.empty() && !vd.past_limit)
                throw Refusal(STAGE, why);
            return std::make_shared<Raid0Stream>(vd);
        }
        case Level::RAID1:
            if (vd.disk_map.empty()) /* Python: next(iter({})) -> StopIteration */
                throw Refusal(STAGE, "RAID1 set " + vd_label(vd) + " has no member present");
            return std::make_shared<Raid10Stream>(vd, true);
        case Level::RAID4:
        case Level::RAID5:
        case Level::RAID6: {
            std::string why = past_limit_reason(vd);
            if (!why.empty() && !vd.past_limit)
                throw Refusal(STAGE, why);
            return std::make_shared<Raid456Stream>(vd);
        }
        case Level::RAID10: {
            auto s = std::make_shared<Raid10Stream>(vd);
            if (!vd.past_limit && s->any_unit_without_replica()) {
                auto m = missing_roles(vd);
                throw Refusal(STAGE, "RAID10 set " + vd_label(vd) + ": members " + py_list(m) +
                                         " missing, some stripes have no replica present: a read past the "
                                         "redundancy limit needs an explicit --past-limit");
            }
            return s;
        }
        default:
            break;
        }
        throw Refusal(STAGE, "Unsupported RAID level: " + std::to_string(static_cast<int>(vd.level)));
    } catch (const RAIDError &e) {
        throw Refusal(STAGE, e.what());
    } catch (const std::invalid_argument &e) {
        throw Refusal(STAGE, e.what());
    }
}

uint64_t raid456_array_size(const VirtualDisk &vd) {
    /* md_array_size of the evaluation harness */
    if (vd.disk_map.empty())
        throw Refusal(STAGE, "md_array_size: min() arg is an empty sequence (no member present)");
    if (vd.stripe_size == 0)
        throw Refusal(STAGE, "md_array_size: zero chunk size");
    uint64_t smallest = UINT64_MAX;
    for (const auto &kv : vd.disk_map)
        smallest = std::min(smallest, kv.second.size);
    const uint64_t per_dev = smallest / vd.stripe_size * vd.stripe_size;
    const int parity = vd.level == Level::RAID6 ? 2 : 1;
    return per_dev * static_cast<uint64_t>(vd.num_disks - parity);
}

} // namespace tsk_raid
