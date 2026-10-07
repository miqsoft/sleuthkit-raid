/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * md backend.
 *
 * C++ port of dissect.volume md/md.py (MD, MDConfiguration, MDVirtualDisk, MDPhysicalDisk,
 * find_super_block, _select_members, _annotate_stale) at main (with its array sizing and
 * stale-member exclusion), over the streams of raidstreams.cpp / raid456.cpp, and of the
 * two shims that drive it:
 *
 *   md_read_file    the harness file reader's _read_md (fmt md): MD over the evidence, the first virtual disk
 *                   with level 4/5/6, a RAID456Stream (built directly, as the shim does: no stale
 *                   annotation), ext4 over a view of md_array_size bytes, file data read through
 *                   read_partial (fsread.cpp).
 *                   When no md set has level 4/5/6 (RAID0/1/10, nested), file mode opens the
 *                   array as md_open_volume does and reads the ext4 target over that stream
 *                   (the harness Dissect adapter's volume read).
 *   md_open_volume  the harness volume reader's _open_md: flat, or stacked (every array a RAID1
 *                   whose data area carries an md superblock -> the outer array over the legs).
 *
 * Metadata is strict: a superblock read that hits a gap is a refusal with the reason, never a
 * placeholder. Superblock fields are little-endian (cstruct's default in c_md.py).
 */
#include "backend.hpp"
#include "fsread.hpp"
#include "gf256.hpp"
#include "member.hpp"
#include "mix_identity.hpp"
#include "raidstreams.hpp"
#include "raidstreams_internal.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <sstream>

namespace tsk_raid {

namespace {

const uint32_t MD_SB_MAGIC = 0xa92b4efc;
const uint64_t SECTOR_SIZE = 512;
const int64_t MD_RESERVED_SECTORS = 64 * 1024 / 512;
const uint16_t MD_DISK_ROLE_JOURNAL = 0xfffd;
const uint16_t MD_DISK_ROLE_MAX = 0xff00;
/* stale-member exclusion: mdadm's event margin (Assemble.c event_margin = 1; kernel ev1 + 1 >= mddev->events) */
const uint64_t EVENT_MARGIN = 1;

/* A metadata read failure (Python: the OSError / EOFError / ValueError that escapes MD()). */
class MdError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

uint16_t le16(const uint8_t *p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t le32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t le64(const uint8_t *p) { return static_cast<uint64_t>(le32(p)) | (static_cast<uint64_t>(le32(p + 4)) << 32); }

/* str(uuid.UUID(bytes_le=b)) */
std::string uuid_bytes_le(const uint8_t *b) {
    static const int order[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    static const char *hex = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            s += '-';
        s += hex[b[order[i]] >> 4];
        s += hex[b[order[i]] & 15];
    }
    return s;
}

/* A strict metadata read through the member: a gap raises (as the shim's FlakyFile raises
 * OSError on the superblock read), a short read is EOFError (cstruct). */
std::vector<uint8_t> read_meta(const SourcePtr &dev, const std::string &name, uint64_t off, size_t len) {
    DiskSlot slot{0, dev, dev->size(), name};
    RawRead rr = raw_read(slot, off, len);
    if (rr.kind == RawRead::OSERR)
        throw MdError("OSError: " + rr.err);
    if (rr.kind == RawRead::SHORT)
        throw MdError("EOFError: md superblock read at " + std::to_string(off) + " (+" + std::to_string(len) +
                      ") is short (" + std::to_string(rr.got) + " bytes)");
    return std::move(rr.data);
}

struct SuperLoc {
    bool found = false;
    int64_t sector = 0;
    uint32_t major = 0, minor = 0;
};

/* find_super_block: 0.90 (end, 64 KiB aligned), 1.0 (8 KiB from end), 1.1 (0), 1.2 (4 KiB) */
SuperLoc find_super_block(const SourcePtr &dev, const std::string &name) {
    const int64_t size = static_cast<int64_t>(dev->size() / SECTOR_SIZE);
    const int64_t possible[4] = {(size & ~(MD_RESERVED_SECTORS - 1)) - MD_RESERVED_SECTORS, size - 8 * 2, 0, 8};
    for (int64_t sector : possible) {
        if (sector < 0)
            continue;
        DiskSlot slot{0, dev, dev->size(), name};
        RawRead rr = raw_read(slot, static_cast<uint64_t>(sector) * SECTOR_SIZE, 12);
        if (rr.kind == RawRead::OSERR) /* fh.read(12) raised: propagates out of find_super_block */
            throw MdError("OSError: " + rr.err);
        if (rr.kind == RawRead::SHORT)
            continue;
        if (le32(rr.data.data()) == MD_SB_MAGIC) {
            SuperLoc l;
            l.found = true;
            l.sector = sector;
            l.major = le32(rr.data.data() + 4);
            l.minor = le32(rr.data.data() + 8);
            return l;
        }
    }
    return SuperLoc{};
}

/* MDPhysicalDisk */
struct MdDisk {
    std::string name;
    SourcePtr dev;
    int index = 0; /* position in the input list */
    std::string set_uuid;
    std::string set_name; /* "None" for 0.90 (Python f"{None}") */
    uint64_t events = 0;
    uint64_t chunk_size = 0;
    uint64_t data_offset = 0, data_size = 0; /* sectors */
    uint64_t component_sectors = 0;
    uint32_t dev_number = 0;
    std::string device_uuid = "None";
    /* identity: the 16 stored bytes as hex (Dissect's set_uuid.bytes_le.hex() / device_uuid.bytes_le.hex()) */
    std::string set_uuid_raw, device_uuid_raw;
    bool has_role = false;
    int64_t raid_disk = 0;
    int64_t level = 0;
    uint32_t layout = 0;
    uint32_t raid_disks = 0;
    uint32_t sb_major = 0;
    uint64_t size_bytes() const { return data_size * SECTOR_SIZE; }
};

MdDisk parse_md_disk(const SourcePtr &dev, const std::string &name, int index) {
    SuperLoc loc = find_super_block(dev, name);
    if (!loc.found)
        throw MdError("ValueError: File-like object is not an MD device");
    MdDisk d;
    d.name = name;
    d.dev = dev;
    d.index = index;
    const uint64_t base = static_cast<uint64_t>(loc.sector) * SECTOR_SIZE;
    if (loc.major == 1) {
        auto sb = read_meta(dev, name, base, 256);
        const uint32_t max_dev = le32(&sb[220]);
        auto roles = read_meta(dev, name, base + 256, static_cast<size_t>(max_dev) * 2);
        d.sb_major = le32(&sb[4]);
        d.set_uuid = uuid_bytes_le(&sb[16]);
        d.set_uuid_raw = mix::hex_bytes(&sb[16], 16);
        {
            const char *p = reinterpret_cast<const char *>(&sb[32]);
            size_t n = 0;
            while (n < 32 && p[n])
                n++;
            d.set_name.assign(p, n);
        }
        d.events = le64(&sb[200]);
        d.chunk_size = static_cast<uint64_t>(le32(&sb[88])) * SECTOR_SIZE;
        d.data_offset = le64(&sb[128]);
        d.data_size = le64(&sb[136]);
        d.component_sectors = le64(&sb[80]); /* v1.x: sb.size, used size of component devices */
        d.dev_number = le32(&sb[160]);
        d.device_uuid = uuid_bytes_le(&sb[168]);
        d.device_uuid_raw = mix::hex_bytes(&sb[168], 16);
        if (d.dev_number >= max_dev)
            throw MdError("IndexError: list index out of range (dev_roles[dev_number])");
        const uint16_t role = le16(&roles[static_cast<size_t>(d.dev_number) * 2]);
        if (role == MD_DISK_ROLE_JOURNAL) {
            d.has_role = true;
            d.raid_disk = 0;
        } else if (role <= MD_DISK_ROLE_MAX) {
            d.has_role = true;
            d.raid_disk = role;
        }
        d.level = static_cast<int32_t>(le32(&sb[72]));
        d.layout = le32(&sb[76]);
        d.raid_disks = le32(&sb[92]);
    } else if (loc.major == 0) {
        auto sb = read_meta(dev, name, base, 4096);
        auto w = [&](size_t word) { return le32(&sb[word * 4]); };
        d.sb_major = w(1);
        uint8_t u[16];
        std::memcpy(u, &sb[5 * 4], 4);
        std::memcpy(u + 4, &sb[13 * 4], 4);
        std::memcpy(u + 8, &sb[14 * 4], 4);
        std::memcpy(u + 12, &sb[15 * 4], 4);
        d.set_uuid = uuid_bytes_le(u);
        d.set_uuid_raw = mix::hex_bytes(u, 16);
        d.set_name = "None";
        d.events = (static_cast<uint64_t>(w(40)) << 32) | w(39);
        d.chunk_size = w(65);
        d.data_offset = 0;
        d.data_size = static_cast<uint64_t>(loc.sector);
        d.component_sectors = static_cast<uint64_t>(w(8)) * 2; /* v0.90: sb.size is KiB */
        d.dev_number = w(992); /* this_disk.number */
        if (d.dev_number >= 27)
            throw MdError("IndexError: list index out of range (disks[dev_number])");
        d.has_role = true;
        d.raid_disk = w(128 + d.dev_number * 32 + 3);
        d.level = w(7); /* uint32 in mdp_super_t, as in c_md.py */
        d.layout = w(64);
        d.raid_disks = w(10);
    } else {
        throw MdError("ValueError: Invalid MD version at " + std::to_string(loc.sector) + ": " +
                      std::to_string(loc.major) + "." + std::to_string(loc.minor));
    }
    return d;
}

struct Excluded {
    int input; /* member-set identity: the input position of the excluded copy */
    int64_t raid_disk;
    std::string device_uuid;
    uint64_t events, max_events;
    std::string reason;
    bool served;
};

struct MdArray {
    VirtualDisk vd;
    std::string configuration_id; /* member-set identity: md:<set_uuid as stored, hex> */
    std::vector<Excluded> excluded;
    bool allow_stale = false;
};

Excluded make_excluded(const MdDisk &d, uint64_t other, const std::string &kind, const std::string &op, bool served,
                       const std::string &extra = "") {
    return {d.index, d.raid_disk, d.device_uuid, d.events, other,
            kind + "(events " + std::to_string(d.events) + " " + op + " " + std::to_string(other) + extra + ")", served};
}


/* role conflict (dissect.volume md.py _role_conflict): two copies of one role that are
 * different devices (device_uuid) and both within EVENT_MARGIN of the newest active member are two
 * disks claiming one slot. The lowest such role is reported, with the first two such copies in
 * input order. Same device_uuid: the stale-member rule. One copy stale beyond the margin: the replaced-disk
 * rule. 0.90 members have no device_uuid and are never in conflict. "" = none. */
std::string role_conflict(const std::vector<MdDisk> &disks) {
    std::vector<const MdDisk *> active;
    for (const auto &d : disks)
        if (d.has_role)
            active.push_back(&d);
    if (active.empty())
        return "";
    uint64_t max_events = 0;
    for (const MdDisk *d : active)
        max_events = std::max(max_events, d->events);
    std::stable_sort(active.begin(), active.end(), [](const MdDisk *a, const MdDisk *b) { return a->index < b->index; });
    std::map<int64_t, std::vector<const MdDisk *>> by_role;
    for (const MdDisk *d : active)
        by_role[d->raid_disk].push_back(d);
    for (const auto &kv : by_role) {
        std::vector<const MdDisk *> current;
        for (const MdDisk *d : kv.second)
            if (d->events + EVENT_MARGIN >= max_events && !d->device_uuid_raw.empty())
                current.push_back(d);
        for (size_t a = 0; a < current.size(); a++)
            for (size_t b = a + 1; b < current.size(); b++)
                if (current[b]->device_uuid_raw != current[a]->device_uuid_raw)
                    return "slot_claimed_twice(role " + std::to_string(kv.first) + ": inputs " +
                           std::to_string(current[a]->index) + " (device_uuid " + current[a]->device_uuid_raw +
                           ", events " + std::to_string(current[a]->events) + "), " + std::to_string(current[b]->index) +
                           " (device_uuid " + current[b]->device_uuid_raw + ", events " +
                           std::to_string(current[b]->events) + "))";
    }
    return "";
}

/* MDVirtualDisk.__init__ with _select_members and the array sizes. info: the member
 * set's identity; the role-collision check runs and every excluded copy is disclosed in it. */
MdArray build_virtual_disk(std::vector<MdDisk> disks, bool allow_stale, mix::Info *info = nullptr) {
    /* MDConfiguration: sorted by raid_disk (Python raises TypeError on a None role among others) */
    for (const auto &d : disks)
        if (!d.has_role && disks.size() > 1)
            throw MdError("TypeError: '<' not supported between instances of 'NoneType' and 'int' "
                          "(a member without an active role: " + d.name + ")");
    std::stable_sort(disks.begin(), disks.end(), [](const MdDisk &a, const MdDisk &b) { return a.raid_disk < b.raid_disk; });

    /* reference disk: highest events, first in role order on a tie (stable reverse sort) */
    const MdDisk *ref = &disks[0];
    for (const auto &d : disks)
        if (d.events > ref->events)
            ref = &d;

    /* _select_members */
    std::map<int64_t, const MdDisk *> geometry; /* role -> best copy (insertion = role order) */
    std::vector<int64_t> geometry_order;
    std::vector<Excluded> excluded;
    for (const auto &d : disks) {
        if (!d.has_role)
            continue;
        auto it = geometry.find(d.raid_disk);
        if (it == geometry.end() || it->second->events < d.events) {
            if (it != geometry.end())
                excluded.push_back(make_excluded(*it->second, d.events, "superseded_duplicate", "<=", false));
            else
                geometry_order.push_back(d.raid_disk);
            geometry[d.raid_disk] = &d;
        } else {
            excluded.push_back(make_excluded(d, it->second->events, "superseded_duplicate", "<=", false));
        }
    }
    std::map<int64_t, const MdDisk *> service;
    if (!geometry.empty()) {
        uint64_t max_events = 0;
        for (const auto &kv : geometry)
            max_events = std::max(max_events, kv.second->events);
        std::set<int64_t> stale, readmit;
        for (const auto &kv : geometry)
            if (kv.second->events + EVENT_MARGIN < max_events)
                stale.insert(kv.first);
        if (allow_stale && !stale.empty()) {
            int tolerance = -1;
            switch (ref->level) {
            case -1: case 0: tolerance = 0; break;
            case 1: tolerance = static_cast<int>(ref->raid_disks) - 1; break;
            case 4: case 5: tolerance = 1; break;
            case 6: tolerance = 2; break;
            default: tolerance = -1; break; /* None */
            }
            int n_missing = static_cast<int>(ref->raid_disks) - static_cast<int>(geometry.size() - stale.size());
            std::vector<int64_t> order(stale.begin(), stale.end());
            std::stable_sort(order.begin(), order.end(),
                             [&](int64_t a, int64_t b) { return geometry[a]->events > geometry[b]->events; });
            for (int64_t idx : order) {
                if (tolerance >= 0 && n_missing <= tolerance)
                    break;
                readmit.insert(idx);
                n_missing--;
            }
        }
        for (int64_t idx : geometry_order) {
            const MdDisk *d = geometry[idx];
            if (stale.count(idx)) {
                const bool served = readmit.count(idx) != 0;
                excluded.push_back(make_excluded(*d, max_events, served ? "stale_member_served" : "stale_member", "<", served));
                if (!served)
                    continue;
            }
            service[idx] = d;
        }
    }

    /* sizes (main, incl. the RAID0 size inference) */
    MdArray arr;
    arr.allow_stale = allow_stale;
    arr.configuration_id = "md:" + ref->set_uuid_raw;
    VirtualDisk &vd = arr.vd;
    uint64_t size = 0;
    const uint64_t chunk = ref->chunk_size;
    switch (ref->level) {
    case -1:
        for (const auto &kv : geometry)
            size += kv.second->size_bytes();
        break;
    case 0: {
        for (const auto &kv : geometry)
            size += kv.second->size_bytes() & ~(chunk - 1);
        const int64_t n_missing = static_cast<int64_t>(ref->raid_disks) - static_cast<int64_t>(geometry.size());
        if (n_missing > 0) {
            size += static_cast<uint64_t>(n_missing) * (ref->size_bytes() & ~(chunk - 1));
            vd.size_inferred = true;
        }
        break;
    }
    case 10: {
        const uint64_t near = ref->layout & 0xFF, far = (ref->layout >> 8) & 0xFF;
        if (near * far == 0)
            throw MdError("ZeroDivisionError: integer division or modulo by zero (RAID10 layout " +
                          std::to_string(ref->layout) + ")");
        size = (ref->component_sectors * ref->raid_disks / (near * far)) * SECTOR_SIZE;
        break;
    }
    case 1:
        size = ref->component_sectors * SECTOR_SIZE;
        break;
    case 4:
    case 5:
    case 6: {
        const uint64_t max_degraded = ref->level == 6 ? 2 : 1;
        const uint64_t chunk_sectors = chunk / SECTOR_SIZE;
        uint64_t per_disk = ref->component_sectors;
        if (chunk_sectors)
            per_disk -= per_disk % chunk_sectors;
        size = per_disk * (ref->raid_disks - max_degraded) * SECTOR_SIZE;
        break;
    }
    default:
        /* Python passes two arguments to ValueError, so str(e) is the tuple */
        throw MdError("ValueError: ('Invalid MD RAID configuration: No valid RAID level found for the reference "
                      "disk, found: %d', " + std::to_string(ref->level) + ")");
    }

    vd.name = ref->set_name;
    vd.uuid = ref->set_uuid;
    vd.size = size;
    vd.level = static_cast<Level>(ref->level);
    vd.layout = static_cast<int>(ref->layout);
    vd.stripe_size = ref->chunk_size;
    vd.num_disks = static_cast<int>(ref->raid_disks);
    for (const auto &kv : service)
        vd.disk_map[static_cast<int>(kv.first)] = DiskSlot{kv.second->data_offset * SECTOR_SIZE, kv.second->dev,
                                                           kv.second->size_bytes(), kv.second->name};
    vd.extra["md_metadata"] = ref->sb_major == 1 ? "1.x" : "0.90";
    /* member-set identity (md.py _note_replaced_devices): a superseded copy that is a different device than the
     * role's winner names both device_uuids */
    for (auto &e : excluded) {
        if (e.reason.rfind("superseded_duplicate(", 0) != 0 || !geometry.count(e.raid_disk))
            continue;
        const MdDisk *winner = geometry[e.raid_disk];
        const MdDisk *dropped = nullptr;
        for (const auto &d : disks)
            if (d.index == e.input)
                dropped = &d;
        if (dropped && !dropped->device_uuid_raw.empty() && !winner->device_uuid_raw.empty() &&
            dropped->device_uuid_raw != winner->device_uuid_raw)
            e.reason = e.reason.substr(0, e.reason.size() - 1) + ", device_uuid " + dropped->device_uuid_raw + " != " +
                       winner->device_uuid_raw + ")";
    }
    if (info) {
        for (const auto &e : excluded)
            if (!e.served)
                info->exclude(e.input, e.reason);
        const std::string conflict = role_conflict(disks);
        if (!conflict.empty())
            mix::refuse(*info, conflict);
    }
    arr.excluded = std::move(excluded);
    return arr;
}

/* MD(): parse every member (a member that is not md is an MdError: the refusal it always was).
 * tolerate (MD(..., tolerate_unlabeled=True) as the evaluation harness calls it): an input
 * without an MD superblock (Python ValueError / EOFError out of MDPhysicalDisk) is unlabeled --
 * it stays in `tolerate` with a null configuration ID -- instead of an error. An OSError
 * (a gap in the member's own superblock read) is tolerated the same way and recorded in
 * tolerate->metadata_unreadable, so the input is excluded member_metadata_unreadable (an absent
 * member; before: an error that refused the whole set). At least one input must be an MD member. */
std::vector<MdDisk> md_parse_all(const std::vector<SourcePtr> &devs, const std::vector<std::string> &names,
                                 mix::Info *tolerate = nullptr) {
    std::vector<MdDisk> disks;
    std::string first_error; /* no member at all: the first input's own error, worded as without identity checks */
    for (size_t i = 0; i < devs.size(); i++) {
        try {
            disks.push_back(parse_md_disk(devs[i], names[i], static_cast<int>(i)));
        } catch (const MdError &e) {
            const std::string w = e.what();
            const bool unreadable = w.rfind("OSError", 0) == 0;
            if (tolerate && (w.rfind("ValueError", 0) == 0 || w.rfind("EOFError", 0) == 0 || unreadable)) {
                tolerate->member(static_cast<int>(i)); /* unlabeled: every field null */
                if (unreadable) /* a gap in its own superblock: an ABSENT member */
                    tolerate->metadata_unreadable.insert(static_cast<int>(i));
                if (first_error.empty())
                    first_error = names[i] + ": " + w;
                continue;
            }
            throw MdError(names[i] + ": " + e.what());
        }
    }
    if (tolerate && disks.empty())
        throw MdError(first_error);
    return disks;
}

/* member-set identity: configuration ID md:<set_uuid as stored, hex>; slot = role, member_id =
 * device_uuid as stored (hex), generation = events (dissect.volume md.py) */
std::string md_configuration_id(const MdDisk &d) { return "md:" + d.set_uuid_raw; }

void md_identity(const std::vector<MdDisk> &disks, mix::Info &info) {
    for (const auto &d : disks) {
        mix::Member &m = info.member(d.index);
        m.configuration_id = md_configuration_id(d);
        if (d.has_role)
            m.slot = d.raid_disk;
        if (!d.device_uuid_raw.empty())
            m.member_id = d.device_uuid_raw;
        m.generation = d.events;
    }
}

/* the level build_virtual_disk takes: the reference disk's (highest events, first in role order) */
int64_t md_reference_level(std::vector<MdDisk> g) {
    std::stable_sort(g.begin(), g.end(), [](const MdDisk &a, const MdDisk &b) { return a.raid_disk < b.raid_disk; });
    const MdDisk *ref = &g[0];
    for (const auto &d : g)
        if (d.events > ref->events)
            ref = &d;
    return ref->level;
}

/* group by set UUID (first-seen order) */
std::vector<std::vector<MdDisk>> md_groups(const std::vector<MdDisk> &disks) {
    std::vector<std::string> order;
    std::map<std::string, std::vector<MdDisk>> groups;
    for (auto &d : disks) {
        if (!groups.count(d.set_uuid))
            order.push_back(d.set_uuid);
        groups[d.set_uuid].push_back(d);
    }
    std::vector<std::vector<MdDisk>> out;
    for (const auto &u : order)
        out.push_back(groups[u]);
    return out;
}

/* MD(): parse every member, group by set UUID (first-seen order), one virtual disk per set
 * (the nested legs' outer assembly; no member-set identity at that level) */
std::vector<MdArray> md_assemble(const std::vector<SourcePtr> &devs, const std::vector<std::string> &names,
                                 bool allow_stale) {
    std::vector<MdArray> out;
    for (auto &g : md_groups(md_parse_all(devs, names)))
        out.push_back(build_virtual_disk(g, allow_stale));
    return out;
}

/* dissect.volume raid.py RAID.select_configuration's refusal when no input has an ID */
const char *const MD_NO_CONFIGURATION = "no_configuration(no input carries parseable metadata)";

/* member-set identity: the members of the selected configuration (the others are excluded, never read) */
std::vector<MdDisk> md_select(const std::vector<MdDisk> &disks, mix::Info &info, const Request &req) {
    const auto sel = mix::select_configuration(info, req, true, MD_NO_CONFIGURATION);
    std::vector<MdDisk> out;
    for (const auto &d : disks)
        if (sel && md_configuration_id(d) == *sel)
            out.push_back(d);
    return out;
}

/* member-set identity: the member-set parity-consistency sample, a port of dissect.volume md.py
 * MDVirtualDisk.member_set_parity_sample. Only for RAID4/5/6 with every role in service
 * (null for other levels; "not_checkable(roles missing: [...])" when degraded). With N stripe rows
 * (vd.size // (chunk * data_disks)), sample k = 0..255 is row (k * (N - 1)) // 255; a sample on
 * the same row as the one before it is skipped. Sample k reads min(4096, chunk - off) bytes at
 * in-chunk offset off = (k * 4096) % chunk from every member: a failed read counts read_failed,
 * all-zero data slices all_zero, otherwise nonzero, and P (XOR) is checked, Q too on RAID6 with an
 * md (non-DDF) layout. Refuses member_set_parity_inconsistent(<x> of <m> sampled nonzero stripes)
 * when m >= 8 and 2x >= m. */
const uint64_t SAMPLE_SLICE = 4096;
const uint64_t SAMPLE_STRIPES = 256;
const uint64_t SAMPLE_MIN_NONZERO = 8;

Json md_parity_sample(const VirtualDisk &vd, mix::Info &info) {
    const int level = static_cast<int>(vd.level);
    if (level != 4 && level != 5 && level != 6)
        return Json();
    Json ps = Json::object();
    std::vector<int> missing;
    for (int r = 0; r < vd.num_disks; r++)
        if (!vd.disk_map.count(r))
            missing.push_back(r);
    if (!missing.empty()) {
        for (const char *k : {"sampled", "read_failed", "all_zero", "nonzero", "inconsistent", "p_inconsistent",
                              "q_inconsistent", "q_checked"})
            ps[k] = Json();
        ps["verdict"] = "not_checkable(roles missing: " + py_list(missing) + ")";
        info.parity_sample = ps;
        return ps;
    }
    /* DIFFERS: Dissect's RAID456Stream(self) raising here propagates; this port reports the
     * set as not checkable (the stream construction that follows refuses it anyway) */
    std::unique_ptr<Raid456Stream> stream;
    try {
        stream.reset(new Raid456Stream(vd));
    } catch (const std::exception &e) {
        for (const char *k : {"sampled", "read_failed", "all_zero", "nonzero", "inconsistent", "p_inconsistent",
                              "q_inconsistent", "q_checked"})
            ps[k] = Json();
        ps["verdict"] = std::string("not_checkable(") + e.what() + ")";
        info.parity_sample = ps;
        return ps;
    }
    const int max_degraded = level == 6 ? 2 : 1;
    const int data_disks = vd.num_disks - max_degraded;
    const uint64_t chunk = vd.stripe_size;
    const uint64_t n_rows = (chunk && data_disks > 0) ? vd.size / (chunk * uint64_t(data_disks)) : 0;
    const bool ddf_layout = n_rows ? stream->stripe_read_info(0).ddf_layout : false;
    const bool q_checked = level == 6 && !ddf_layout;
    uint64_t sampled = 0, read_failed = 0, all_zero = 0, nonzero = 0, inconsistent = 0, p_bad = 0, q_bad = 0;
    bool have_prev = false;
    uint64_t prev_row = 0;
    for (uint64_t k = 0; n_rows && k < SAMPLE_STRIPES; k++) {
        const uint64_t row = (k * (n_rows - 1)) / (SAMPLE_STRIPES - 1);
        if (have_prev && row == prev_row)
            continue;
        have_prev = true;
        prev_row = row;
        const uint64_t off = (k * SAMPLE_SLICE) % chunk;
        const size_t length = size_t(std::min(SAMPLE_SLICE, chunk - off));
        sampled++;
        std::vector<int> slot_to_disk;
        int pd = -1, qd = -1;
        stream->row_layout_of(row, slot_to_disk, pd, qd);
        std::map<int, std::vector<uint8_t>> blocks;
        bool failed = false;
        for (int d = 0; d < vd.num_disks && !failed; d++) {
            const DiskSlot &slot = vd.disk_map.at(d);
            RawRead rr = raw_read(slot, slot.offset + row * chunk + off, length);
            if (rr.kind != RawRead::OK)
                failed = true;
            else
                blocks[d] = std::move(rr.data);
        }
        if (failed) {
            read_failed++;
            continue;
        }
        std::vector<const std::vector<uint8_t> *> data;
        for (int sl = 0; sl < data_disks; sl++)
            data.push_back(&blocks.at(slot_to_disk.at(size_t(sl))));
        bool any = false;
        for (const auto *b : data)
            any = any || std::any_of(b->begin(), b->end(), [](uint8_t c) { return c != 0; });
        if (!any) {
            all_zero++;
            continue;
        }
        nonzero++;
        std::vector<uint8_t> p(length, 0);
        for (const auto *b : data)
            gf::xor_acc(p.data(), b->data(), length);
        const bool bad_p = p != blocks.at(pd);
        bool bad_q = false;
        if (q_checked && qd >= 0) {
            std::vector<uint8_t> q(length, 0);
            for (int sl = 0; sl < data_disks; sl++)
                gf::mul_acc(q.data(), data[size_t(sl)]->data(), length, gf::pow_g(sl));
            bad_q = q != blocks.at(qd);
        }
        p_bad += bad_p ? 1 : 0;
        q_bad += bad_q ? 1 : 0;
        inconsistent += (bad_p || bad_q) ? 1 : 0;
    }
    const bool refused = nonzero >= SAMPLE_MIN_NONZERO && 2 * inconsistent >= nonzero;
    ps["sampled"] = sampled;
    ps["read_failed"] = read_failed;
    ps["all_zero"] = all_zero;
    ps["nonzero"] = nonzero;
    ps["inconsistent"] = inconsistent;
    ps["p_inconsistent"] = p_bad;
    ps["q_inconsistent"] = level == 6 ? Json(q_bad) : Json();
    ps["q_checked"] = q_checked;
    ps["verdict"] = refused                           ? "member_set_parity_inconsistent"
                    : nonzero < SAMPLE_MIN_NONZERO   ? "inconclusive"
                    : inconsistent                   ? "locally_inconsistent"
                                                     : "consistent";
    info.parity_sample = ps;
    if (refused)
        mix::refuse(info, "member_set_parity_inconsistent(" + std::to_string(inconsistent) + " of " +
                              std::to_string(nonzero) + " sampled nonzero stripes)");
    return ps;
}

bool opt_true(const Request &req, const std::string &key) {
    auto it = req.opts.find(key);
    return it != req.opts.end() && (it->second == "1" || it->second == "true" || it->second == "True");
}

Json excluded_json(const std::vector<Excluded> &ex) {
    Json a = Json::array();
    for (const auto &e : ex) {
        Json o = Json::object();
        o["raid_disk"] = static_cast<long long>(e.raid_disk);
        o["device_uuid"] = e.device_uuid == "None" ? Json() : Json(e.device_uuid);
        o["events"] = static_cast<unsigned long long>(e.events);
        o["max_events"] = static_cast<unsigned long long>(e.max_events);
        o["reason"] = e.reason;
        o["served"] = e.served;
        a.push_back(o);
    }
    return a;
}

/* ------------------------------------------------------------------- stale annotation */

/* _annotate_stale: failures that depend on a member left out as stale name it. */
class MdStaleStream : public RaidStream {
  public:
    MdStaleStream(SourcePtr inner, const VirtualDisk &vd, const std::vector<Excluded> &stale)
        : m_inner(std::move(inner)), m_vd(vd) {
        m_rs = dynamic_cast<RaidStream *>(m_inner.get());
        m_456 = dynamic_cast<Raid456Stream *>(m_inner.get());
        for (const auto &e : stale) {
            if (!e.served) {
                m_left_out[static_cast<int>(e.raid_disk)] = e;
                m_left_order.push_back(static_cast<int>(e.raid_disk));
            } else {
                m_served[static_cast<int>(e.raid_disk)] = e;
                m_served_order.push_back(static_cast<int>(e.raid_disk));
            }
        }
    }
    uint64_t size() const override { return m_inner->size(); }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead r = m_inner->read_partial(off, len);
        r.failures = tag(r.failures);
        return r;
    }
    std::vector<Gap> failure_ranges(uint64_t off, uint64_t len) override {
        return m_rs ? tag(m_rs->failure_ranges(off, len)) : std::vector<Gap>{};
    }
    const char *stream_class() const override { return m_rs ? m_rs->stream_class() : "unknown"; }
    const char *recovered_kind() const override { return m_rs ? m_rs->recovered_kind() : ""; }
    uint64_t degraded_member_size() const override { return m_rs ? m_rs->degraded_member_size() : 0; }
    std::string describe() const override { return m_inner->describe(); }

    /* stale_ranges(offset, length) */
    std::vector<Gap> stale_ranges(uint64_t offset, uint64_t length) const {
        std::vector<Gap> out;
        if (m_served.empty() || length == 0)
            return out;
        for (const auto &u : units(offset, length)) {
            if (u.dd < 0 || m_served.count(u.dd) || !m_vd.disk_map.count(u.dd)) {
                std::string reason;
                if (m_served.count(u.dd))
                    reason = m_served.at(u.dd).reason + ": role " + std::to_string(u.dd) + " read from a stale member";
                else
                    reason = "reconstructed with " + names(m_served, m_served_order);
                out.push_back({u.pos, u.step, reason});
            }
        }
        return merge_same(out);
    }

  private:
    struct Unit {
        uint64_t pos, step;
        int dd; /* -1: the level has no such notion (Python None) */
    };
    std::vector<Unit> units(uint64_t offset, uint64_t length) const {
        std::vector<Unit> v;
        if (!m_456) {
            v.push_back({offset, length, -1});
            return v;
        }
        uint64_t pos = offset, end = offset + length;
        while (pos < end) {
            auto in = m_456->stripe_read_info(pos);
            const uint64_t step = std::min(end - pos, m_vd.stripe_size - in.offset_in_stripe);
            v.push_back({pos, step, in.dd});
            pos += step;
        }
        return v;
    }
    static std::string names(const std::map<int, Excluded> &m, const std::vector<int> &order) {
        std::string s;
        for (size_t i = 0; i < order.size(); i++)
            s += (i ? ", " : "") + m.at(order[i]).reason + " on role " + std::to_string(order[i]);
        return s;
    }
    static std::vector<Gap> merge_same(std::vector<Gap> v) {
        std::stable_sort(v.begin(), v.end(), [](const Gap &a, const Gap &b) { return a.off < b.off; });
        std::vector<Gap> out;
        for (const auto &r : v) {
            if (!out.empty() && out.back().reason == r.reason && out.back().off + out.back().len == r.off)
                out.back().len += r.len;
            else
                out.push_back(r);
        }
        return out;
    }
    std::vector<Gap> tag(const std::vector<Gap> &failures) const {
        if (m_left_out.empty())
            return failures;
        std::vector<Gap> tagged;
        for (const auto &f : failures) {
            for (const auto &u : units(f.off, f.len)) {
                std::string reason;
                if (u.dd >= 0 && m_left_out.count(u.dd))
                    reason = m_left_out.at(u.dd).reason + ": role " + std::to_string(u.dd) +
                             " excluded as stale, not read (" + f.reason + ")";
                else
                    reason = f.reason + "; needs excluded " + names(m_left_out, m_left_order);
                tagged.push_back({u.pos, u.step, reason});
            }
        }
        return merge_same(tagged);
    }

    SourcePtr m_inner;
    RaidStream *m_rs;
    Raid456Stream *m_456;
    VirtualDisk m_vd;
    std::map<int, Excluded> m_left_out, m_served;
    std::vector<int> m_left_order, m_served_order;
};

/* MDVirtualDisk.open(): the level's stream, annotated with any stale member */
SourcePtr md_open(const MdArray &arr) {
    SourcePtr s = open_stream(arr.vd);
    std::vector<Excluded> stale;
    for (const auto &e : arr.excluded)
        if (e.reason.rfind("stale_member", 0) == 0)
            stale.push_back(e);
    if (!stale.empty())
        return std::make_shared<MdStaleStream>(s, arr.vd, stale);
    return s;
}

std::vector<int> roles_of(const VirtualDisk &vd) {
    std::vector<int> r;
    for (const auto &kv : vd.disk_map)
        r.push_back(kv.first);
    return r;
}

/* _vd_state of the harness volume reader */
Json vd_state(const char *layer, const VirtualDisk &vd) {
    Json o = Json::object();
    o["layer"] = layer;
    o["name"] = vd.name;
    o["level"] = static_cast<int>(vd.level);
    o["layout"] = vd.layout;
    o["stripe_size"] = static_cast<unsigned long long>(vd.stripe_size);
    o["num_disks"] = vd.num_disks;
    o["size"] = static_cast<unsigned long long>(vd.size);
    Json present = Json::array(), missing = Json::array();
    for (int i : roles_of(vd))
        present.push_back(i);
    for (int i = 0; i < vd.num_disks; i++)
        if (!vd.disk_map.count(i))
            missing.push_back(i);
    o["present_roles"] = present;
    o["missing_roles"] = missing;
    o["size_inferred"] = vd.size_inferred;
    return o;
}

std::string probe_entry(const VirtualDisk &vd) {
    return vd.name + " level=" + std::to_string(static_cast<int>(vd.level)) + " roles=" + py_list(roles_of(vd)) + "/" +
           std::to_string(vd.num_disks);
}

} // namespace

/* ---------------------------------------------------------------------------- file mode */

namespace {

/* does any md set among the members have level 4/5/6 (the reference disk's level, as
 * build_virtual_disk takes it)? Then file mode is the RAID456 path below. A parse error answers
 * true, so that path raises the refusal it always raised. */
bool md_any_456_set(const Request &req) {
    try {
        auto members = open_members(req.images, req.mapfiles);
        std::vector<SourcePtr> devs(members.begin(), members.end());
        mix::Info scratch;
        for (const auto &g : md_groups(md_parse_all(devs, req.images, &scratch))) {
            const int64_t l = md_reference_level(g);
            if (l == 4 || l == 5 || l == 6)
                return true;
        }
        return false;
    } catch (...) {
        return true;
    }
}

/* file mode for md levels other than 4/5/6 (RAID0, RAID1, RAID10, nested RAID0-over-RAID1).
 * The harness Dissect adapter's volume read opens these with the harness volume reader's own
 * _open_md (flat, or stacked: every array a RAID1 whose data area carries an md superblock -> the
 * outer array over the legs) and reads the ext4 target over that stream, view size = the
 * stream's size, file data through its read_partial. Here: md_open_volume (the port of _open_md)
 * and read_file_runs over its volume. Earlier versions refused "md: no RAID4/5/6 virtual disk among
 * the members" here. */
FileResult md_read_file_volume_levels(const Request &req) {
    VolumeHandle h = md_open_volume(req);
    FileResult r;
    read_file_runs(h.volume, req.target_path, req.read_window, r);
    r.reader_module = "tsk/raid/raidstreams.cpp (md file mode over md_open_volume)";
    for (const auto &kv : h.meta.members()) {
        if (kv.first == "format")
            r.stats["md_kind"] = kv.second;
        else if (kv.first != "volume_size" && kv.first != "degraded_member_size")
            r.stats[kv.first] = kv.second;
    }
    return r;
}

} // namespace

/* The md RAID4/5/6 array of the members as file mode builds it (the harness file reader's _read_md): the
 * selected configuration, the parity sample, the past-limit check, a Raid456Stream sized
 * raid456_array_size. Also the md layer of SHR (lvm.cpp). */
SourcePtr md_raid456_file_stream(const Request &req, mix::Info &info, Json &excluded) {
    const bool allow_stale = opt_true(req, "allow_stale");
    auto members = open_members(req.images, req.mapfiles);
    std::vector<SourcePtr> devs(members.begin(), members.end());
    std::vector<MdArray> arrays;
    try {
        /* only the selected configuration is assembled (one configuration: as before) */
        const std::vector<MdDisk> disks = md_parse_all(devs, req.images, &info);
        md_identity(disks, info);
        const std::vector<MdDisk> sel = md_select(disks, info, req);
        if (!sel.empty())
            arrays.push_back(build_virtual_disk(sel, allow_stale, &info));
    } catch (const MdError &e) {
        throw Refusal("md_metadata", e.what());
    }
    const MdArray *pick = nullptr;
    for (const auto &a : arrays) {
        const int l = static_cast<int>(a.vd.level);
        if (l == 4 || l == 5 || l == 6) {
            pick = &a;
            break;
        }
    }
    if (!pick)
        throw Refusal("md_metadata", "md: no RAID4/5/6 virtual disk among the members (IndexError: list index out of range)");
    md_parity_sample(pick->vd, info); /* member-set parity sample (refuses a set whose parity does not hold) */

    VirtualDisk vd = pick->vd;
    /* The shim sizes the view itself (the harness's md_array_size) and reads the stream with
     * read_partial, which does not bound-check in Python; here the stream is bounded by its
     * size, so the stream gets the view's size. */
    vd.size = raid456_array_size(vd);
    vd.past_limit = req.past_limit;
    const std::string why = past_limit_reason(vd);
    if (!why.empty() && !vd.past_limit)
        throw Refusal("stream_construction", why);
    SourcePtr stream;
    try {
        stream = std::make_shared<Raid456Stream>(vd); /* RAID456Stream(vd), as the shim builds it */
    } catch (const RAIDError &e) {
        throw Refusal("stream_construction", e.what());
    }
    excluded = excluded_json(pick->excluded);
    return stream;
}

/* SHR: true when at least one member carries an md superblock */
bool md_any_member(const Request &req) {
    try {
        auto members = open_members(req.images, req.mapfiles);
        std::vector<SourcePtr> devs(members.begin(), members.end());
        mix::Info scratch;
        return !md_parse_all(devs, req.images, &scratch).empty();
    } catch (...) {
        return false;
    }
}

FileResult md_read_file(const Request &req) {
    if (!md_any_456_set(req)) /* RAID0 / RAID1 / RAID10 / nested */
        return md_read_file_volume_levels(req);
    mix::Info info;
    Json excluded;
    SourcePtr stream = md_raid456_file_stream(req, info, excluded);
    FileResult r;
    read_file_runs(stream, req.target_path, req.read_window, r);
    r.reader_module = "tsk/raid/raid456.cpp";
    r.stats["md_excluded_members"] = excluded;
    info.write(r.stats);
    return r;
}

/* -------------------------------------------------------------------------- volume mode */

VolumeHandle md_open_volume(const Request &req) {
    static const char *const STAGE = "format_probe_or_stream_construction";
    const bool allow_stale = opt_true(req, "allow_stale");
    auto members = open_members(req.images, req.mapfiles);
    std::vector<SourcePtr> devs(members.begin(), members.end());
    Json probe_log = Json::array();

    VolumeHandle h;
    mix::Info info;
    try {
        const std::vector<MdDisk> disks = md_parse_all(devs, req.images, &info);
        md_identity(disks, info);
        const std::vector<std::vector<MdDisk>> groups = md_groups(disks);

        /* the stacked probe needs every array built; it is only possible when every set is a
         * RAID1 (the reference disk's level, as build_virtual_disk takes it) */
        bool all_raid1 = !groups.empty();
        for (const auto &g : groups)
            all_raid1 = all_raid1 && md_reference_level(g) == 1;
        std::vector<MdArray> inner;
        if (all_raid1)
            for (const auto &g : groups)
                inner.push_back(build_virtual_disk(g, allow_stale, &info));
        else if (!groups.empty())
            /* one configuration is selected (or the set refused) before anything is
             * built; the others are excluded and never read */
            inner.push_back(build_virtual_disk(md_select(disks, info, req), allow_stale, &info));
        for (auto &a : inner)
            a.vd.past_limit = req.past_limit;
        std::string entry = "md: " + std::to_string(inner.size()) + " array(s) by set UUID: ";
        for (size_t i = 0; i < inner.size(); i++)
            entry += (i ? ", " : "") + probe_entry(inner[i].vd);
        probe_log.push_back(entry);

        Json excluded = Json::array();
        for (const auto &a : inner) {
            const Json ex = excluded_json(a.excluded);
            for (const auto &e : ex.items())
                excluded.push_back(e);
        }

        if (all_raid1) {
            std::vector<SourcePtr> legs;
            std::vector<std::string> leg_names;
            bool all_have_super = true;
            for (const auto &a : inner) {
                legs.push_back(md_open(a));
                leg_names.push_back("md leg " + a.vd.name + " (" + a.vd.uuid + ")");
            }
            for (size_t i = 0; i < legs.size() && all_have_super; i++)
                all_have_super = find_super_block(legs[i], leg_names[i]).found;
            if (all_have_super) {
                std::vector<MdArray> outer = md_assemble(legs, leg_names, allow_stale);
                if (outer.size() != 1)
                    throw MdError("RuntimeError: stacked md: " + std::to_string(outer.size()) +
                                  " outer arrays over the legs");
                MdArray &o = outer[0];
                o.vd.past_limit = req.past_limit;
                probe_log.push_back("md: every array is RAID1 and carries an md superblock in its data area -> "
                                    "stacked; outer " + probe_entry(o.vd));
                Json layers = Json::array();
                for (const auto &a : inner)
                    layers.push_back(vd_state("inner", a.vd));
                layers.push_back(vd_state("outer", o.vd));
                const Json oex = excluded_json(o.excluded);
                for (const auto &e : oex.items())
                    excluded.push_back(e);
                /* the inner sets are the legs of ONE outer array (its configuration) */
                info.selected = o.configuration_id;
                info.selected_by = "only_one";
                for (const auto &m : info.members)
                    if (!m.configuration_id)
                        info.exclude(m.input, info.unlabeled_reason(m.input));
                h.volume = md_open(o);
                h.meta["format"] = "md_nested";
                h.meta["layers"] = layers;
                h.meta["recovered_kind"] = "inner_raid1_not_observable";
                h.meta["md_excluded_members"] = excluded;
            } else {
                /* not stacked: the configuration selection over the sets already built (only the kept set's own
                 * exclusions stay disclosed, after the selection's) */
                info.excluded.clear();
                const auto sel = mix::select_configuration(info, req, true, MD_NO_CONFIGURATION);
                std::vector<MdArray> keep;
                for (auto &a : inner)
                    if (sel && a.configuration_id == *sel)
                        keep.push_back(a);
                inner = keep;
                excluded = Json::array();
                for (const auto &a : inner) {
                    const Json ex = excluded_json(a.excluded);
                    for (const auto &e : ex.items())
                        excluded.push_back(e);
                    for (const auto &e : a.excluded)
                        if (!e.served)
                            info.exclude(e.input, e.reason);
                }
            }
        }
        if (!h.volume) {
            if (inner.size() != 1)
                throw MdError("RuntimeError: md: survivors resolve to " + std::to_string(inner.size()) +
                              " unrelated arrays and are not stacked");
            md_parity_sample(inner[0].vd, info); /* member-set parity sample */
            Json layers = Json::array();
            layers.push_back(vd_state("flat", inner[0].vd));
            h.volume = md_open(inner[0]);
            h.meta["format"] = "md";
            h.meta["layers"] = layers;
            h.meta["md_excluded_members"] = excluded;
        }
    } catch (const mix::MemberSetError &) {
        throw; /* a member-set refusal keeps its identity meta */
    } catch (const MdError &e) {
        probe_log.push_back(std::string("md: did not open (") + e.what() + ")");
        throw Refusal(STAGE, std::string("md: did not open (") + e.what() + ")");
    } catch (const Refusal &e) {
        throw Refusal(STAGE, std::string("md: did not open (") + e.what() + ")");
    }
    info.write(h.meta);

    auto *rs = dynamic_cast<RaidStream *>(h.volume.get());
    h.meta["stream_class"] = rs ? rs->stream_class() : "unknown";
    h.meta["probe_log"] = probe_log;
    h.meta["volume_size"] = static_cast<unsigned long long>(h.volume->size());
    if (!h.meta.has("recovered_kind"))
        h.meta["recovered_kind"] = rs && *rs->recovered_kind() ? rs->recovered_kind() : "unknown";
    const uint64_t dms = rs ? rs->degraded_member_size() : 0;
    h.meta["degraded_member_size"] = dms ? Json(static_cast<unsigned long long>(dms)) : Json();
    if (auto *st = dynamic_cast<MdStaleStream *>(h.volume.get())) {
        Json sr = Json::array();
        for (const auto &g : st->stale_ranges(0, h.volume->size())) {
            Json e = Json::array();
            e.push_back(static_cast<unsigned long long>(g.off));
            e.push_back(static_cast<unsigned long long>(g.len));
            e.push_back(g.reason);
            sr.push_back(e);
        }
        h.meta["md_stale_ranges"] = sr;
    }
    return h;
}

} // namespace tsk_raid
