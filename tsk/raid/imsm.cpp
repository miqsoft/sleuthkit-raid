/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * imsm backend: Intel Matrix Storage Manager (IMSM / Intel RST) firmware RAID.
 *
 * A port of dissect.volume's imsm/imsm.py + imsm/c_imsm.py (a minimal IMSM metadata reader), and
 * of the evaluation harness's IMSM reader for the volume-mode meta.
 * See imsm_mpb.hpp for what the metadata holds and why a member is placed only from a
 * caller-supplied serial (--serials) or slot (--slots): never from image order or file names.
 *
 * Scope (as the Python): RAID0, RAID1, RAID5 (left-asymmetric, imsm_level_to_layout) and RAID10
 * (near 2, md layout 0x102) on the FIRST map of each volume; a volume whose migr_state is non-zero
 * is refused. The stream itself is raidstreams.hpp's open_stream().
 *
 * Deliberate differences from the Python (each also commented at its place):
 *   - the MPB is read through the member's read_partial (so a ddrescue mapfile applies) and the
 *     read is strict: an unreadable byte inside the anchor/extension is refused with a reason,
 *     where the Python read a plain "rb" file (the harness's IMSM reader passes no mapfiles);
 *   - a Request slot of -1 means "no slot for this image" (the contract's encoding); the Python
 *     would treat an asserted slot -1 as out of range;
 *   - the Python's RAID1 (2 members) VirtualDisk.open() returns the first present member's
 *     RangeStream from offset 0 (ignoring pba_of_lba0); here open_stream() serves Level::RAID1
 *     as raidstreams.cpp implements it. No measured IMSM row is RAID1.
 */
#include "backend.hpp"
#include "fsread.hpp"
#include "imsm_mpb.hpp"
#include "member.hpp"
#include "mix_identity.hpp"
#include "raidstreams.hpp"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <tuple>

namespace tsk_raid {
namespace imsm {

const char MPB_SIGNATURE[] = "Intel Raid ISM Cfg Sig. ";
static const size_t MPB_SIGNATURE_LEN = 24;

static std::string fmt(const char *f, ...) __attribute__((format(printf, 1, 2)));
static std::string fmt(const char *f, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, f);
    vsnprintf(buf, sizeof buf, f, ap);
    va_end(ap);
    return buf;
}

/* ------------------------------------------------------------------ Python repr / decode */

std::string decode_replace(const std::string &b) {
    /* CPython's UTF-8 decoder with errors="replace": each maximal ill-formed subpart becomes one
     * U+FFFD (Unicode 6.0 "best practice", which CPython implements). */
    static const char REPL[] = "\xEF\xBF\xBD";
    std::string out;
    size_t i = 0, n = b.size();
    while (i < n) {
        uint8_t c = uint8_t(b[i]);
        if (c < 0x80) {
            out += char(c);
            ++i;
            continue;
        }
        int need;
        uint8_t lo = 0x80, hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF) need = 1;
        else if (c == 0xE0) { need = 2; lo = 0xA0; }
        else if (c >= 0xE1 && c <= 0xEC) need = 2;
        else if (c == 0xED) { need = 2; hi = 0x9F; }
        else if (c >= 0xEE && c <= 0xEF) need = 2;
        else if (c == 0xF0) { need = 3; lo = 0x90; }
        else if (c >= 0xF1 && c <= 0xF3) need = 3;
        else if (c == 0xF4) { need = 3; hi = 0x8F; }
        else { out += REPL; ++i; continue; }
        size_t k = 1;
        bool ok = true;
        for (int j = 0; j < need; ++j, ++k) {
            if (i + k >= n) { ok = false; break; }
            uint8_t cc = uint8_t(b[i + k]);
            uint8_t l = (j == 0) ? lo : 0x80, h = (j == 0) ? hi : 0xBF;
            if (cc < l || cc > h) { ok = false; break; }
        }
        if (ok) {
            out.append(b, i, need + 1);
            i += need + 1;
        } else {
            out += REPL;
            i += k;
        }
    }
    return out;
}

std::string py_bytes_repr(const std::string &b) {
    bool sq = b.find('\'') != std::string::npos, dq = b.find('"') != std::string::npos;
    char q = (sq && !dq) ? '"' : '\'';
    std::string out = "b";
    out += q;
    for (unsigned char c : b) {
        if (c == '\\') out += "\\\\";
        else if (c == (unsigned char)q) { out += '\\'; out += q; }
        else if (c == '\t') out += "\\t";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c < 0x20 || c >= 0x7f) out += fmt("\\x%02x", c);
        else out += char(c);
    }
    out += q;
    return out;
}

std::string py_str_repr(const std::string &s) {
    /* repr(str) for a UTF-8 string. ASCII exactly as CPython; non-ASCII code points pass through
     * except the C1 controls, U+00A0 and U+00AD (not printable in CPython, so \xNN). Other
     * non-printable non-ASCII code points (rare; e.g. U+2028) are passed through: an
     * approximation, documented. */
    bool sq = s.find('\'') != std::string::npos, dq = s.find('"') != std::string::npos;
    char q = (sq && !dq) ? '"' : '\'';
    std::string out(1, q);
    for (size_t i = 0; i < s.size();) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) {
            if (c == '\\') out += "\\\\";
            else if (c == (unsigned char)q) { out += '\\'; out += q; }
            else if (c == '\t') out += "\\t";
            else if (c == '\n') out += "\\n";
            else if (c == '\r') out += "\\r";
            else if (c < 0x20 || c == 0x7f) out += fmt("\\x%02x", c);
            else out += char(c);
            ++i;
            continue;
        }
        size_t len = (c >= 0xF0) ? 4 : (c >= 0xE0) ? 3 : 2;
        if (len == 2 && i + 1 < s.size()) {
            unsigned cp = ((c & 0x1F) << 6) | ((unsigned char)s[i + 1] & 0x3F);
            if ((cp >= 0x80 && cp <= 0xA0) || cp == 0xAD) {
                out += fmt("\\x%02x", cp);
                i += 2;
                continue;
            }
        }
        out.append(s, i, len);
        i += len;
    }
    out += q;
    return out;
}

std::string py_str_list_repr(const std::vector<std::string> &v) {
    std::string out = "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) out += ", ";
        out += py_str_repr(v[i]);
    }
    return out + "]";
}

/* ------------------------------------------------------------------ MPB */

static uint32_t le32(const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
static uint16_t le16(const uint8_t *p) { return uint16_t(p[0] | p[1] << 8); }

/* int.from_bytes(buf[off:off+4], "little"): a slice past the end is short (or empty -> 0). */
static uint32_t le32_slice(const std::vector<uint8_t> &buf, size_t off) {
    uint32_t v = 0;
    for (size_t k = 0; k < 4 && off + k < buf.size(); ++k)
        v |= uint32_t(buf[off + k]) << (8 * k);
    return v;
}

/* cstruct parsing a struct from buf[off:off+size]: a short slice raises EOFError (empty message). */
static const uint8_t *need(const std::vector<uint8_t> &buf, size_t off, size_t size) {
    if (off > buf.size() || buf.size() - off < size)
        throw ImsmError("", "EOFError");
    return buf.data() + off;
}

std::string normalize_serial(const std::string &serial) {
    std::string kept;
    for (unsigned char c : serial)
        if (c > 0x20)
            kept += (c == ':') ? ';' : char(c);
    if (kept.size() > MAX_RAID_SERIAL_LEN)
        kept = kept.substr(kept.size() - MAX_RAID_SERIAL_LEN);
    return kept;
}

static std::string record_serial(const std::string &raw) {
    size_t z = raw.find('\0');
    return z == std::string::npos ? raw : raw.substr(0, z);
}

uint32_t mpb_checksum(const std::vector<uint8_t> &buf) {
    if (buf.size() < 0x28)
        throw ImsmError("", "EOFError");
    uint32_t mpb_size = le32(buf.data() + 0x24);
    size_t words = mpb_size / 4;
    if (buf.size() < words * 4) /* struct.unpack on a short buffer */
        throw ImsmError(fmt("unpack requires a buffer of %zu bytes", words * 4), "error");
    uint32_t sum = 0;
    for (size_t i = 0; i < words; ++i)
        sum += le32(buf.data() + 4 * i);
    return sum - le32(buf.data() + 0x20);
}

static std::vector<uint8_t> strict_read(Source &src, uint64_t off, size_t len, const char *what) {
    /* Deliberate difference: the Python reads a plain "rb" file. Here the member is a
     * MemberSource; an unreadable byte inside the MPB is refused, never parsed as zeros. */
    PartialRead pr = src.read_partial(off, len);
    if (!pr.failures.empty()) {
        const Gap &g = pr.failures.front();
        throw ImsmError(fmt("unreadable bytes inside the IMSM %s at %llu (+%llu): ", what, (unsigned long long)g.off,
                            (unsigned long long)g.len) + g.reason);
    }
    return pr.data;
}

std::vector<uint8_t> read_mpb(Source &member, uint64_t sector_size) {
    uint64_t size = member.size();
    if (size < 2 * sector_size)
        throw ImsmError(fmt("device of %llu bytes is too small to carry an IMSM anchor", (unsigned long long)size));
    std::vector<uint8_t> anchor = strict_read(member, size - 2 * sector_size, sector_size, "anchor");
    if (anchor.size() < MPB_SIGNATURE_LEN || memcmp(anchor.data(), MPB_SIGNATURE, MPB_SIGNATURE_LEN) != 0) {
        std::string sig(reinterpret_cast<const char *>(anchor.data()), std::min<size_t>(24, anchor.size()));
        throw ImsmError(fmt("no IMSM anchor at %llu: signature ", (unsigned long long)(size - 2 * sector_size)) +
                        py_bytes_repr(sig));
    }
    uint32_t mpb_size = le32(anchor.data() + 0x24);
    if (mpb_size < DISK_TABLE_OFFSET || mpb_size > 128 * sector_size)
        throw ImsmError(fmt("implausible mpb_size %u", mpb_size));
    uint64_t extra = (mpb_size + sector_size - 1) / sector_size - 1;
    std::vector<uint8_t> buf = anchor;
    if (extra) {
        if (sector_size * (2 + extra) > size) /* Python: seek to a negative offset */
            throw ImsmError("[Errno 22] Invalid argument", "OSError");
        std::vector<uint8_t> ext = strict_read(member, size - sector_size * (2 + extra), sector_size * extra, "MPB extension");
        buf.insert(buf.end(), ext.begin(), ext.end());
    }
    if (buf.size() > mpb_size)
        buf.resize(mpb_size);
    if (buf.size() != mpb_size)
        throw ImsmError(fmt("short MPB read: %zu of %u bytes", buf.size(), mpb_size));
    return buf;
}

std::vector<std::string> MPB::disk_serials() const {
    std::vector<std::string> v;
    for (const auto &d : disks)
        v.push_back(record_serial(d.serial_raw));
    return v;
}

static Map parse_map(const std::vector<uint8_t> &buf, size_t moff, size_t &next) {
    const uint8_t *p = need(buf, moff, MAP_HEADER_SIZE);
    Map m;
    m.pba_of_lba0_lo = le32(p + 0x00);
    m.blocks_per_member_lo = le32(p + 0x04);
    m.num_data_stripes_lo = le32(p + 0x08);
    m.blocks_per_strip = le16(p + 0x0C);
    m.map_state = p[0x0E];
    m.raid_level = p[0x0F];
    m.num_members = p[0x10];
    m.num_domains = p[0x11];
    m.failed_disk_num = p[0x12];
    m.ddf = p[0x13];
    m.pba_of_lba0_hi = le32(p + 0x14);
    m.blocks_per_member_hi = le32(p + 0x18);
    m.num_data_stripes_hi = le32(p + 0x1C);
    size_t tbl = moff + MAP_HEADER_SIZE;
    for (size_t i = 0; i < m.num_members; ++i)
        m.ords.push_back(le32_slice(buf, tbl + 4 * i));
    next = tbl + 4 * size_t(m.num_members);
    return m;
}

MPB parse_mpb(std::vector<uint8_t> buf) {
    MPB mpb;
    mpb.buf = std::move(buf);
    const std::vector<uint8_t> &b = mpb.buf;
    const uint8_t *h = need(b, 0, DISK_TABLE_OFFSET); /* imsm_super is 0xD8 bytes */
    std::string sig(reinterpret_cast<const char *>(h), 32);
    while (!sig.empty() && sig.back() == '\0')
        sig.pop_back();
    mpb.signature = sig;
    mpb.version = decode_replace(sig.size() > MPB_SIGNATURE_LEN ? sig.substr(MPB_SIGNATURE_LEN) : std::string());
    mpb.check_sum = le32(h + 0x20);
    mpb.mpb_size = le32(h + 0x24);
    mpb.family_num = le32(h + 0x28);
    mpb.generation_num = le32(h + 0x2C);
    mpb.attributes = le32(h + 0x34);
    mpb.num_disks = h[0x38];
    mpb.num_raid_devs = h[0x39];
    mpb.orig_family_num = le32(h + 0x40);
    mpb.check_sum_ok = mpb_checksum(b) == mpb.check_sum;

    size_t off = DISK_TABLE_OFFSET;
    for (unsigned i = 0; i < mpb.num_disks; ++i) {
        const uint8_t *p = need(b, off, DISK_RECORD_SIZE);
        Disk d;
        d.serial_raw.assign(reinterpret_cast<const char *>(p), MAX_RAID_SERIAL_LEN);
        d.total_blocks_lo = le32(p + 0x10);
        d.scsi_id = le32(p + 0x14);
        d.status = le32(p + 0x18);
        d.owner_cfg_num = le32(p + 0x1C);
        d.total_blocks_hi = le32(p + 0x20);
        mpb.disks.push_back(d);
        off += DISK_RECORD_SIZE;
    }
    for (unsigned i = 0; i < mpb.num_raid_devs; ++i) {
        const uint8_t *p = need(b, off, DEV_HEADER_SIZE);
        Dev dev;
        dev.volume_raw.assign(reinterpret_cast<const char *>(p), MAX_RAID_SERIAL_LEN);
        dev.size_low = le32(p + 0x10);
        dev.size_high = le32(p + 0x14);
        dev.status = le32(p + 0x18);
        dev.reserved_blocks = le32(p + 0x1C);
        const uint8_t *v = need(b, off + DEV_HEADER_SIZE, VOL_HEADER_SIZE);
        dev.vol.curr_migr_unit_lo = le32(v + 0x00);
        dev.vol.checkpoint_id = le32(v + 0x04);
        dev.vol.migr_state = v[0x08];
        dev.vol.migr_type = v[0x09];
        dev.vol.dirty = v[0x0A];
        dev.vol.fs_state = v[0x0B];
        dev.vol.verify_errors = le16(v + 0x0C);
        dev.vol.bad_blocks = le16(v + 0x0E);
        dev.vol.curr_migr_unit_hi = le32(v + 0x10);
        size_t moff = off + DEV_HEADER_SIZE + VOL_HEADER_SIZE;
        int nmaps = dev.vol.migr_state ? 2 : 1;
        for (int k = 0; k < nmaps; ++k) {
            size_t next = 0;
            dev.maps.push_back(parse_map(b, moff, next));
            moff = next;
        }
        mpb.devs.push_back(dev);
        off = moff;
    }
    return mpb;
}

/* ------------------------------------------------------------------ members and placement */

std::string PhysicalDisk::identity() const {
    if (has_slot && slot_source == infer::SLOT_SOURCE)
        return fmt("slot %d (reader-inferred: ext4 metadata checksums verify this assignment uniquely)", slot);
    if (has_slot)
        return fmt("slot %d (asserted by caller)", slot);
    if (has_serial)
        return "serial " + decode_replace(serial) + " (supplied by caller)";
    return "none";
}

PhysicalDisk make_physical_disk(SourcePtr src, const std::string &name, const std::string *serial, const int *slot,
                                uint64_t sector_size) {
    PhysicalDisk pd;
    pd.src = src;
    pd.name = name;
    pd.sector_size = sector_size;
    pd.mpb = parse_mpb(read_mpb(*src, sector_size));
    if (!pd.mpb.check_sum_ok)
        throw ImsmError(fmt("IMSM MPB checksum mismatch (stored 0x%08x)", pd.mpb.check_sum));
    if (serial) {
        pd.has_serial = true;
        pd.serial = normalize_serial(*serial);
    }
    if (slot) {
        pd.has_slot = true;
        pd.slot = *slot;
        pd.slot_source = "caller";
    }
    pd.size = src->size();
    return pd;
}

void convert_level(int raid_level, int num_members, Level &level, int &layout, int &num_disks) {
    num_disks = num_members;
    if (raid_level == IMSM_T_RAID0) {
        level = Level::RAID0;
        layout = 0;
        return;
    }
    if (raid_level == IMSM_T_RAID1) {
        if (num_members == 2) {
            level = Level::RAID1;
            layout = 0;
            return;
        }
        level = Level::RAID10; /* get_imsm_raid_level: RAID1 over >2 members is RAID10 */
        layout = 0x102;
        return;
    }
    if (raid_level == IMSM_T_RAID5) {
        level = Level::RAID5;
        layout = int(Layout::LEFT_ASYMMETRIC); /* imsm_level_to_layout(5) */
        return;
    }
    throw ImsmError(fmt("unsupported IMSM raid_level %d", raid_level));
}

std::vector<int> ImsmVirtualDisk::missing_slots() const {
    std::vector<int> v;
    for (int s = 0; s < vd.num_disks; ++s)
        if (!vd.disk_map.count(s))
            v.push_back(s);
    return v;
}

/* info (member set, imsm.py IMSMConfiguration): when given, each input's slot (the first volume that
 * places it) is disclosed, and two members resolving to one slot never overwrite it: the lowest
 * such slot becomes *member_set_error = slot_claimed_twice(slot <s>: inputs <i>, <j>) (the caller
 * refuses with it) instead of the ImsmError */
/* IMSM slot inference: IMSMConfiguration._infer_slots. Fills conf.slot_inference and, when one
 * assignment is uniquely verified, conf.inferred_slot (member index -> slot). */
static void infer_configuration_slots(const std::vector<PhysicalDisk> &pds, const std::vector<size_t> &members,
                                      Configuration &conf) {
    conf.has_inference = true;
    if (conf.mpb.devs.size() != 1) {
        conf.slot_inference = infer::not_reached(fmt("the container holds %zu volumes; inference reads exactly one",
                                                     conf.mpb.devs.size()));
        return;
    }
    const Dev &dev = conf.mpb.devs[0];
    if (dev.vol.migr_state) {
        conf.slot_inference = infer::not_reached(fmt("volume 0 is migrating (migr_state=%u)", unsigned(dev.vol.migr_state)));
        return;
    }
    const Map &imap = dev.maps[0];
    Level level;
    int layout, num_disks;
    convert_level(imap.raid_level, imap.num_members, level, layout, num_disks);
    VirtualDisk base;
    base.name = decode_replace(record_serial(dev.volume_raw));
    base.size = dev.size_sectors() * SECTOR_SIZE;
    base.uuid = fmt("%08x:%d", conf.mpb.family_num, 0);
    base.level = level;
    base.layout = layout;
    base.stripe_size = uint64_t(imap.blocks_per_strip) * SECTOR_SIZE;
    base.num_disks = num_disks;
    base.size_inferred = false;
    base.past_limit = true; /* a candidate is read past the limit as Dissect's stream is; only clean bytes count */
    auto open_candidate = [&](const std::vector<int> &slots) -> SourcePtr {
        VirtualDisk vd = base;
        for (size_t i = 0; i < slots.size(); ++i) {
            const PhysicalDisk &pd = pds[members[i]];
            vd.disk_map[slots[i]] = DiskSlot{imap.pba_of_lba0() * pd.sector_size, pd.src, pd.size, pd.name};
        }
        return open_stream(vd);
    };
    auto parity = [&]() {
        std::vector<SourcePtr> srcs;
        for (size_t i : members)
            srcs.push_back(pds[i].src);
        return infer::parity_consistency(srcs, imap.pba_of_lba0() * pds[members[0]].sector_size,
                                         uint64_t(imap.blocks_per_strip) * SECTOR_SIZE, imap.num_data_stripes());
    };
    conf.slot_inference = infer::infer_slots(members.size(), imap.num_members, level, open_candidate,
                                             base.size, parity);
    if (conf.slot_inference.accepted) {
        conf.slot_inference.has_slot_of_input = true;
        for (size_t i = 0; i < members.size(); ++i) {
            conf.inferred_slot[members[i]] = conf.slot_inference.slots[i];
            conf.slot_inference.slot_of_input[int(members[i])] = conf.slot_inference.slots[i];
        }
    }
}

static Configuration make_configuration(const std::vector<PhysicalDisk> &pds, const std::vector<size_t> &members,
                                        mix::Info *info = nullptr, std::string *member_set_error = nullptr,
                                        bool infer = false) {
    Configuration conf;
    conf.members = members;
    /* The members of one container should carry the same MPB; use the newest generation
     * (Python max(): the FIRST maximal one). */
    size_t best = members.front();
    for (size_t i : members)
        if (pds[i].mpb.generation_num > pds[best].mpb.generation_num)
            best = i;
    conf.mpb = pds[best].mpb;
    std::set<uint32_t> gens;
    std::set<std::vector<uint8_t>> bufs;
    for (size_t i : members) {
        gens.insert(pds[i].mpb.generation_num);
        bufs.insert(pds[i].mpb.buf);
    }
    conf.generations.assign(gens.begin(), gens.end());
    conf.mpb_identical = bufs.size() == 1;

    std::vector<std::string> record_serials = conf.mpb.disk_serials();
    std::vector<std::string> record_serials_str;
    for (const auto &s : record_serials)
        record_serials_str.push_back(decode_replace(s));

    struct Placement {
        size_t member;
        bool has_record;
        size_t record;
        bool has_slot;
        int slot;
    };
    if (infer) {
        bool any_identity = false;
        for (size_t i : members)
            any_identity = any_identity || pds[i].has_slot || pds[i].has_serial;
        if (!any_identity)
            infer_configuration_slots(pds, members, conf);
    }
    std::vector<Placement> placements;
    for (size_t i : members) {
        const PhysicalDisk &pd = pds[i];
        auto inferred = conf.inferred_slot.find(i);
        if (inferred != conf.inferred_slot.end()) {
            placements.push_back({i, false, 0, true, inferred->second});
            if (info)
                info->member(int(i)).slot_source = std::string(infer::SLOT_SOURCE);
        } else if (pd.has_slot) {
            placements.push_back({i, false, 0, true, pd.slot});
        } else if (pd.has_serial) {
            std::vector<size_t> matches;
            for (size_t r = 0; r < record_serials.size(); ++r)
                if (record_serials[r] == pd.serial)
                    matches.push_back(r);
            if (matches.size() != 1)
                throw ImsmError("supplied serial " + py_bytes_repr(pd.serial) + fmt(" matches %zu disk-table records ", matches.size()) +
                                "(records: " + py_str_list_repr(record_serials_str) + ")");
            placements.push_back({i, true, matches[0], false, 0});
        } else {
            throw ImsmError("cannot place an IMSM member: the MPB is the same on every member and names no member "
                            "(disk table serials " + py_str_list_repr(record_serials_str) + "); "
                            "supply serials= (the drive serial recorded at acquisition) or slots=" +
                            (conf.has_inference ? "; slot inference refused: " + conf.slot_inference.reason
                                                : std::string()));
        }
    }

    std::vector<std::tuple<int, size_t, size_t>> conflicts; /* member set: (slot, kept input, other input) */
    for (size_t dev_idx = 0; dev_idx < conf.mpb.devs.size(); ++dev_idx) {
        const Dev &dev = conf.mpb.devs[dev_idx];
        if (dev.vol.migr_state)
            throw ImsmError(fmt("volume %zu is migrating (migr_state=%u); not supported", dev_idx, unsigned(dev.vol.migr_state)));
        const Map &imap = dev.maps[0];
        const std::vector<uint32_t> &ords = imap.ords;
        std::map<uint32_t, int> slot_of_record;
        for (size_t slot = 0; slot < ords.size(); ++slot)
            slot_of_record.emplace(ords[slot] & 0x00FFFFFFu, int(slot)); /* setdefault: first wins */

        ImsmVirtualDisk ivd;
        for (const Placement &pl : placements) {
            int slot;
            if (pl.has_slot) {
                slot = pl.slot;
            } else {
                auto it = slot_of_record.find(uint32_t(pl.record));
                if (it == slot_of_record.end())
                    continue; /* this member is not part of this volume */
                slot = it->second;
            }
            if (!(0 <= slot && slot < int(imap.num_members)))
                throw ImsmError(fmt("slot %d out of range for a %u-member volume", slot, unsigned(imap.num_members)));
            if (info) {
                /* member set (imsm.py): the input's slot in the first volume that places it */
                mix::Member &mm = info->member(int(pl.member));
                if (!mm.slot)
                    mm.slot = slot;
            }
            if (ivd.vd.disk_map.count(slot)) {
                if (info) {
                    /* never overwrite a slot: the first input keeps it, and the set is refused */
                    conflicts.emplace_back(slot, ivd.member_of_slot[slot], pl.member);
                    continue;
                }
                throw ImsmError(fmt("two members resolve to slot %d", slot));
            }
            const PhysicalDisk &pd = pds[pl.member];
            uint64_t data_start = imap.pba_of_lba0() * pd.sector_size;
            /* Dissect's disk_map value is (data_start, PhysicalDisk(fh, 0, image size)): the slot's
             * size is the whole member's, as the Python's RAID456Stream size checks see it. */
            ivd.vd.disk_map[slot] = DiskSlot{data_start, pd.src, pd.size, pd.name};
            ivd.member_of_slot[slot] = pl.member;
            ivd.data_start[slot] = data_start;
        }

        /* IMSMVirtualDisk.__init__ */
        ivd.dev_idx = dev_idx;
        ivd.disk_ord_tbl = ords;
        ivd.map_state = imap.map_state;
        ivd.failed_disk_num = imap.failed_disk_num;
        ivd.blocks_per_strip = imap.blocks_per_strip;
        ivd.num_data_stripes = imap.num_data_stripes();
        ivd.blocks_per_member = imap.blocks_per_member();
        for (uint32_t o : ords) {
            uint32_t r = o & 0x00FFFFFFu;
            if (r >= record_serials.size())
                throw ImsmError("list index out of range", "IndexError");
            ivd.slot_serials.push_back(record_serials_str[r]);
        }
        for (uint32_t o : ords)
            ivd.slot_rebuilding.push_back((o & IMSM_ORD_REBUILD) != 0);
        Level level;
        int layout, num_disks;
        convert_level(imap.raid_level, imap.num_members, level, layout, num_disks);
        ivd.vd.name = decode_replace(record_serial(dev.volume_raw));
        ivd.vd.size = dev.size_sectors() * SECTOR_SIZE;
        ivd.vd.uuid = fmt("%08x:%zu", conf.mpb.family_num, dev_idx);
        ivd.vd.level = level;
        ivd.vd.layout = layout;
        ivd.vd.stripe_size = uint64_t(imap.blocks_per_strip) * SECTOR_SIZE;
        ivd.vd.num_disks = num_disks;
        ivd.vd.size_inferred = false;
        ivd.vd.extra["format"] = "imsm";
        ivd.vd.extra["mpb_version"] = conf.mpb.version;
        ivd.vd.extra["map_state"] = std::to_string(ivd.map_state);
        conf.virtual_disks.push_back(std::move(ivd));
    }
    if (info && !conflicts.empty()) {
        const auto m = *std::min_element(conflicts.begin(), conflicts.end());
        const std::string reason =
            fmt("slot_claimed_twice(slot %d: inputs %zu, %zu)", std::get<0>(m), std::get<1>(m), std::get<2>(m));
        if (!member_set_error)
            mix::refuse(*info, reason);
        *member_set_error = reason;
    }
    return conf;
}

std::vector<Configuration> assemble(const std::vector<PhysicalDisk> &pds, bool infer) {
    std::vector<uint32_t> order;
    std::map<uint32_t, std::vector<size_t>> families;
    for (size_t i = 0; i < pds.size(); ++i) {
        uint32_t f = pds[i].mpb.family_num;
        if (!families.count(f))
            order.push_back(f);
        families[f].push_back(i);
    }
    std::vector<Configuration> confs;
    for (uint32_t f : order)
        confs.push_back(make_configuration(pds, families[f], nullptr, nullptr, infer));
    return confs;
}

} // namespace imsm

/* ====================================================================== backend entry points */

namespace {

const char *STAGE = "imsm_placement_or_stream_construction";
const char *READER_MODULE = "tsk/raid/imsm.cpp";

std::string imsm_configuration_id(uint32_t family_num) {
    char b[16];
    snprintf(b, sizeof b, "%08x", family_num);
    return std::string("imsm:") + b;
}

struct Opened {
    mix::Info info; /* member set */
    std::vector<imsm::PhysicalDisk> pds;
    std::vector<imsm::Configuration> confs;
    imsm::Configuration *conf = nullptr;
    imsm::ImsmVirtualDisk *ivd = nullptr;
    SourcePtr stream;
};

/* IMSM(fhs, serials=, slots=) + the shim's "one container with one volume" + vd.open(). Every
 * failure on that path is a refusal at the shim's stage, worded as the shim words it:
 * f"{type(e).__name__}: {e}". */
void open_imsm(const Request &req, Opened &o) {
    try {
        const size_t n = req.images.size();
        if (n == 0)
            throw imsm::ImsmError("no member images given", "ValueError");
        bool have_serials = !req.serials.empty();
        bool have_slots = !req.slots.empty();
        /* IMSM slot inference: --opt imsm_infer_slots=1 (Dissect IMSM(..., infer_slots=True)) */
        auto inf = req.opts.find("imsm_infer_slots");
        const bool infer = inf != req.opts.end() && !inf->second.empty() && inf->second != "0";
        if ((have_serials && req.serials.size() != n) || (have_slots && req.slots.size() != n))
            throw imsm::ImsmError("serials/slots must have one entry per member", "ValueError");
        std::vector<std::string> mapfiles = req.mapfiles;
        if (mapfiles.empty())
            mapfiles.assign(n, "-");
        if (mapfiles.size() != n)
            throw imsm::ImsmError("one mapfile (or '-') per image", "ValueError");
        auto members = open_members(req.images, mapfiles);
        /* IMSM(..., tolerate_unlabeled=True), as the Dissect shims call it: an input without a
         * valid IMSM anchor (IMSMError) is unlabeled (a placeholder keeps o.pds aligned with the
         * inputs); at least one input must be an IMSM member */
        std::vector<bool> labeled(n, true);
        std::string first_error; /* no member at all: the first input's own error, as without the member-set check */
        for (size_t i = 0; i < n; ++i) {
            const std::string *serial = have_serials ? &req.serials[i] : nullptr;
            /* contract: slot -1 = no slot supplied for this image */
            const int *slot = (have_slots && req.slots[i] >= 0) ? &req.slots[i] : nullptr;
            try {
                o.pds.push_back(imsm::make_physical_disk(members[i], req.images[i], serial, slot));
            } catch (const imsm::ImsmError &e) {
                /* Absent member metadata: an UNREADABLE anchor/MPB (a gap: this port's strict read;
                 * Dissect's OSError) makes the input an ABSENT member, excluded member_metadata_unreadable
                 * (not refused, which would refuse the whole set) */
                const bool unreadable = std::string(e.what()).rfind("unreadable bytes inside the IMSM", 0) == 0;
                if (std::string(e.pytype()) != "IMSMError")
                    throw;
                labeled[i] = false;
                o.pds.emplace_back();
                o.info.member(int(i));
                if (unreadable)
                    o.info.metadata_unreadable.insert(int(i));
                if (first_error.empty())
                    first_error = e.what();
            }
        }
        if (std::find(labeled.begin(), labeled.end(), true) == labeled.end())
            throw imsm::ImsmError(first_error); /* tolerated only when IMSMError: the same type */
        /* member set §1/2: configuration ID imsm:<family_num>; one family is selected (or the set
         * refused); the other families' members are excluded and never assembled */
        std::vector<uint32_t> fam_order;
        std::map<uint32_t, std::vector<size_t>> families;
        for (size_t i = 0; i < n; ++i) {
            if (!labeled[i])
                continue;
            const uint32_t f = o.pds[i].mpb.family_num;
            if (!families.count(f))
                fam_order.push_back(f);
            families[f].push_back(i);
            mix::Member &mm = o.info.member(int(i));
            mm.configuration_id = imsm_configuration_id(f);
            mm.generation = o.pds[i].mpb.generation_num;
        }
        for (size_t i = 0; i < n; ++i)
            if (labeled[i] && o.pds[i].has_serial) /* IMSMPhysicalDisk.serial (the caller's), decoded */
                o.info.member(int(i)).member_id = imsm::decode_replace(o.pds[i].serial);
        /* every family's configuration is built (as IMSM() builds them), each input's slot disclosed;
         * one container with a doubly claimed slot is refused at once, before any selection (the
         * constructor's IMSMMemberSetError); with several, the chosen one's is refused */
        std::vector<imsm::Configuration> all;
        std::vector<std::string> errs;
        for (uint32_t f : fam_order) {
            std::string err;
            all.push_back(imsm::make_configuration(o.pds, families[f], &o.info, &err, infer));
            errs.push_back(err);
        }
        if (all.size() == 1 && !errs[0].empty())
            mix::refuse(o.info, errs[0]);
        const auto sel =
            mix::select_configuration(o.info, req, true, "no_configuration(no input carries parseable metadata)");
        for (size_t c = 0; c < fam_order.size(); ++c)
            if (sel && imsm_configuration_id(fam_order[c]) == *sel) {
                if (!errs[c].empty())
                    mix::refuse(o.info, errs[c]);
                o.confs.push_back(std::move(all[c]));
            }
        for (size_t i = 0; i < n; ++i)
            if (labeled[i] && o.pds[i].has_serial) /* IMSMPhysicalDisk.serial (the caller's), decoded */
                o.info.member(int(i)).member_id = imsm::decode_replace(o.pds[i].serial);
        size_t nvd = 0;
        for (auto &c : o.confs)
            nvd += c.virtual_disks.size();
        if (o.confs.size() != 1 || nvd != 1)
            throw imsm::ImsmError("expected one container with one volume, found " + std::to_string(o.confs.size()) +
                                  " / " + std::to_string(nvd), "RuntimeError");
        o.conf = &o.confs[0];
        o.ivd = &o.conf->virtual_disks[0];
        o.ivd->vd.past_limit = req.past_limit;
        o.stream = open_stream(o.ivd->vd);
    } catch (const mix::MemberSetError &) {
        throw; /* member set: keeps its identity meta */
    } catch (const imsm::ImsmError &e) {
        throw Refusal(STAGE, std::string(e.pytype()) + ": " + e.what());
    } catch (const NotImplemented &) {
        throw; /* a stub (e.g. an unimplemented open_stream) is not a refusal */
    } catch (const Refusal &e) {
        throw Refusal(STAGE, e.what());
    } catch (const MapfileError &e) {
        throw Refusal(STAGE, std::string("MapfileError: ") + e.what());
    }
}

} // namespace

VolumeHandle imsm_open_volume(const Request &req) {
    Opened o;
    open_imsm(req, o);
    const imsm::Configuration &conf = *o.conf;
    const imsm::ImsmVirtualDisk &ivd = *o.ivd;
    const VirtualDisk &vd = ivd.vd;

    VolumeHandle h;
    h.volume = o.stream;
    Json &m = h.meta;
    /* the meta keys of the evaluation harness's IMSM reader, in its order */
    Json inputs = Json::array();
    for (const auto &p : req.images)
        inputs.push_back(p);
    m["inputs"] = inputs;
    if (req.serials.empty()) {
        m["serials_supplied"] = Json();
    } else {
        Json a = Json::array();
        for (const auto &s : req.serials)
            a.push_back(s);
        m["serials_supplied"] = a;
    }
    if (req.slots.empty()) {
        m["slots_supplied"] = Json();
    } else {
        Json a = Json::array();
        for (int s : req.slots)
            a.push_back(s >= 0 ? Json(s) : Json());
        m["slots_supplied"] = a;
    }
    m["refused"] = false;
    m["format"] = "imsm";
    auto *rs = dynamic_cast<RaidStream *>(o.stream.get());
    m["stream_class"] = rs ? rs->stream_class() : "unknown";
    m["mpb_version"] = conf.mpb.version;
    char fam[16];
    snprintf(fam, sizeof fam, "0x%08x", conf.mpb.family_num); /* f"{family_num:#010x}" */
    m["mpb_family_num"] = std::string(fam);
    Json gens = Json::array();
    for (uint32_t g : conf.generations)
        gens.push_back(Json(static_cast<unsigned long long>(g)));
    m["mpb_generations"] = gens;
    m["mpb_identical_across_inputs"] = conf.mpb_identical;
    m["mpb_check_sum_ok"] = conf.mpb.check_sum_ok;

    Json layer = Json::object();
    layer["layer"] = "flat";
    layer["name"] = vd.name;
    layer["level"] = static_cast<int>(vd.level);
    layer["layout"] = vd.layout;
    layer["stripe_size"] = static_cast<unsigned long long>(vd.stripe_size);
    layer["num_disks"] = vd.num_disks;
    layer["size"] = static_cast<unsigned long long>(vd.size);
    Json present = Json::array();
    for (const auto &kv : vd.disk_map)
        present.push_back(kv.first);
    layer["present_roles"] = present;
    Json missing = Json::array();
    for (int s : ivd.missing_slots())
        missing.push_back(s);
    layer["missing_roles"] = missing;
    layer["size_inferred"] = false;
    Json layers = Json::array();
    layers.push_back(layer);
    m["layers"] = layers;

    Json slot_of_input = Json::object();
    for (const auto &kv : ivd.member_of_slot)
        slot_of_input[req.images[kv.second]] = kv.first;
    m["slot_of_input"] = slot_of_input;
    Json ss = Json::array();
    for (const auto &s : ivd.slot_serials)
        ss.push_back(s);
    m["slot_serials"] = ss;
    m["map_state"] = ivd.map_state;
    m["failed_disk_num"] = ivd.failed_disk_num;
    m["num_data_stripes"] = static_cast<unsigned long long>(ivd.num_data_stripes);
    std::set<uint64_t> starts;
    for (const auto &kv : ivd.data_start)
        starts.insert(kv.second);
    Json ds = Json::array();
    for (uint64_t s : starts)
        ds.push_back(static_cast<unsigned long long>(s));
    m["data_start_bytes"] = ds;
    m["volume_size"] = static_cast<unsigned long long>(o.stream->size());
    m["recovered_kind"] = "parity_reconstruction"; /* as the shim states it for IMSM */
    if (conf.has_inference) /* IMSM slot inference: the harness IMSM reader's slot_inference key */
        m["slot_inference"] = conf.slot_inference.json();
    m["reader_module"] = READER_MODULE;
    o.info.write(m);
    return h;
}

FileResult imsm_read_file(const Request &req) {
    /* File mode, the md_read_file pattern: the ext4 file system sits directly on the IMSM volume
     * (offset 0, as the harness's host_content_ext4csum and file_level_outcome.py read it); its metadata is
     * read strictly, its data runs through read_partial (fsread.hpp). No measured row uses IMSM
     * file mode (file_level_outcome.py reads IMSM through the harness's IMSM volume reader); implemented so the
     * contract has no hole. */
    if (req.target_path.empty())
        throw Refusal(STAGE, "imsm file mode needs --target-path (the ext4 path of the target file)");
    Opened o;
    open_imsm(req, o);
    FileResult r;
    r.reader_module = READER_MODULE;
    read_file_runs(o.stream, req.target_path, req.read_window, r, TSK_FS_TYPE_DETECT, 0, "ext4");
    Json slot_of_input = Json::object();
    for (const auto &kv : o.ivd->member_of_slot)
        slot_of_input[req.images[kv.second]] = kv.first;
    r.stats["imsm_slot_of_input"] = slot_of_input;
    r.stats["imsm_mpb_family_num"] = static_cast<unsigned long long>(o.conf->mpb.family_num);
    o.info.write(r.stats);
    return r;
}

} // namespace tsk_raid
