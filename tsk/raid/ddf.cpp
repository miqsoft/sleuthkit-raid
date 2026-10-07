/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * DDF backend.
 *
 * Metadata: a port of dissect.volume ddf/ddf.py (see ddf_parse.hpp). The parsed virtual disk
 * becomes a VirtualDisk; the stream is open_stream()'s (raidstreams.cpp / raid456.cpp).
 *
 *   ddf_read_file    mirrors the harness file reader's _read_md with fmt "ddf": DDF over the evidence
 *                    (mapfile-unfinished ranges are Gaps), the FIRST virtual disk whose level is
 *                    4/5/6, its RAID456 stream, a strict view of md_array_size bytes for the ext4
 *                    metadata, file data through read_partial (read_file_runs).
 *   ddf_open_volume  mirrors the harness volume reader's _open_ddf: exactly one virtual disk,
 *                    vd.open(), layers = [{"layer": "flat", **_vd_state(vd)}].
 *
 * Deliberate differences from Dissect, each commented where it is made:
 *   - Starting_Block: Dissect puts the raw Starting_Block value into disk_map and the stream
 *     adds it to the member offset as a BYTE count (dev.offset + dev_start + off), although
 *     DDF defines it in blocks. Kept exactly (the twin must match); mdadm writes 0 there, so
 *     the corpus never exercises it.
 *   - format probing (md -> DDF -> LVM) is the CLI's (--format auto), as in the evaluation harness's volume reader.
 */
#include "backend.hpp"
#include "ddf_lvm_common.hpp"
#include "ddf_parse.hpp"
#include "fsread.hpp"
#include "member.hpp"
#include "raidstreams.hpp"

#include <algorithm>
#include <exception>
#include <map>
#include <tuple>
#include <utility>

namespace tsk_raid {
namespace ddf {

using s3::be16;
using s3::be32;
using s3::be64;

Header decode_header(const uint8_t *p) {
    Header h;
    h.signature = be32(p + 0);
    h.crc = be32(p + 4);
    h.guid.assign((const char *)p + 8, 24);
    h.sequence_number = be32(p + 40);
    h.timestamp = be32(p + 44);
    h.open_flag = p[48];
    h.foreign_flag = p[49];
    h.primary_header_lba = be64(p + 96);
    h.secondary_header_lba = be64(p + 104);
    h.header_type = p[112];
    h.max_pd_entries = be16(p + 128);
    h.max_vd_entries = be16(p + 130);
    h.max_partitions = be16(p + 132);
    h.configuration_record_length = be16(p + 134);
    h.max_primary_element_entries = be16(p + 136);
    h.controller_data_section = be32(p + 192);
    h.controller_data_section_length = be32(p + 196);
    h.physical_disk_records_section = be32(p + 200);
    h.physical_disk_records_section_length = be32(p + 204);
    h.virtual_disk_records_section = be32(p + 208);
    h.virtual_disk_records_section_length = be32(p + 212);
    h.configuration_records_section = be32(p + 216);
    h.configuration_records_section_length = be32(p + 220);
    h.physical_disk_data_section = be32(p + 224);
    h.physical_disk_data_section_length = be32(p + 228);
    return h;
}

namespace {

constexpr size_t HEADER_SIZE = 512;
constexpr size_t SECTION_HEADER_SIZE = 64; /* Physical_Disk_Records / Virtual_Disk_Records */
constexpr size_t ENTRY_SIZE = 64;          /* Physical_Disk_Entry / Virtual_Disk_Entry */
constexpr size_t VDCR_SIZE = 512;          /* VD_Configuration_Record without its arrays */

/* _read_section_header: the signature check and its message */
void check_signature(uint32_t got, uint32_t want, const char *structure) {
    if (got != want)
        throw DdfError(std::string("Invalid ") + structure + " header. Signature: " + s3::hex010(got) +
                       ", expected " + s3::hexx(want));
}

/* anchor-loss scan: a sector as a verified DDF header copy at `lba` (ddf.py _verified_copy) */
bool verified_copy(const uint8_t *p, uint64_t lba) {
    if (be32(p) != DDF_HEADER_SIGNATURE || be32(p + 4) != header_crc(p))
        return false;
    const uint8_t type = p[112];
    if (type != 0x01 && type != 0x02)
        return false;
    return (type == 0x01 ? be64(p + 96) : be64(p + 104)) == lba;
}

/* every byte but the copy's own CRC (4..8) and Header_Type (112) */
bool same_but_own_bytes(const uint8_t *a, const uint8_t *b) {
    for (size_t i = 0; i < 512; ++i)
        if (!(i >= 4 && i < 8) && i != 112 && a[i] != b[i])
            return false;
    return true;
}

std::string cstr(const uint8_t *p, size_t n) {
    /* VD_Name.split(b"\x00")[0] */
    size_t k = 0;
    while (k < n && p[k])
        ++k;
    return std::string((const char *)p, k);
}

} // namespace

uint32_t header_crc(const uint8_t *p) {
    static uint32_t table[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
        init = true;
    }
    uint32_t reg = 0;
    for (size_t i = 0; i < 512; ++i) {
        const uint8_t byte = (i >= 4 && i < 8) ? 0xFF : p[i];
        reg = table[(reg ^ byte) & 0xFF] ^ (reg >> 8);
    }
    return reg;
}

HeaderScan scan_for_header(Source &fh, uint32_t sector_size, uint64_t limit) {
    HeaderScan out;
    const uint64_t size = fh.size();
    if (size < 2 * uint64_t(sector_size))
        return out;
    const uint64_t end = size - sector_size; /* the anchor sector itself is the one that did not read */
    uint64_t start = end > limit ? end - limit : 0;
    start -= start % sector_size;
    const uint64_t CHUNK = 1024 * 1024;
    /* one sector, or empty when any byte of it is a gap */
    auto read_sector = [&](uint64_t off) -> std::vector<uint8_t> {
        PartialRead pr = fh.read_partial(off, sector_size);
        if (!pr.failures.empty() || pr.data.size() != sector_size)
            return {};
        return std::move(pr.data);
    };
    uint64_t pos = end;
    while (pos > start) {
        const uint64_t lo = pos - start > CHUNK ? pos - CHUNK : start;
        PartialRead pr = fh.read_partial(lo, size_t(pos - lo));
        std::vector<bool> bad((pos - lo) / sector_size, false);
        for (auto &g : pr.failures) {
            const uint64_t a = std::max(g.off, lo), e = std::min(g.off + g.len, pos);
            for (uint64_t k = (a - lo) / sector_size; a < e && lo + k * sector_size < e; ++k)
                bad[k] = true;
        }
        if (pr.data.size() != pos - lo) /* a short read: every sector of the chunk unreadable */
            bad.assign(bad.size(), true);
        for (bool b : bad) /* counted per chunk, before its candidates (ddf.py) */
            out.unreadable_sectors += b ? 1 : 0;
        for (uint64_t k = bad.size(); k-- > 0;) {
            const uint64_t off = lo + k * sector_size;
            if (bad[k])
                continue;
            const uint8_t *p = pr.data.data() + k * sector_size;
            if (be32(p) != DDF_HEADER_SIGNATURE || !verified_copy(p, off / sector_size))
                continue;
            const uint8_t type = p[112];
            const uint64_t partner_lba = type == 0x01 ? be64(p + 104) : be64(p + 96);
            std::string partner = "none";
            if (partner_lba != 0xFFFFFFFFFFFFFFFFULL && partner_lba * sector_size + sector_size <= size) {
                auto q = read_sector(partner_lba * sector_size);
                if (q.empty())
                    partner = "unreadable";
                else if (!verified_copy(q.data(), partner_lba) || q[112] == type)
                    partner = "not_a_header_copy";
                else if (!same_but_own_bytes(p, q.data()))
                    return HeaderScan{}; /* the two copies disagree: neither is used */
                else
                    partner = "agrees";
            }
            out.found = true;
            out.raw.assign(p, p + 512);
            out.lba = off / sector_size;
            out.type = type == 0x01 ? "primary" : "secondary";
            out.partner = partner;
            out.scanned_bytes = end - off;
            return out;
        }
        pos = lo;
    }
    return out;
}

std::shared_ptr<PhysicalDisk> read_physical_disk(SourcePtr src, const std::string &name, uint32_t sector_size) {
    auto pd = std::make_shared<PhysicalDisk>();
    pd->src = src;
    pd->name = name;
    Source &fh = *src;

    /* fh.seek(-sector_size, io.SEEK_END); anchor = DDF_Header(fh) */
    if (fh.size() < sector_size)
        throw s3::MetadataReadError("member " + name + " is smaller than one sector: no DDF anchor");
    std::vector<uint8_t> a;
    try {
        a = s3::strict_read(fh, fh.size() - sector_size, HEADER_SIZE);
    } catch (const s3::MetadataReadError &e) {
        /* anchor-loss scan (ddf.py): only an UNREADABLE anchor (a gap; not a short read, not a readable
         * anchor with a wrong signature) is scanned for a verified header copy; none: the anchor's error */
        if (std::string(e.what()).find(": short read (") != std::string::npos)
            throw;
        HeaderScan sc = scan_for_header(fh, sector_size);
        if (!sc.found)
            throw;
        a = sc.raw;
        pd->anchor_source = "scan:" + sc.type + "@" + std::to_string(sc.lba);
        pd->anchor_scan_reason = std::string("OSError: ") + e.what();
        pd->anchor_scan = sc;
    }
    pd->anchor = decode_header(a.data());
    if (pd->anchor.signature != DDF_HEADER_SIGNATURE)
        throw DdfError("Invalid DDF anchor header. Signature: " + s3::hex010(pd->anchor.signature) + ", expected " +
                       s3::hexx(DDF_HEADER_SIGNATURE));
    const Header &an = pd->anchor;

    /* header fallback (ddf.py DDFPhysicalDisk): the sections are read relative to the primary header; when
     * that copy or one of its sections does not read (a gap: Dissect's OSError) or carries a wrong
     * signature (DDFError "Invalid ... header"), the secondary header copy and its sections are read
     * instead (active_header / header_fallback_reason). Neither copy: the primary's own error, as
     * before. An unreadable secondary header is not needed when the primary read in full. Every
     * section offset comes from the ANCHOR's fields, relative to the header copy read (as Dissect). */
    const uint64_t primary_off = an.primary_header_lba * sector_size;
    const bool has_secondary = an.secondary_header_lba != 0xFFFFFFFFFFFFFFFFULL;
    const uint64_t secondary_off = has_secondary ? an.secondary_header_lba * sector_size : 0;
    auto read_copy = [&](uint64_t hdr) -> Header {
        Header h = decode_header(s3::strict_read(fh, hdr, HEADER_SIZE).data());
        pd->physical_disk_records.clear();
        pd->virtual_disk_records.clear();
        pd->configuration_records.clear();
        {   /* ControllerData */
            auto b = s3::strict_read(fh, hdr + uint64_t(an.controller_data_section) * sector_size, 512);
            check_signature(be32(b.data()), DDF_CONTROLLER_DATA_SIGNATURE, "Controller_Data");
            pd->controller_guid.assign((const char *)b.data() + 8, 24);
        }
        {   /* _read_physical_disk_records */
            uint64_t off = hdr + uint64_t(an.physical_disk_records_section) * sector_size;
            auto b = s3::strict_read(fh, off, SECTION_HEADER_SIZE);
            check_signature(be32(b.data()), DDF_PDR_SIGNATURE, "Physical_Disk_Records");
            uint16_t n = be16(b.data() + 8);
            if (n) {
                auto e = s3::strict_read(fh, off + SECTION_HEADER_SIZE, size_t(n) * ENTRY_SIZE);
                for (uint16_t i = 0; i < n; ++i) {
                    const uint8_t *p = e.data() + size_t(i) * ENTRY_SIZE;
                    PhysicalDiskRecord r;
                    r.guid.assign((const char *)p, 24);
                    r.reference = be32(p + 24);
                    r.type = be16(p + 28);
                    r.state = be16(p + 30);
                    r.size = be64(p + 32);
                    r.block_size = be16(p + 58);
                    pd->physical_disk_records.push_back(r);
                }
            }
        }
        {   /* _read_virtual_disk_records */
            uint64_t off = hdr + uint64_t(an.virtual_disk_records_section) * sector_size;
            auto b = s3::strict_read(fh, off, SECTION_HEADER_SIZE);
            check_signature(be32(b.data()), DDF_VD_RECORD_SIGNATURE, "Virtual_Disk_Records");
            uint16_t n = be16(b.data() + 8);
            if (n) {
                auto e = s3::strict_read(fh, off + SECTION_HEADER_SIZE, size_t(n) * ENTRY_SIZE);
                for (uint16_t i = 0; i < n; ++i) {
                    const uint8_t *p = e.data() + size_t(i) * ENTRY_SIZE;
                    VirtualDiskRecord r;
                    r.guid.assign((const char *)p, 24);
                    r.number = be16(p + 24);
                    r.type = be32(p + 28);
                    r.state = p[32];
                    r.init_state = p[33];
                    r.name = cstr(p + 48, 16);
                    /* name.decode("utf-8") if type & 0x02 else name.decode("ascii") (Dissect tests
                     * 0x02, not DDF_VDE_UNICODE_NAME = 0x04; kept). ascii refuses bytes >= 0x80. */
                    if (!(r.type & 0x02))
                        for (unsigned char c : r.name)
                            if (c >= 0x80)
                                throw DdfError("VD_Name of virtual disk record " + s3::hex(r.guid) +
                                               " is not ASCII ('ascii' codec can't decode byte)");
                    pd->virtual_disk_records.push_back(r);
                }
            }
        }
        {   /* _read_virtual_disk_configuration_records */
            if (an.configuration_record_length == 0)
                throw DdfError("Configuration_Record_Length is 0 (integer division or modulo by zero)");
            uint32_t count = an.configuration_records_section_length / an.configuration_record_length;
            uint64_t stride = uint64_t(an.configuration_record_length) * sector_size;
            uint32_t nent = an.max_primary_element_entries;
            uint64_t off = hdr + uint64_t(an.configuration_records_section) * sector_size;
            size_t rec_len = VDCR_SIZE + size_t(nent) * 4 + size_t(nent) * 8;
            for (uint32_t k = 0; k < count; ++k) {
                auto b = s3::strict_read(fh, off, rec_len);
                const uint8_t *p = b.data();
                if (be32(p) != DDF_VDCR_SIGNATURE) {
                    /* Dissect `continue`s WITHOUT advancing the offset, so every remaining iteration
                     * re-reads (and rejects) this same record: equivalent to stopping here. */
                    break;
                }
                ConfigurationRecord c;
                c.guid.assign((const char *)p + 8, 24);
                c.timestamp = be32(p + 32);
                c.sequence_number = be32(p + 36);
                c.primary_element_count = be16(p + 64);
                c.strip_size = p[66];
                c.primary_raid_level = p[67];
                c.raid_level_qualifier = p[68];
                c.secondary_element_count = p[69];
                c.secondary_element_seq = p[70];
                c.secondary_raid_level = p[71];
                c.block_count = be64(p + 72);
                c.size = be64(p + 80);
                c.block_size = be16(p + 88);
                c.rotate_parity_count = p[90];
                size_t take = std::min<size_t>(c.primary_element_count, nent);
                for (size_t i = 0; i < take; ++i)
                    c.physical_disk_sequence.push_back(be32(p + VDCR_SIZE + 4 * i));
                for (size_t i = 0; i < take; ++i)
                    c.starting_block.push_back(be64(p + VDCR_SIZE + 4 * size_t(nent) + 8 * i));
                pd->configuration_records.push_back(c);
                off += stride;
            }
        }
        {   /* PhysicalDiskData */
            auto b = s3::strict_read(fh, hdr + uint64_t(an.physical_disk_data_section) * sector_size, 512);
            check_signature(be32(b.data()), DDF_PDD_SIGNATURE, "Physical_Disk_Data");
            pd->guid.assign((const char *)b.data() + 8, 24);
            pd->reference = be32(b.data() + 32);
        }
        return h;
    };
    /* a fallback-able failure: a gap (not a short read: Dissect's EOFError propagates) or a section
     * signature mismatch (Dissect's DDFError from _read_section_header) */
    auto fallback_ok = [](const std::exception &e, bool is_read) {
        const std::string w = e.what();
        return is_read ? w.find(": short read (") == std::string::npos : w.rfind("Invalid ", 0) == 0;
    };
    std::exception_ptr primary_error;
    std::string primary_reason;
    try {
        pd->primary_header = read_copy(primary_off);
    } catch (const s3::MetadataReadError &e) {
        if (!has_secondary || !fallback_ok(e, true))
            throw;
        primary_error = std::current_exception();
        primary_reason = std::string("OSError: ") + e.what();
    } catch (const DdfError &e) {
        if (!has_secondary || !fallback_ok(e, false))
            throw;
        primary_error = std::current_exception();
        primary_reason = std::string("DDFError: ") + e.what();
    }
    if (primary_error) {
        try {
            pd->secondary_header = read_copy(secondary_off);
        } catch (const s3::MetadataReadError &) {
            std::rethrow_exception(primary_error); /* neither copy reads: the primary's own error */
        } catch (const DdfError &) {
            std::rethrow_exception(primary_error);
        }
        pd->has_secondary_header = true;
        pd->active_header = "secondary";
        pd->header_fallback_reason = primary_reason;
    } else if (has_secondary) {
        try {
            pd->secondary_header = decode_header(s3::strict_read(fh, secondary_off, HEADER_SIZE).data());
            pd->has_secondary_header = true;
        } catch (const s3::MetadataReadError &e) {
            if (!fallback_ok(e, true))
                throw;
            pd->has_secondary_header = false; /* the primary read in full: the secondary is not needed */
        }
    }

    const PhysicalDiskRecord *mine = nullptr;
    for (auto &r : pd->physical_disk_records)
        if (r.reference == pd->reference) {
            mine = &r;
            break;
        }
    if (!mine)
        throw DdfError("Physical disk does not have a physical disk record: " + s3::hex010(pd->reference));
    pd->type = mine->type;
    pd->state = mine->state;
    pd->block_size = mine->block_size != 0xFFFF ? mine->block_size : sector_size;
    pd->size = mine->size * pd->block_size;
    return pd;
}

static std::string rl(int prl, int rlq) { return "(" + std::to_string(prl) + ", " + std::to_string(rlq) + ")"; }

LayoutResult convert_raid_layout(int prl, int rlq, int srl, int pec, int sec) {
    LayoutResult r{Level::RAID0, s3::LAYOUT_NONE, pec};
    if (sec > 1) {
        if (prl != DDF_VDCR_RAID1 || (srl != DDF_VDCR_2STRIPED && srl != DDF_VDCR_2SPANNED))
            throw DdfLayoutError("Unsupported secondary RAID level: " + std::to_string(srl));
        if (r.num_disks == 2 && rlq == DDF_VDCR_RAID1_SIMPLE)
            r.layout = 0x102; /* 2 near copies, 1 far copy */
        else if (r.num_disks == 3 && rlq == DDF_VDCR_RAID1_MULTI)
            r.layout = 0x103; /* 3 near copies, 1 far copy */
        r.num_disks *= sec;
        r.level = Level::RAID10;
        return r;
    }
    switch (prl) {
    case DDF_VDCR_CONCAT:
        r.level = Level::LINEAR;
        break;
    case DDF_VDCR_RAID0:
        if (rlq != DDF_VDCR_RAID0_SIMPLE)
            throw DdfLayoutError("Unsupported DDF RAID0 layout: " + rl(prl, rlq));
        r.level = Level::RAID0;
        break;
    case DDF_VDCR_RAID1:
        if (!((rlq == DDF_VDCR_RAID1_SIMPLE && r.num_disks == 2) || (rlq == DDF_VDCR_RAID1_MULTI && r.num_disks == 3)))
            throw DdfLayoutError("Unsupported DDF RAID1 layout: " + rl(prl, rlq));
        r.level = Level::RAID1;
        break;
    case DDF_VDCR_RAID1E:
        if (rlq == DDF_VDCR_RAID1E_ADJACENT)
            r.layout = 0x102;
        else if (rlq == DDF_VDCR_RAID1E_OFFSET)
            r.layout = 0x201;
        else
            throw DdfLayoutError("Unsupported DDF RAID1E layout: " + rl(prl, rlq));
        r.level = Level::RAID10;
        break;
    case DDF_VDCR_RAID4:
        if (rlq != DDF_VDCR_RAID4_N)
            throw DdfLayoutError("Unsupported DDF RAID4 layout: " + rl(prl, rlq));
        r.level = Level::RAID4;
        break;
    case DDF_VDCR_RAID5:
        if (rlq == DDF_VDCR_RAID5_N_RESTART)
            r.layout = int(Layout::LEFT_ASYMMETRIC);
        else if (rlq == DDF_VDCR_RAID5_0_RESTART)
            r.layout = int(Layout::RIGHT_ASYMMETRIC);
        else if (rlq == DDF_VDCR_RAID5_N_CONTINUE)
            r.layout = int(Layout::LEFT_SYMMETRIC);
        else
            throw DdfLayoutError("Unsupported DDF RAID5 layout: " + rl(prl, rlq));
        r.level = Level::RAID5;
        break;
    case DDF_VDCR_RAID6:
        if (rlq == DDF_VDCR_RAID5_N_RESTART)
            r.layout = int(Layout::ROTATING_N_RESTART);
        else if (rlq == DDF_VDCR_RAID6_0_RESTART)
            r.layout = int(Layout::ROTATING_ZERO_RESTART);
        else if (rlq == DDF_VDCR_RAID5_N_CONTINUE)
            r.layout = int(Layout::ROTATING_N_CONTINUE);
        else
            throw DdfLayoutError("Unsupported DDF RAID6 layout: " + rl(prl, rlq));
        r.level = Level::RAID6;
        break;
    default:
        throw DdfLayoutError("Unsupported DDF RAID layout: " + rl(prl, rlq));
    }
    return r;
}

namespace {

/* Python dict semantics for the few maps DDFConfiguration builds: insertion order of the first
 * appearance of a key, value replaced by later assignments. */
template <class K, class V> struct OrderedMap {
    std::vector<std::pair<K, V>> items;
    V *find(const K &k) {
        for (auto &kv : items)
            if (kv.first == k)
                return &kv.second;
        return nullptr;
    }
    V &set(const K &k, V v) {
        if (V *p = find(k))
            return *p = std::move(v);
        items.emplace_back(k, std::move(v));
        return items.back().second;
    }
    V &setdefault(const K &k) {
        if (V *p = find(k))
            return *p;
        items.emplace_back(k, V());
        return items.back().second;
    }
};

struct DiskEntry {
    uint64_t starting_block;
    std::shared_ptr<PhysicalDisk> pd;
};

Configuration build_configuration(const std::string &anchor_guid, std::vector<std::shared_ptr<PhysicalDisk>> pds) {
    Configuration cfg;
    cfg.anchor_guid = anchor_guid;
    cfg.physical_disks = pds;

    OrderedMap<uint32_t, std::shared_ptr<PhysicalDisk>> pd_map;
    OrderedMap<std::string, VirtualDiskRecord> vde_map;
    OrderedMap<std::string, ConfigurationRecord> vdcr_map;
    OrderedMap<std::pair<std::string, int>, ConfigurationRecord> vdcr_uniq;
    for (auto &pd : pds) {
        pd_map.set(pd->reference, pd);
        for (auto &v : pd->virtual_disk_records)
            vde_map.set(v.guid, v);
        for (auto &c : pd->configuration_records)
            vdcr_map.set(c.guid, c);
        for (auto &c : pd->configuration_records)
            vdcr_uniq.set({c.guid, c.secondary_element_seq}, c);
    }

    OrderedMap<std::string, OrderedMap<int, DiskEntry>> vd_map;
    for (auto &kv : vdcr_uniq.items) {
        const ConfigurationRecord &c = kv.second;
        auto &vd_pd_map = vd_map.setdefault(c.guid);
        int count = c.primary_element_count;
        int sec = c.secondary_element_count == 1 ? 0 : c.secondary_element_seq;
        int i = 0;
        size_t n = std::min(c.starting_block.size(), c.physical_disk_sequence.size());
        for (size_t k = 0; k < n; ++k) {
            uint32_t pds_ref = c.physical_disk_sequence[k];
            if (auto *m = pd_map.find(pds_ref))
                vd_pd_map.set(sec * count + i, DiskEntry{c.starting_block[k], *m});
            if (pds_ref != 0xFFFFFFFF)
                ++i;
        }
    }

    for (auto &kv : vd_map.items) {
        const std::string &guid = kv.first;
        const ConfigurationRecord *c = vdcr_map.find(guid);
        const VirtualDiskRecord *v = vde_map.find(guid);
        if (!v)
            throw DdfError("no virtual disk record for configuration record VD_GUID " + s3::hex(guid) +
                           " (KeyError in DDFConfiguration)");
        VirtualDiskInfo info;
        info.vdcr = *c;
        info.vdr = *v;
        uint32_t block_size = c->block_size;
        if (block_size == 0xFFFF) {
            /* next(iter(disks.values()))[1].block_size: the FIRST-inserted member's */
            if (kv.second.items.empty())
                throw DdfError("virtual disk " + s3::hex(guid) +
                               ": Block_Size 0xFFFF and no member present to take it from (StopIteration)");
            block_size = kv.second.items.front().second.pd->block_size;
        }
        LayoutResult lr = convert_raid_layout(c->primary_raid_level, c->raid_level_qualifier,
                                              c->secondary_raid_level, c->primary_element_count,
                                              c->secondary_element_count);
        VirtualDisk &vd = info.vd;
        vd.name = v->name;
        vd.uuid = s3::hex(v->guid);
        vd.size = c->size * block_size;
        vd.level = lr.level;
        vd.layout = lr.layout;
        vd.stripe_size = (uint64_t(1) << c->strip_size) * block_size;
        vd.num_disks = lr.num_disks;
        for (auto &de : kv.second.items) {
            DiskSlot slot;
            /* Dissect: disk_map[role] = (starting_block, pd) and the stream reads
             * pd.fh at pd.offset (0) + starting_block + off -- the raw Starting_Block used as a
             * BYTE offset. Kept for the twin (mdadm writes 0). */
            slot.offset = de.second.starting_block;
            slot.dev = de.second.pd->src;
            slot.size = de.second.pd->size;
            slot.name = de.second.pd->name;
            vd.disk_map[de.first] = slot;
        }
        vd.extra["ddf_primary_raid_level"] = std::to_string(c->primary_raid_level);
        vd.extra["ddf_raid_level_qualifier"] = std::to_string(c->raid_level_qualifier);
        vd.extra["ddf_secondary_element_count"] = std::to_string(c->secondary_element_count);
        vd.extra["ddf_vd_state"] = std::to_string(v->state);
        cfg.virtual_disks.push_back(std::move(info));
    }
    return cfg;
}

} // namespace

std::vector<Configuration> parse(const std::vector<SourcePtr> &sources, const std::vector<std::string> &names,
                                 uint32_t sector_size) {
    OrderedMap<std::string, std::vector<std::shared_ptr<PhysicalDisk>>> config_map;
    for (size_t i = 0; i < sources.size(); ++i) {
        auto pd = read_physical_disk(sources[i], i < names.size() ? names[i] : sources[i]->describe(), sector_size);
        config_map.setdefault(pd->anchor.guid).push_back(pd);
    }
    std::vector<Configuration> out;
    for (auto &kv : config_map.items)
        out.push_back(build_configuration(kv.first, kv.second));
    return out;
}

std::string configuration_id(const PhysicalDisk &pd) { return "ddf:" + s3::hex(pd.anchor.guid); }

/* the role of a PD_Reference in the configuration records (first VD that lists it), or -1 */
static int64_t role_of(const std::vector<std::shared_ptr<PhysicalDisk>> &pds, uint32_t ref) {
    for (auto &pd : pds)
        for (auto &c : pd->configuration_records) {
            int i = 0;
            const int sec = c.secondary_element_count == 1 ? 0 : c.secondary_element_seq;
            for (uint32_t r : c.physical_disk_sequence) {
                if (r == ref)
                    return int64_t(sec) * c.primary_element_count + i;
                if (r != 0xFFFFFFFF)
                    ++i;
            }
        }
    return -1;
}

std::vector<Configuration> parse_selected(const std::vector<SourcePtr> &sources, const std::vector<std::string> &names,
                                          const Request &req, mix::Info &info, uint32_t sector_size) {
    std::vector<std::shared_ptr<PhysicalDisk>> all;
    std::exception_ptr first_error;
    for (size_t i = 0; i < sources.size(); ++i) {
        /* DDF(..., tolerate_unlabeled=True), as the evaluation harness calls it: an input without a DDF
         * anchor (DDFError, or a short read: EOFError) is unlabeled, not an error; so is a
         * gap in the metadata (OSError), excluded member_metadata_unreadable. At least one input must
         * be a DDF member. */
        std::shared_ptr<PhysicalDisk> pd;
        try {
            pd = read_physical_disk(sources[i], i < names.size() ? names[i] : sources[i]->describe(), sector_size);
        } catch (const DdfError &) {
            info.member(int(i));
            if (!first_error)
                first_error = std::current_exception();
            continue;
        } catch (const s3::MetadataReadError &e) {
            /* a gap in the anchor, or in both header copies (Dissect's OSError), makes the
             * input an ABSENT member, excluded member_metadata_unreadable (before: an error) */
            if (std::string(e.what()).find(": short read (") == std::string::npos)
                info.metadata_unreadable.insert(int(i));
            info.member(int(i));
            if (!first_error)
                first_error = std::current_exception();
            continue;
        }
        pd->input = int(i);
        all.push_back(pd);
        mix::Member &m = info.member(int(i));
        m.configuration_id = configuration_id(*pd);
        m.member_id = s3::hex(pd->guid);
        /* ddf.py: the active header's Sequence_Number (the primary's unless it fell back) */
        m.generation = pd->active_header == "secondary" ? pd->secondary_header.sequence_number
                                                        : pd->primary_header.sequence_number;
    }
    if (all.empty()) /* no DDF member at all: the first input's own error */
        std::rethrow_exception(first_error);
    /* the slot of each input: its PD_Reference's role, within its own configuration */
    OrderedMap<std::string, std::vector<std::shared_ptr<PhysicalDisk>>> by_cfg;
    for (auto &pd : all)
        by_cfg.setdefault(pd->anchor.guid).push_back(pd);
    for (auto &kv : by_cfg.items)
        for (auto &pd : kv.second) {
            const int64_t r = role_of(kv.second, pd->reference);
            if (r >= 0)
                info.member(pd->input).slot = r;
        }
    const auto sel =
        mix::select_configuration(info, req, true, "no_configuration(no input carries parseable metadata)");
    std::vector<Configuration> out;
    for (auto &kv : by_cfg.items) {
        if (!sel || "ddf:" + s3::hex(kv.first) != *sel)
            continue;
        /* duplicate slot (ddf.py): a PD_Reference carried by two inputs claims its slot twice; the
         * lowest such slot is reported, with the first two claimants */
        std::map<uint32_t, std::vector<int>> claims;
        for (auto &pd : kv.second)
            claims[pd->reference].push_back(pd->input);
        std::vector<std::tuple<int64_t, int, int>> conflicts;
        for (auto &c : claims)
            if (c.second.size() > 1) {
                const int64_t r = role_of(kv.second, c.first);
                if (r >= 0)
                    conflicts.emplace_back(r, c.second[0], c.second[1]);
            }
        if (!conflicts.empty()) {
            const auto m = *std::min_element(conflicts.begin(), conflicts.end());
            mix::refuse(info, "slot_claimed_twice(slot " + std::to_string(std::get<0>(m)) + ": inputs " +
                                  std::to_string(std::get<1>(m)) + ", " + std::to_string(std::get<2>(m)) + ")");
        }
        out.push_back(build_configuration(kv.first, kv.second));
    }
    return out;
}

} // namespace ddf

/* ------------------------------------------------------------------ entry points */

namespace {

std::vector<SourcePtr> open_evidence(const Request &req) {
    std::vector<std::string> maps = req.mapfiles;
    if (maps.empty())
        maps.assign(req.images.size(), "-");
    auto members = open_members(req.images, maps);
    return std::vector<SourcePtr>(members.begin(), members.end());
}

std::string vd_line(const VirtualDisk &vd) {
    return vd.name + " level=" + std::to_string(int(vd.level)) + " roles=" + s3::py_list(s3::roles(vd)) + "/" +
           std::to_string(vd.num_disks);
}

} // namespace

FileResult ddf_read_file(const Request &req) {
    auto srcs = open_evidence(req);
    mix::Info info;
    auto cfgs = ddf::parse_selected(srcs, req.images, req, info);
    const ddf::VirtualDiskInfo *pick = nullptr;
    for (auto &c : cfgs) {
        for (auto &v : c.virtual_disks)
            if (v.vd.level == Level::RAID4 || v.vd.level == Level::RAID5 || v.vd.level == Level::RAID6) {
                pick = &v;
                break;
            }
        if (pick)
            break;
    }
    if (!pick) /* Python: [...][0] on an empty list */
        throw std::runtime_error("ddf: no virtual disk with level 4/5/6 in the DDF metadata (IndexError: list index out of range)");
    VirtualDisk vd = s3::stream_vd(pick->vd);
    vd.past_limit = req.past_limit;
    /* StrictPartialView(stream, md_array_size(vd)): the ext4 metadata view is bounded by the
     * array size computed from the members' data areas, not by vd.size. Python's read_partial
     * does not bound-check; our streams do, so the stream gets the view's size (as md.cpp). */
    uint64_t asize = raid456_array_size(vd);
    vd.size = asize;
    SourcePtr stream = open_stream(vd);
    SourcePtr view = std::make_shared<s3::WindowSource>(stream, 0, asize, "ddf:" + vd.name);
    FileResult r;
    read_file_runs(view, req.target_path, req.read_window, r);
    r.reader_module = "tsk/raid/ddf.cpp";
    Json g = Json::object();
    g["name"] = vd.name;
    g["uuid"] = vd.uuid;
    g["level"] = int(vd.level);
    g["layout"] = pick->vd.layout == s3::LAYOUT_NONE ? Json() : Json(pick->vd.layout);
    g["stripe_size"] = vd.stripe_size;
    g["num_disks"] = vd.num_disks;
    g["vd_size"] = pick->vd.size;
    g["md_array_size"] = asize;
    Json pr = Json::array();
    for (auto &kv : vd.disk_map)
        pr.push_back(kv.first);
    g["present_roles"] = pr;
    r.stats["ddf_virtual_disk"] = g;
    info.write(r.stats);
    return r;
}

VolumeHandle ddf_open_volume(const Request &req) {
    auto srcs = open_evidence(req);
    Json probe = Json::array();
    mix::Info info;
    auto cfgs = ddf::parse_selected(srcs, req.images, req, info);
    /* anchor-loss scan: the harness's probe line (json.dumps(..., sort_keys=True)); none when no anchor was scanned */
    std::vector<std::pair<int, Json>> scanned;
    for (auto &c : cfgs)
        for (auto &pd : c.physical_disks)
            if (pd->anchor_source != "anchor") {
                Json d = Json::object();
                d["anchor_source"] = pd->anchor_source;
                d["lba"] = pd->anchor_scan.lba;
                d["partner"] = pd->anchor_scan.partner;
                d["scanned_bytes"] = pd->anchor_scan.scanned_bytes;
                d["type"] = pd->anchor_scan.type;
                d["unreadable_sectors"] = pd->anchor_scan.unreadable_sectors;
                scanned.emplace_back(pd->input, d);
            }
    if (!scanned.empty()) {
        std::sort(scanned.begin(), scanned.end(),
                  [](const std::pair<int, Json> &a, const std::pair<int, Json> &b) { return std::to_string(a.first) < std::to_string(b.first); });
        Json all = Json::object();
        for (auto &kv : scanned)
            all[std::to_string(kv.first)] = kv.second;
        probe.push_back("ddf: anchor unreadable, verified header copy scanned: " + all.dump());
    }
    std::vector<const ddf::VirtualDiskInfo *> vds;
    for (auto &c : cfgs)
        for (auto &v : c.virtual_disks)
            vds.push_back(&v);
    std::string line = "ddf: " + std::to_string(vds.size()) + " virtual disk(s): ";
    for (size_t i = 0; i < vds.size(); ++i)
        line += (i ? ", " : "") + vd_line(vds[i]->vd);
    probe.push_back(line);
    if (vds.size() != 1)
        throw std::runtime_error("ddf: expected exactly one virtual disk, found " + std::to_string(vds.size()));
    VirtualDisk vd = s3::stream_vd(vds[0]->vd);
    vd.past_limit = req.past_limit;
    VolumeHandle h;
    h.volume = open_stream(vd);
    h.meta["format"] = "ddf";
    s3::stream_meta(h.volume, h.meta);
    Json layers = Json::array();
    layers.push_back(s3::vd_state(vds[0]->vd, "flat"));
    h.meta["layers"] = layers;
    h.meta["probe_log"] = probe;
    info.write(h.meta);
    return h;
}

} // namespace tsk_raid
