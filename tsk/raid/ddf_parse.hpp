/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * SNIA DDF metadata parser: a port of dissect.volume's ddf/ddf.py + ddf/c_ddf.py (dissect.volume
 * main, md5 3c00981396df...). Additive header: exposes the parsed records so
 * test/raid/test_ddf.cpp can check them.
 *
 * What is read, in Dissect's order, all of it strictly (s3::strict_read: a Gap anywhere in a
 * metadata read fails the member, never zero-filled):
 *   anchor header       the last sector of the member (size - 512)
 *   primary header      Primary_Header_LBA (and the secondary header when its LBA is not ~0;
 *                       parsed, never used for anything else, as in Dissect)
 *   controller data, physical disk records, virtual disk records, configuration records,
 *   physical disk data  at <primary header> + <anchor section> * 512
 * All structures are big-endian (cstruct(endian=">")).
 */
#ifndef TSK_RAID_DDF_PARSE_HPP
#define TSK_RAID_DDF_PARSE_HPP

#include "backend.hpp"
#include "mix_identity.hpp"
#include "raidstreams.hpp"

#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace tsk_raid {
namespace ddf {

constexpr uint32_t DDF_HEADER_SIGNATURE = 0xDE11DE11;
constexpr uint32_t DDF_CONTROLLER_DATA_SIGNATURE = 0xAD111111;
constexpr uint32_t DDF_PDR_SIGNATURE = 0x22222222;
constexpr uint32_t DDF_VD_RECORD_SIGNATURE = 0xDDDDDDDD;
constexpr uint32_t DDF_VDCR_SIGNATURE = 0xEEEEEEEE;
constexpr uint32_t DDF_PDD_SIGNATURE = 0x33333333;

/* Primary RAID Level / RAID Level Qualifier / Secondary RAID Level (c_ddf.py) */
enum : int {
    DDF_VDCR_RAID0 = 0x00, DDF_VDCR_RAID1 = 0x01, DDF_VDCR_RAID3 = 0x03, DDF_VDCR_RAID4 = 0x04,
    DDF_VDCR_RAID5 = 0x05, DDF_VDCR_RAID6 = 0x06, DDF_VDCR_RAID1E = 0x11, DDF_VDCR_SINGLE = 0x0F,
    DDF_VDCR_CONCAT = 0x1F, DDF_VDCR_RAID5E = 0x15, DDF_VDCR_RAID5EE = 0x25,
};
enum : int {
    DDF_VDCR_RAID0_SIMPLE = 0x00, DDF_VDCR_RAID1_SIMPLE = 0x00, DDF_VDCR_RAID1_MULTI = 0x01,
    DDF_VDCR_RAID4_N = 0x01, DDF_VDCR_RAID5_0_RESTART = 0x00, DDF_VDCR_RAID6_0_RESTART = 0x01,
    DDF_VDCR_RAID5_N_RESTART = 0x02, DDF_VDCR_RAID5_N_CONTINUE = 0x03,
    DDF_VDCR_RAID1E_ADJACENT = 0x00, DDF_VDCR_RAID1E_OFFSET = 0x01,
};
enum : int { DDF_VDCR_2STRIPED = 0x00, DDF_VDCR_2MIRRORED = 0x01, DDF_VDCR_2CONCAT = 0x02, DDF_VDCR_2SPANNED = 0x03 };

/* dissect.volume.exceptions.DDFError */
class DdfError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};
/* Python ValueError raised by _convert_raid_layout (same wording) */
class DdfLayoutError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

struct Header { /* DDF_Header (512 bytes) */
    uint32_t signature = 0, crc = 0;
    std::string guid; /* DDF_Header_GUID, 24 raw bytes */
    uint32_t sequence_number = 0, timestamp = 0;
    uint8_t open_flag = 0, foreign_flag = 0, header_type = 0;
    uint64_t primary_header_lba = 0, secondary_header_lba = 0;
    uint16_t max_pd_entries = 0, max_vd_entries = 0, max_partitions = 0;
    uint16_t configuration_record_length = 0, max_primary_element_entries = 0;
    uint32_t controller_data_section = 0, controller_data_section_length = 0;
    uint32_t physical_disk_records_section = 0, physical_disk_records_section_length = 0;
    uint32_t virtual_disk_records_section = 0, virtual_disk_records_section_length = 0;
    uint32_t configuration_records_section = 0, configuration_records_section_length = 0;
    uint32_t physical_disk_data_section = 0, physical_disk_data_section_length = 0;
};
Header decode_header(const uint8_t *p);

struct PhysicalDiskRecord { /* Physical_Disk_Entry (64 bytes) */
    std::string guid;
    uint32_t reference = 0;
    uint16_t type = 0, state = 0;
    uint64_t size = 0; /* Configured_Size, blocks */
    uint16_t block_size = 0;
};

struct VirtualDiskRecord { /* Virtual_Disk_Entry (64 bytes) */
    std::string guid;
    uint16_t number = 0;
    uint32_t type = 0;
    uint8_t state = 0, init_state = 0;
    std::string name;
};

struct ConfigurationRecord { /* VD_Configuration_Record (512 bytes) + the two variable arrays */
    std::string guid;
    uint32_t timestamp = 0, sequence_number = 0;
    uint16_t primary_element_count = 0;
    uint8_t strip_size = 0, primary_raid_level = 0, raid_level_qualifier = 0;
    uint8_t secondary_element_count = 0, secondary_element_seq = 0, secondary_raid_level = 0;
    uint64_t block_count = 0, size = 0; /* VD_Size, blocks */
    uint16_t block_size = 0;
    uint8_t rotate_parity_count = 0;
    std::vector<uint32_t> physical_disk_sequence; /* [:primary_element_count] */
    std::vector<uint64_t> starting_block;         /* [:primary_element_count] */
};

/* anchor-loss scan: the result of scan_for_header (below) */
struct HeaderScan {
    bool found = false;
    std::vector<uint8_t> raw; /* the 512 bytes of the verified copy */
    uint64_t lba = 0;
    std::string type, partner; /* "primary"|"secondary"; "agrees"|"unreadable"|"not_a_header_copy"|"none" */
    uint64_t unreadable_sectors = 0, scanned_bytes = 0;
};

struct PhysicalDisk { /* DDFPhysicalDisk */
    SourcePtr src;
    std::string name; /* image path, for reasons and meta */
    Header anchor, primary_header, secondary_header;
    bool has_secondary_header = false;
    /* header fallback: the header copy the sections were read from ("primary" | "secondary") and, for
     * "secondary", why the primary copy was not used */
    std::string active_header = "primary";
    std::string header_fallback_reason;
    /* anchor-loss scan (ddf.py DDFPhysicalDisk.anchor_source): "anchor" (the last sector, as always) or
     * "scan:<primary|secondary>@<lba>" (the anchor sector could not be READ; a verified header copy found
     * by scan_for_header stands in for it); the anchor's own read error then, and the partner verdict */
    std::string anchor_source = "anchor";
    std::string anchor_scan_reason;
    HeaderScan anchor_scan; /* found = false unless anchor_source is "scan:..." */
    std::string controller_guid;
    std::vector<PhysicalDiskRecord> physical_disk_records;
    std::vector<VirtualDiskRecord> virtual_disk_records;
    std::vector<ConfigurationRecord> configuration_records;
    std::string guid;       /* Physical_Disk_Data.PD_GUID */
    uint32_t reference = 0; /* Physical_Disk_Data.PD_Reference */
    uint16_t type = 0, state = 0;
    uint32_t block_size = 0; /* my PDR's Block_Size, or the sector size when it is 0xFFFF */
    uint64_t size = 0;       /* my PDR's Configured_Size * block_size (PhysicalDisk(fh, 0, size)) */
    int input = -1;          /* member-set identity: position in the caller's member list */
};

/* anchor-loss scan (ddf.py): how far back from the end the anchor-loss scan looks (DDF_ANCHOR_SCAN_LIMIT) */
constexpr uint64_t DDF_ANCHOR_SCAN_LIMIT = 512ull * 1024 * 1024;
/* the DDF header CRC (ddf.py ddf_header_crc): CRC-32 (reflected 0xEDB88320) over the 512-byte header with
 * its CRC field set to 0xFFFFFFFF, register starting at 0, no final inversion (mdadm's calc_crc) */
uint32_t header_crc(const uint8_t *p);
/* ddf.py scan_for_header: the sectors before the anchor, backwards, at most `limit` bytes (unreadable
 * sectors skipped); the first that verifies as a header copy (signature, CRC, primary/secondary type, its
 * own LBA field naming it) is taken; its partner copy, read at the LBA it names, must agree on every byte
 * but CRC and Header_Type when it verifies -- else found = false (the copies disagree). */
HeaderScan scan_for_header(Source &fh, uint32_t sector_size = 512, uint64_t limit = DDF_ANCHOR_SCAN_LIMIT);

/* Parse one member (DDFPhysicalDisk.__init__). Throws DdfError / s3::MetadataReadError. */
std::shared_ptr<PhysicalDisk> read_physical_disk(SourcePtr src, const std::string &name, uint32_t sector_size = 512);

struct LayoutResult {
    Level level;
    int layout; /* s3::LAYOUT_NONE for Dissect's None */
    int num_disks;
};
/* _convert_raid_layout(prl, rlq, srl, pec, sec); throws DdfLayoutError with Dissect's wording */
LayoutResult convert_raid_layout(int prl, int rlq, int srl, int pec, int sec);

struct VirtualDiskInfo { /* DDFVirtualDisk */
    VirtualDisk vd;
    ConfigurationRecord vdcr;
    VirtualDiskRecord vdr;
};

struct Configuration { /* DDFConfiguration */
    std::string anchor_guid;
    std::vector<std::shared_ptr<PhysicalDisk>> physical_disks;
    std::vector<VirtualDiskInfo> virtual_disks;
};

/* DDF(fhs): group the members by anchor GUID (first-seen order) and build each configuration's
 * virtual disks. sources[i] is opened as names[i]. */
std::vector<Configuration> parse(const std::vector<SourcePtr> &sources, const std::vector<std::string> &names,
                                 uint32_t sector_size = 512);

/* member-set identity: parse every member, give each the configuration ID
 * ddf:<anchor header GUID hex>, select one configuration (the only one, or the caller's
 * --opt configuration=), and build only that one; the other configurations' members are
 * excluded. Two members of the selected configuration with the same PD_Reference claim one slot:
 * a member-set refusal (mix::MemberSetError). */
std::vector<Configuration> parse_selected(const std::vector<SourcePtr> &sources, const std::vector<std::string> &names,
                                          const Request &req, mix::Info &info, uint32_t sector_size = 512);

} // namespace ddf
} // namespace tsk_raid

#endif
