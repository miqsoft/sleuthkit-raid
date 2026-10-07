/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * Intel Matrix Storage Manager (IMSM / Intel RST) firmware-RAID metadata: the C++ port of
 * dissect.volume's imsm/c_imsm.py + imsm/imsm.py (the extension's minimal IMSM metadata
 * reader), itself following mdadm super-intel.c (load_imsm_mpb, __gen_imsm_checksum,
 * imsm_read_serial, get_imsm_dev, get_imsm_map, ord_to_idx, imsm_level_to_layout).
 *
 * What the metadata holds, and what it does not: every member carries the same Metadata
 * Parameter Block (MPB) near its end -- the anchor sector at size - 2*512 and, when the MPB is
 * longer than one sector, the rest in the sectors immediately BEFORE the anchor. The MPB holds a
 * disk table (one record per member: drive serial, size, SCSI id, status) and, per volume, a map
 * with the geometry and disk_ord_tbl (for each RAID slot, the index of its disk-table record).
 * The MPB does NOT say which record is THIS member, and its bytes are identical on every member,
 * so an image alone cannot be placed. A member is placed only from an identity the caller
 * supplies: a drive serial (normalised as imsm_read_serial) or an asserted slot. With neither,
 * assembly throws ImsmError rather than guess an order.
 *
 * Not a frozen header; used by imsm.cpp and test/raid/test_imsm.cpp.
 */
#ifndef TSK_RAID_IMSM_MPB_HPP
#define TSK_RAID_IMSM_MPB_HPP

#include "imsm_infer.hpp"
#include "partial.hpp"
#include "raidstreams.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace tsk_raid {
namespace imsm {

constexpr uint64_t SECTOR_SIZE = 512;
constexpr size_t DISK_TABLE_OFFSET = 0xD8;
constexpr size_t DISK_RECORD_SIZE = 0x30;
constexpr size_t DEV_HEADER_SIZE = 0x50;
constexpr size_t VOL_HEADER_SIZE = 0x20;
constexpr size_t MAP_HEADER_SIZE = 0x30;
constexpr size_t MAX_RAID_SERIAL_LEN = 16;
constexpr uint32_t IMSM_ORD_REBUILD = 1u << 24;
extern const char MPB_SIGNATURE[]; /* "Intel Raid ISM Cfg Sig. " (24 bytes) */

/* IMSM raid_level values (imsm_map.raid_level) */
constexpr int IMSM_T_RAID0 = 0;
constexpr int IMSM_T_RAID1 = 1;
constexpr int IMSM_T_RAID5 = 5;

/* dissect.volume.exceptions.IMSMError. what() is the message alone (no type name); pytype() is
 * the Python exception type the Dissect module raises at that point ("IMSMError", or, where the
 * Python fails in the struct parser / argument check, "EOFError" / "ValueError" / "IndexError"),
 * so the caller can word it as the evaluation harness's IMSM reader does: f"{type(e).__name__}: {e}". */
class ImsmError : public std::runtime_error {
  public:
    explicit ImsmError(const std::string &msg, const char *pytype = "IMSMError")
        : std::runtime_error(msg), m_pytype(pytype) {}
    const char *pytype() const { return m_pytype; }

  private:
    const char *m_pytype;
};

struct Disk {                 /* struct imsm_disk (0x30 bytes) */
    std::string serial_raw;   /* 16 bytes as stored */
    uint32_t total_blocks_lo = 0, scsi_id = 0, status = 0, owner_cfg_num = 0, total_blocks_hi = 0;
};

struct Map {                  /* struct imsm_map (0x30 bytes) + disk_ord_tbl */
    uint32_t pba_of_lba0_lo = 0, blocks_per_member_lo = 0, num_data_stripes_lo = 0;
    uint16_t blocks_per_strip = 0;
    uint8_t map_state = 0, raid_level = 0, num_members = 0, num_domains = 0, failed_disk_num = 0, ddf = 0;
    uint32_t pba_of_lba0_hi = 0, blocks_per_member_hi = 0, num_data_stripes_hi = 0;
    std::vector<uint32_t> ords;
    uint64_t pba_of_lba0() const { return (uint64_t(pba_of_lba0_hi) << 32) | pba_of_lba0_lo; }
    uint64_t blocks_per_member() const { return (uint64_t(blocks_per_member_hi) << 32) | blocks_per_member_lo; }
    uint64_t num_data_stripes() const { return (uint64_t(num_data_stripes_hi) << 32) | num_data_stripes_lo; }
};

struct Vol {                  /* struct imsm_vol (0x20 bytes) */
    uint32_t curr_migr_unit_lo = 0, checkpoint_id = 0;
    uint8_t migr_state = 0, migr_type = 0, dirty = 0, fs_state = 0;
    uint16_t verify_errors = 0, bad_blocks = 0;
    uint32_t curr_migr_unit_hi = 0;
};

struct Dev {                  /* struct imsm_dev (0x50 bytes) + imsm_vol + map[1 + (migr_state != 0)] */
    std::string volume_raw;   /* 16 bytes as stored */
    uint32_t size_low = 0, size_high = 0, status = 0, reserved_blocks = 0;
    Vol vol;
    std::vector<Map> maps;
    uint64_t size_sectors() const { return (uint64_t(size_high) << 32) | size_low; }
};

/* A parsed Metadata Parameter Block (class MPB). */
struct MPB {
    std::vector<uint8_t> buf;
    std::string signature;    /* sig, trailing NULs stripped */
    std::string version;      /* signature after MPB_SIGNATURE, decoded errors="replace" */
    uint32_t check_sum = 0, mpb_size = 0, family_num = 0, generation_num = 0, attributes = 0;
    uint8_t num_disks = 0, num_raid_devs = 0;
    uint32_t orig_family_num = 0;
    bool check_sum_ok = false;
    std::vector<Disk> disks;
    std::vector<Dev> devs;

    /* the disk-table serials, each cut at its first NUL (_record_serial) */
    std::vector<std::string> disk_serials() const;
};

/* normalize_serial: bytes <= 0x20 dropped, ':' -> ';', rightmost 16 kept (imsm_read_serial). */
std::string normalize_serial(const std::string &serial);
/* __gen_imsm_checksum: 32-bit sum of every LE u32 of the MPB (mpb_size from 0x24), minus check_sum. */
uint32_t mpb_checksum(const std::vector<uint8_t> &buf);
/* read_mpb: the complete MPB of a member (anchor sector first, extension appended). Reads go
 * through read_partial and are strict: an unreadable byte inside the MPB is an ImsmError. */
std::vector<uint8_t> read_mpb(Source &member, uint64_t sector_size = SECTOR_SIZE);
/* MPB(buf) */
MPB parse_mpb(std::vector<uint8_t> buf);

/* One member image (IMSMPhysicalDisk). serial/slot are the caller-supplied identity. */
struct PhysicalDisk {
    SourcePtr src;            /* the whole member image */
    std::string name;         /* image path, as given */
    MPB mpb;
    bool has_serial = false;
    std::string serial;       /* normalised */
    bool has_slot = false;
    int slot = -1;
    /* slot inference: where `slot` came from: "" (none), "caller" or "reader_inferred" */
    std::string slot_source;
    uint64_t size = 0;        /* whole member size (Dissect: PhysicalDisk(fh, 0, size)) */
    uint64_t sector_size = SECTOR_SIZE;
    std::string identity() const;
};

/* Reads the MPB, refuses on a checksum mismatch, normalises the serial. */
PhysicalDisk make_physical_disk(SourcePtr src, const std::string &name, const std::string *serial,
                                const int *slot, uint64_t sector_size = SECTOR_SIZE);

/* IMSMVirtualDisk: the VirtualDisk (raidstreams.hpp) plus the IMSM facts. */
struct ImsmVirtualDisk {
    VirtualDisk vd;
    size_t dev_idx = 0;
    std::map<int, size_t> member_of_slot; /* slot -> index into the configuration's members */
    std::map<int, uint64_t> data_start;   /* slot -> data start in bytes */
    std::vector<uint32_t> disk_ord_tbl;
    int map_state = 0, failed_disk_num = 0, blocks_per_strip = 0;
    uint64_t num_data_stripes = 0, blocks_per_member = 0;
    std::vector<std::string> slot_serials;
    std::vector<bool> slot_rebuilding;
    std::vector<int> missing_slots() const;
};

/* IMSMConfiguration: the members of one family (container). */
struct Configuration {
    MPB mpb;                              /* the newest generation's MPB */
    std::vector<uint32_t> generations;    /* sorted, distinct */
    bool mpb_identical = false;
    std::vector<size_t> members;          /* indices into the IMSM's physical disks */
    std::vector<ImsmVirtualDisk> virtual_disks;
    /* slot inference: the inference record when infer ran (Dissect slot_inference), else none */
    bool has_inference = false;
    infer::Record slot_inference;
    std::map<size_t, int> inferred_slot;  /* member index -> reader-inferred slot (accepted only) */
};

/* IMSM(fhs, serials=, slots=, infer_slots=): group by family_num (first-appearance order), place,
 * build. infer (slot inference, default false): with no serial and no slot on any member of
 * a container, place by a uniquely verified assignment (imsm_infer.hpp) or refuse as before. */
std::vector<Configuration> assemble(const std::vector<PhysicalDisk> &pds, bool infer = false);

/* (Level, layout, num_disks) for an IMSM raid_level (_convert_level). */
void convert_level(int raid_level, int num_members, Level &level, int &layout, int &num_disks);

/* Python repr()/decode helpers, so the reason strings read exactly as the Dissect module's. */
std::string py_bytes_repr(const std::string &b);
std::string py_str_repr(const std::string &s);
std::string py_str_list_repr(const std::vector<std::string> &v);
std::string decode_replace(const std::string &b); /* bytes.decode(errors="replace"), UTF-8 */

} // namespace imsm
} // namespace tsk_raid

#endif
