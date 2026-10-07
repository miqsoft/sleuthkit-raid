/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * LVM2 metadata: the extension's own parser (libvslvm cannot read raid segments), a port of dissect.volume's
 * lvm/physical.py (PV label, pv_header, data/metadata area descriptors, mda_header, raw_locn,
 * parse_metadata), lvm/lvm2.py (LVM2) and lvm/metadata.py (VolumeGroup, PhysicalVolume,
 * LogicalVolume, StripedSegment, RAIDSegment), including the missing-leg
 * tolerance of metadata.py.
 *
 * On-disk structures are little-endian (cstruct() default). All metadata reads are strict
 * (s3::strict_read). Only devices[0]'s metadata text is read, as Dissect's cached
 * `metadata` property is only ever touched on the first device.
 */
#ifndef TSK_RAID_LVM_PARSE_HPP
#define TSK_RAID_LVM_PARSE_HPP

#include "backend.hpp"
#include "mix_identity.hpp"
#include "raidstreams.hpp"

#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace tsk_raid {
namespace lvm {

constexpr uint64_t SECTOR_SIZE = 512;
constexpr int LABEL_SCAN_SECTORS = 4;

/* dissect.volume.exceptions.LVM2Error */
class Lvm2Error : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};
/* a malformed metadata text (Python: ValueError / SyntaxError / KeyError / IndexError) */
class MetadataSyntaxError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/* A parsed metadata value: what ast.literal_eval returns for LVM's value syntax (int, str,
 * list), or a section (dict). Dict keys keep first-insertion order; a repeated key replaces the
 * value in place (Python dict assignment). */
struct Value {
    enum class Kind { Int, Str, List, Dict } kind = Kind::Dict;
    int64_t i = 0;
    std::string s;
    std::vector<Value> list;
    std::vector<std::pair<std::string, Value>> dict;

    bool is_dict() const { return kind == Kind::Dict; }
    const Value *get(const std::string &key) const;
    Value &set(const std::string &key, Value v);
};

/* parse_metadata(): the comment strip (re.sub(r'(#[^"]+?)$', '', s, flags=re.M)), the line
 * walk, multi-line '[' lists, ast.literal_eval of each value. root["_raw"] = the text. */
Value parse_metadata(const std::string &text);
/* re.sub(r'(#[^"]+?)$', '', s, flags=re.MULTILINE), exactly (exposed for tests) */
std::string strip_comments(const std::string &text);
/* ast.literal_eval for LVM's value syntax (exposed for tests) */
Value literal_eval(const std::string &text);

struct DiskLocn {
    uint64_t offset, size;
};
struct RawLocn {
    uint64_t offset, size;
    uint32_t checksum, flags;
};
/* metadata-area scan (physical.py scan_metadata_area): the newest VG text of a metadata area whose header
 * cannot be read */
struct MdaScan {
    bool found = false;
    std::string text; /* without its NUL */
    int64_t seqno = 0;
    uint64_t offset = 0, size = 0; /* from the area start; size with the NUL */
    int copies = 0, candidates = 0;
    uint64_t unreadable_sectors = 0;
};
/* LVM2 writes each new VG text at the next 512-byte boundary after the previous one in the area's ring
 * (wrapping to MDA_HEADER_SIZE), then points the mda header at it. A candidate is a readable sector that
 * starts "<name> {\n"; its text runs to its NUL (wrapping at the area end) and is accepted when it reads in
 * full, parses, holds exactly one VG whose seqno its text names, and lists `pv_id`. The highest seqno is
 * taken only when every accepted copy of it is byte-identical, no cut candidate has a higher (or an
 * unreadable) seqno, and the sector where the next text would start reads. Else found = false. */
MdaScan scan_metadata_area(Source &fh, uint64_t mda_offset, uint64_t mda_size, const std::string &pv_id);

struct MetadataArea {
    uint32_t checksum = 0, version = 0;
    std::string magic;
    uint64_t start = 0, size = 0;
    std::vector<RawLocn> raw_locns;
    /* metadata-area scan: the header did not read; the scan's verified text stands in (raw_locns empty) */
    bool scanned = false;
    MdaScan scan;
};

struct Device { /* LVM2Device */
    SourcePtr src;
    std::string name;
    uint64_t label_offset = 0;
    uint64_t label_sector = 0;
    uint32_t label_header_offset = 0; /* label.offset: pv_header position inside the label sector */
    std::string label_type;
    std::string id;   /* pv_uuid.decode(): 32 chars, no dashes */
    uint64_t size = 0; /* pv_header.device_size */
    std::vector<DiskLocn> data_areas;
    std::vector<DiskLocn> metadata_area_descriptors;
    std::vector<MetadataArea> metadata_areas;
    /* metadata-area scan: the first scanned area's result and the header's own read error (what()) */
    MdaScan mda_scan;
    std::string mda_scan_error;
    /* the metadata text of the first metadata area (raw_locn[0]); throws when there is none */
    std::string read_metadata_text() const;
};
std::shared_ptr<Device> read_device(SourcePtr src, const std::string &name);

struct PhysicalVolume {
    std::string name, id, device; /* device: "None" when absent (as Python formats it) */
    bool has_device = false;
    int64_t pe_start = 0, pe_count = 0;
    int64_t dev_size = 0;
    bool has_dev_size = false;
    std::shared_ptr<Device> dev; /* attach(): devices.get(id.replace("-", "")) */
};

struct Segment {
    std::string name;
    int64_t start_extent = 0, extent_count = 0;
    std::string type;               /* before the first '+' */
    std::vector<std::string> flags; /* after it */
    /* striped / linear */
    int64_t stripe_count = 0;
    std::vector<std::pair<std::string, int64_t>> stripes;
    /* raid */
    int64_t device_count = 0, region_size = 0;
    int64_t stripe_size = 0; /* sectors; also the striped stripe_size */
    bool has_stripe_size = false;
    int64_t data_copies = 0, data_offset = 0;
    bool has_data_copies = false, has_data_offset = false;
    std::vector<std::string> raids; /* flat list as written */
    /* mirror */
    std::vector<std::pair<std::string, int64_t>> mirrors;
    bool is_raid() const;
    bool is_striped() const { return type == "striped" || type == "linear"; }
};

struct LogicalVolume {
    std::string name, id;
    std::vector<std::string> status, flags;
    int64_t segment_count = 0;
    std::vector<Segment> segments;
    bool visible() const;
};

struct VolumeGroup {
    std::string name, id;
    int64_t seqno = 0, extent_size = 0; /* extent_size in sectors */
    std::vector<PhysicalVolume> pvs;
    std::vector<LogicalVolume> lvs;
    const PhysicalVolume *pv(const std::string &n) const;
    const LogicalVolume *lv(const std::string &n) const;
    uint64_t extent_bytes() const { return uint64_t(extent_size) * SECTOR_SIZE; }
};

struct Lvm2 { /* LVM2 */
    std::vector<std::shared_ptr<Device>> devices; /* input order */
    /* metadata-area scan (LVM2.metadata_scanned_inputs without the read error): input -> {check, copies, offset,
     * seqno, size} of each scanned PV whose text agreed and is used */
    std::vector<std::pair<int, Json>> scanned;
    std::string contents, description;
    int64_t version = 0;
    Value metadata;
    VolumeGroup vg;
};
Lvm2 open_lvm2(const std::vector<SourcePtr> &sources, const std::vector<std::string> &names);

/* member-set identity: LVM2(fhs, configuration=) of dissect.volume lvm2.py. Each input is grouped by
 * the VG id in its OWN metadata area (configuration ID lvm:<vg id>): PV uuids alone cannot place a
 * PV, because two volume groups can carry the same PV uuids (the corpus pins them). The anchor is
 * the input with the highest seqno of the selected VG (first on a tie); its metadata is the volume
 * group read. Inputs of other VGs: other_configuration(<id>); no parseable VG metadata of its own:
 * unlabeled_unplaced; a PV uuid the anchor VG does not list: foreign_member(input <i>: pv_uuid <u>
 * not in anchor vg <id>); none of these is attached. Two inputs with one PV uuid: refused
 * slot_claimed_twice(slot <s>: inputs <i>, <j>) (s = the PV's index in the anchor VG). */
Lvm2 open_lvm2_selected(const std::vector<SourcePtr> &sources, const std::vector<std::string> &names,
                        const Request &req, mix::Info &info);

/* PhysicalVolume.size / PhysicalVolume.open(): the PV's data area as a Source. Throws
 * Lvm2Error("Physical volume not found: ...") when the PV's device is not among the inputs. */
uint64_t pv_size(const VolumeGroup &vg, const PhysicalVolume &pv);
SourcePtr open_pv(const VolumeGroup &vg, const PhysicalVolume &pv);
/* LogicalVolume.open() for an LV of linear/striped segments (rimage legs, plain LVs) */
SourcePtr open_lv(const VolumeGroup &vg, const LogicalVolume &lv);
/* A striped/linear segment as a Source */
SourcePtr open_striped_segment(const VolumeGroup &vg, const Segment &seg);

struct RaidOpen {
    VirtualDisk vd;                                /* layout s3::LAYOUT_NONE where Dissect has None */
    std::vector<std::pair<int, std::string>> missing_legs;
    std::vector<std::pair<std::string, std::string>> legs; /* (rmeta, rimage) per leg */
};
/* RAIDSegment.open()'s VirtualDisk (the stream itself is open_stream()'s). Throws
 * NotImplemented for a raid type Dissect's _LVM_RAID_TYPE_MAP does not map. */
RaidOpen raid_segment_vd(const VolumeGroup &vg, const LogicalVolume &lv, const Segment &seg);

} // namespace lvm
} // namespace tsk_raid

#endif
