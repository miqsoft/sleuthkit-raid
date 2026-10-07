/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * Block-RAID virtual disks and their streams: the C++ port of dissect.volume's
 * raid/raid.py (VirtualDisk, disk_map) and raid/stream.py (LinearStream, RAID0Stream,
 * RAID456Stream, RAID10Stream) with stale-parity handling, the past-limit behaviour and the
 * absent-member skip.
 *
 * Metadata parsers (md, DDF, LVM, IMSM) build a VirtualDisk; open_stream() returns the
 * stream. Streams are Sources, so a nested array is a VirtualDisk whose members are streams.
 * Implementation: raidstreams.cpp + raid456.cpp.
 */
#ifndef TSK_RAID_RAIDSTREAMS_HPP
#define TSK_RAID_RAIDSTREAMS_HPP

#include "partial.hpp"

#include <map>
#include <string>

namespace tsk_raid {

/* dissect.volume raid/stream.py Level / Layout; numbering "coincidentally" Linux md's. */
enum class Level : int { LINEAR = -1, RAID0 = 0, RAID1 = 1, RAID3 = 3, RAID4 = 4, RAID5 = 5, RAID6 = 6, RAID10 = 10 };

enum class Layout : int {
    LEFT_ASYMMETRIC = 0,
    RIGHT_ASYMMETRIC = 1,
    LEFT_SYMMETRIC = 2,
    RIGHT_SYMMETRIC = 3,
    PARITY_0 = 4,
    PARITY_N = 5,
    ROTATING_ZERO_RESTART = 8,
    ROTATING_N_RESTART = 9,
    ROTATING_N_CONTINUE = 10,
    LEFT_ASYMMETRIC_6 = 16,
    RIGHT_ASYMMETRIC_6 = 17,
    LEFT_SYMMETRIC_6 = 18,
    RIGHT_SYMMETRIC_6 = 19,
    PARITY_0_6 = 20,
    PARITY_N_6 = 5,
};

/* One member slot of a virtual disk: the member's data area starts at `offset` in `dev`. */
struct DiskSlot {
    uint64_t offset;      /* data offset inside dev */
    SourcePtr dev;        /* the whole member (MemberSource, or a nested stream) */
    uint64_t size;        /* usable data-area size of this member (bytes, from metadata) */
    std::string name;     /* for reasons/meta (image path, serial, rimage name) */
};

struct VirtualDisk {
    std::string name;
    std::string uuid;
    Level level = Level::RAID5;
    int layout = 0;                       /* Layout for 4/5/6; md RAID10 layout word for 10 */
    uint64_t stripe_size = 0;             /* chunk size, bytes */
    int num_disks = 0;
    uint64_t size = 0;                    /* logical size of the array */
    bool size_inferred = false;
    std::map<int, DiskSlot> disk_map;     /* role -> slot; an absent role is a missing member */
    bool past_limit = false;              /* read past the redundancy limit when asked */
    std::map<std::string, std::string> extra; /* format-specific state for meta */
};

/* "md RAID456 array size": whole chunks of the smallest present data area x data disks
 * (md_array_size of the evaluation harness). */
uint64_t raid456_array_size(const VirtualDisk &vd);

/* Build the stream for a virtual disk: LinearStream / Raid0Stream / Raid1 (as RAID10 with
 * copies = n) / Raid456Stream / Raid10Stream. Throws Refusal for a level it cannot serve. */
SourcePtr open_stream(const VirtualDisk &vd);

/* Optional per-stream extras, for the volume-mode meta keys. */
class RaidStream : public Source {
  public:
    /* geometry-only prediction of the unrecoverable ranges in [off, off+len) (Dissect's
     * failure_ranges()); empty vector when the stream does not predict. */
    virtual std::vector<Gap> failure_ranges(uint64_t off, uint64_t len) { (void)off; (void)len; return {}; }
    virtual const char *stream_class() const = 0;      /* "RAID456Stream", ... (Dissect names) */
    virtual const char *recovered_kind() const { return ""; }
    virtual uint64_t degraded_member_size() const { return 0; }
};

} // namespace tsk_raid

#endif
