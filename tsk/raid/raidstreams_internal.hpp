/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * Internal declarations of the block-RAID stream classes (raidstreams.cpp, raid456.cpp).
 * Purely additive to the frozen raidstreams.hpp: md.cpp (stale-member annotation, nested
 * arrays) and the unit tests need the concrete classes and the member-read helper; other
 * backends only need raidstreams.hpp.
 *
 * The streams carry stale-parity (write hole) handling,
 * plus RAID0 degraded construction, read_partial and failure_ranges on
 * RAID0/RAID10/RAID456, and the skipped sub-block retry of units unsolvable by
 * geometry.
 */
#ifndef TSK_RAID_RAIDSTREAMS_INTERNAL_HPP
#define TSK_RAID_RAIDSTREAMS_INTERNAL_HPP

#include "raidstreams.hpp"

#include <stdexcept>
#include <string>
#include <vector>

namespace tsk_raid {

/* A RAID construction or read error. Not a member read error: never caught as one. */
class RAIDError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/* P and Q rebuilds disagree (a RAIDError). */
class ParityInconsistentError : public RAIDError {
  public:
    using RAIDError::RAIDError;
};

/* A failed member read (a "simulated bad sector" from the mapfile, the stale-parity reader's
 * "short read on disk ..."); carries the error text. */
class MemberOSError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/* Prefix of a failure reason whose P and Q rebuilds disagree. */
extern const char *const PARITY_INCONSISTENT;

/*
 * One raw member read, classified:
 *
 *   OK      every byte came back;
 *   OSERR   the read failed. For a MemberSource with a mapfile, the first (sorted, merged)
 *           unreadable range that overlaps the request gives
 *           "simulated bad sector: read [s:e) overlaps [a:b)" -- in image
 *           coordinates. Any other gap (EIO, a gap of
 *           a nested stream) gives its own reason text;
 *   SHORT   the read returned fewer bytes than asked (past the end of the image / source);
 *           `got` is how many it would have returned.
 */
struct RawRead {
    enum Kind { OK, OSERR, SHORT } kind = OK;
    std::vector<uint8_t> data; /* OK only */
    std::string err;           /* OSERR only */
    uint64_t got = 0;          /* SHORT only */
};

/* Read [pos, pos+len) of slot.dev (pos is a dev offset, i.e. slot.offset already added). */
RawRead raw_read(const DiskSlot &slot, uint64_t pos, size_t len);

/* A list of ints as text: "[0, 2]". */
std::string py_list(const std::vector<int> &v);
std::string py_list_u64(const std::vector<uint64_t> &v);

/* Coalesce adjacent/overlapping ranges, reasons joined by "; " (deduplicated,
 * first-seen order). Input need not be sorted. */
std::vector<Gap> merge_join_reasons(std::vector<Gap> v);

/* ---------------------------------------------------------------------------------- streams */

class LinearStream : public RaidStream {
  public:
    explicit LinearStream(const VirtualDisk &vd);
    uint64_t size() const override { return m_vd.size; }
    PartialRead read_partial(uint64_t off, size_t len) override;
    const char *stream_class() const override { return "LinearStream"; }
    std::string describe() const override { return "LinearStream(" + m_vd.name + ")"; }

  private:
    VirtualDisk m_vd;
    SourcePtr m_concat;
};

class Raid0Stream : public RaidStream {
  public:
    explicit Raid0Stream(const VirtualDisk &vd);
    uint64_t size() const override { return m_vd.size; }
    PartialRead read_partial(uint64_t off, size_t len) override;
    std::vector<Gap> failure_ranges(uint64_t off, uint64_t len) override;
    const char *stream_class() const override { return "RAID0Stream"; }
    const char *recovered_kind() const override { return "none_possible"; }
    uint64_t degraded_member_size() const override { return m_degraded_member_size; }
    std::string describe() const override { return "RAID0Stream(" + m_vd.name + ")"; }

    struct Zone {
        uint64_t zone_end;
        uint64_t dev_start;
        std::map<int, DiskSlot> devices;
    };
    const std::vector<Zone> &zones() const { return m_zones; }
    const std::vector<int> &missing() const { return m_missing; }

  private:
    struct Mapped {
        bool ok;
        int disk_idx;
        const Zone *zone;
        uint64_t offset_in_device;
        uint64_t stripe_remaining;
    };
    Mapped map(uint64_t offset) const;
    const Zone *find_zone(uint64_t offset, uint64_t &offset_in_zone) const;

    VirtualDisk m_vd;
    std::vector<int> m_missing;
    uint64_t m_degraded_member_size = 0;
    std::vector<Zone> m_zones;
};

class Raid10Stream : public RaidStream {
  public:
    /* raid1_as_near_n: an md RAID1 set served as a near-n RAID10 (see open_stream) */
    explicit Raid10Stream(const VirtualDisk &vd, bool raid1_as_near_n = false);
    uint64_t size() const override { return m_vd.size; }
    PartialRead read_partial(uint64_t off, size_t len) override;
    std::vector<Gap> failure_ranges(uint64_t off, uint64_t len) override;
    const char *stream_class() const override { return "RAID10Stream"; }
    const char *recovered_kind() const override { return "mirror_copy"; }
    std::string describe() const override { return "RAID10Stream(" + m_vd.name + ")"; }

    int near_copies() const { return m_near; }
    int far_copies() const { return m_far; }
    bool far_offset() const { return m_far_offset; }
    /* true when some stripe unit has no replica present (by membership alone) */
    bool any_unit_without_replica() const;

  private:
    bool read_stripe_copy(int dev, uint64_t off_on_disk_stripe, size_t len, std::vector<uint8_t> &data,
                          int &used_dev, std::string &last_error) const;
    std::vector<int> candidates(int dev) const;

    VirtualDisk m_vd;
    uint64_t m_stripe_size;
    int m_raid_disks, m_near, m_far;
    bool m_far_offset;
    int m_far_set_size;
};

class Raid456Stream : public RaidStream {
  public:
    explicit Raid456Stream(const VirtualDisk &vd);
    uint64_t size() const override { return m_vd.size; }
    PartialRead read_partial(uint64_t off, size_t len) override;
    std::vector<Gap> failure_ranges(uint64_t off, uint64_t len) override;
    const char *stream_class() const override { return "RAID456Stream"; }
    const char *recovered_kind() const override { return "parity_reconstruction"; }
    std::string describe() const override { return "RAID456Stream(" + m_vd.name + ")"; }

    /* where a volume offset lives: stripe, offset in the stripe, data disk dd, parity disks pd/qd (-1 for none) */
    struct Info {
        uint64_t stripe;
        uint64_t offset_in_stripe;
        int dd, pd, qd;
        bool ddf_layout;
    };
    Info stripe_read_info(uint64_t offset) const;
    const VirtualDisk &vd() const { return m_vd; }
    int max_degraded() const { return m_max_degraded; }
    /* member-set identity: the layout of one row (slot_to_disk, coef, pd, qd; -1 for none), for md's member-set
     * parity sample (purely additive) */
    void row_layout_of(uint64_t stripe, std::vector<int> &slot_to_disk, std::vector<int> &coef, int &pd,
                       int &qd) const {
        Row r = row_layout(stripe);
        slot_to_disk = r.slot_to_disk;
        coef = r.coef;
        pd = r.pd;
        qd = r.qd;
    }

    /* stream-wide settings (tests flip them) */
    std::vector<uint64_t> partial_subblock_sizes = {4096, 512};
    bool partial_skip_unsolvable_split = true;

  private:
    using Block = std::vector<uint8_t>;
    struct Row {
        std::vector<int> slot_to_disk;
        /* Q coefficient exponent per slot: the slot number, or for DDF layouts the physical disk
         * index (the syndrome runs over all disks in physical order, P and Q counted as zero) */
        std::vector<int> coef;
        int pd, qd;
    };

    void validate_disk_sizes() const;
    Row row_layout(uint64_t stripe) const;
    bool present(int idx) const { return idx >= 0 && m_vd.disk_map.count(idx) != 0; }
    Block read_disk_block(int disk_idx, uint64_t offset_in_device, size_t length) const;

    Block reconstruct_block(int dd, int pd, int qd, uint64_t oid, size_t length) const;
    bool retry_after_xor_source_failure(int dd, int pd, int qd, int failed_idx, uint64_t oid, size_t length,
                                        Block &out) const;
    Block reconstruct_via_p(int dd, int pd, int qd, uint64_t oid, size_t length) const;
    Block reconstruct_via_q(int dd, int pd, int qd, uint64_t oid, size_t length) const;
    Block reconstruct_dual_data(int dd, int other, int pd, int qd, uint64_t oid, size_t length) const;
    Block reconstruct_probed(int dd, int pd, int qd, uint64_t oid, size_t length) const;
    bool pq_rebuilds(int dd, int pd, int qd, uint64_t oid, size_t length, Block &via_p, Block &via_q) const;
    Block reconstruct_checked(int dd, int pd, int qd, uint64_t oid, size_t length, std::string &check,
                              Verdict &verdict) const;

    void read_span_partial(uint64_t pos, size_t length, uint64_t base, std::vector<uint8_t> &buf,
                           std::vector<Gap> &failures, std::vector<Rebuilt> &recovered, size_t level) const;
    void split_span(uint64_t pos, size_t length, uint64_t base, std::vector<uint8_t> &buf,
                    std::vector<Gap> &failures, std::vector<Rebuilt> &recovered, size_t level) const;
    static void add_failure(std::vector<Gap> &failures, uint64_t pos, size_t length, const std::string &reason);
    Block read_unit(uint64_t pos, size_t length, std::string &detail, bool &rebuilt) const;
    bool fail_unsolvable_span(uint64_t pos, size_t length, std::vector<Gap> &failures) const;

    std::string set_label() const; /* "RAID{level} set {uuid} ({name})" */

    VirtualDisk m_vd;
    int m_level;
    int m_algorithm;
    int m_max_degraded;
};

/* The redundancy-limit check behind VirtualDisk::past_limit: a non-empty reason when the
 * disk_map alone puts some byte of the array past what the level can rebuild. */
std::string past_limit_reason(const VirtualDisk &vd);

} // namespace tsk_raid

#endif
