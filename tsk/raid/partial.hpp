/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * The partial-read contract, a C++ port of the one in the dissect.volume extension
 * (dissect/volume/raid/stream.py: UnrecoverableRange / RecoveredRange / PartialRead,
 * _merge_ranges). Every reader in tsk/raid returns a PartialRead:
 *
 *   data       exactly the requested length; real bytes wherever recoverable, zero
 *              placeholder wherever not;
 *   failures   every sub-range that could not be produced (a Gap). A zero byte that is
 *              not inside a Gap is a byte the reader vouches for;
 *   recovered  every sub-range that came back only through reconstruction (a Rebuilt),
 *              with the reader's own check verdict.
 *
 * Offsets in failures/recovered are ABSOLUTE offsets of the Source that produced them
 * (directly comparable to the offset passed to read_partial), as in Dissect. rebase()
 * moves them into another coordinate system (e.g. file offsets).
 *
 * read_partial never throws for a media error, a short read, or a missing member: those
 * become Gaps. It throws only for programming errors (offset past size(), etc.).
 *
 * FROZEN. Backends depend on this header.
 */
#ifndef TSK_RAID_PARTIAL_HPP
#define TSK_RAID_PARTIAL_HPP

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace tsk_raid {

/** A byte range that could not be produced. reason is the reader's own words. */
struct Gap {
    uint64_t off;
    uint64_t len;
    std::string reason;
};

/**
 * The reader's own check verdict for a rebuilt range. The string forms are exactly the
 * ones rebuilt_label.py's classify() accepts as an explicit verdict:
 *   BlockChecksumVerified  -> "block checksum verified"
 *   ParityCrossCheckAgrees -> "parity cross-check agrees"
 *   SingleReconstruction   -> "single reconstruction"
 *   Unstated               -> null: the verdict is carried by `how`, worded as Dissect words
 *                             it (md/DDF: "... P and Q rebuilds agree" / "... unverified: ...";
 *                             Btrfs: "...; csum verified" / "... unverified: ...").
 */
enum class Verdict { Unstated, BlockChecksumVerified, ParityCrossCheckAgrees, SingleReconstruction };

const char *verdict_str(Verdict v); /* nullptr for Unstated */

/** A byte range that came back correct only through reconstruction. */
struct Rebuilt {
    uint64_t off;
    uint64_t len;
    Verdict verdict;
    std::string how; /* the detail string, Dissect's wording */
};

struct PartialRead {
    std::vector<uint8_t> data;
    std::vector<Gap> failures;
    std::vector<Rebuilt> recovered;

    /* "normal" | "recovered" | "partial", as Dissect's PartialRead.verdict */
    const char *verdict() const;
    uint64_t failed_bytes() const;
    uint64_t recovered_bytes() const;
};

/**
 * Coalesce ranges, sorted by offset.
 *   merge(Gap):     Dissect's _merge_ranges: touching or overlapping ranges merge
 *                   REGARDLESS of reason; distinct reasons are joined with "; ".
 *   merge(Rebuilt): no Dissect counterpart; merges touching/overlapping ranges only when
 *                   verdict and how are equal.
 *   merge_any(Gap): the harness file reader's final merge: sorted, merges only EXACTLY adjacent
 *                   ranges (prev.off+prev.len == off), regardless of reason, keeping the first.
 */
std::vector<Gap> merge(std::vector<Gap> v);
std::vector<Rebuilt> merge(std::vector<Rebuilt> v);
std::vector<Gap> merge_any(std::vector<Gap> v);

/** Shift ranges from base `from` to base `to` (off' = off - from + to). */
void rebase(std::vector<Gap> &v, uint64_t from, uint64_t to);
void rebase(std::vector<Rebuilt> &v, uint64_t from, uint64_t to);

/** Append src's ranges (rebased from src_base to dst_base) and bytes into dst at dst_pos. */
void splice(PartialRead &dst, size_t dst_pos, const PartialRead &src, uint64_t src_base, uint64_t dst_base);

/** A byte-addressable evidence stream that answers with a PartialRead. Composes: an array
 *  is a Source over member Sources, a nested array is a Source over array Sources. */
class Source {
  public:
    virtual ~Source() = default;
    virtual uint64_t size() const = 0;
    /* off + len may exceed size(); the tail past size() is returned as a Gap
     * ("read past end of source"), never silently truncated. */
    virtual PartialRead read_partial(uint64_t off, size_t len) = 0;
    /* Convenience: read_partial with failures discarded is NOT offered on purpose. */
    virtual std::string describe() const { return "source"; }
};

using SourcePtr = std::shared_ptr<Source>;

/** A window [base, base+size) of another Source (partition offset, data offset). */
class OffsetSource : public Source {
  public:
    OffsetSource(SourcePtr inner, uint64_t base, uint64_t size);
    uint64_t size() const override { return m_size; }
    PartialRead read_partial(uint64_t off, size_t len) override;
    std::string describe() const override;

  private:
    SourcePtr m_inner;
    uint64_t m_base, m_size;
};

/** Concatenation of Sources (linear / LVM linear segments / RAID0 zones built by callers). */
class ConcatSource : public Source {
  public:
    explicit ConcatSource(std::vector<SourcePtr> parts);
    uint64_t size() const override { return m_size; }
    PartialRead read_partial(uint64_t off, size_t len) override;

  private:
    std::vector<SourcePtr> m_parts;
    std::vector<uint64_t> m_starts;
    uint64_t m_size;
};

/** An in-memory Source (tests). */
class BufferSource : public Source {
  public:
    explicit BufferSource(std::vector<uint8_t> buf) : m_buf(std::move(buf)) {}
    uint64_t size() const override { return m_buf.size(); }
    PartialRead read_partial(uint64_t off, size_t len) override;

  private:
    std::vector<uint8_t> m_buf;
};

} // namespace tsk_raid

#endif
