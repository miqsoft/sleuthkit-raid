/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * RAID-Z row mapping and the sector-granular, checksum-verified row solver (read_row_tolerant:
 * parity cross-check when the checksum cannot decide; sub-ashift pieces; rebuilt_out).
 *
 * The reason and detail strings are fixed texts, because callers parse them: "block checksum
 * verified", "matches no reconstruction", "block checksum not computable", "block checksum
 * algorithm unknown", and the count in "unverified: N of M rebuilt sector positions had a
 * single reconstruction".
 *
 * The GF(2^8) here is ZFS's (vdev_raidz_math_scalar.c's vdev_raidz_pow2/log2 tables: polynomial
 * 0x11d, generator 2). The column abscissa convention is ZFS's, NOT md's: a column at map index m
 * of a row with ncols columns has abscissa 2**(ncols-1-m) (Q folds acc = 2*acc ^ D left to right
 * over the data columns, so the LAST data column has weight 2**0), and P, Q, R are the degree 0,
 * 1, 2 power sums of those abscissas.
 *
 * Children: devidx -> Source over that child's vdev address space (partition start + 4 MiB), or
 * absent / nullptr for an unavailable child. A read of a child is "good" iff read_partial
 * returns no failures for the whole request: any read that overlaps a bad range of the mapfile
 * fails as a whole.
 *
 * Also used by the dRAID backend, which hands dRAID rows (RaidzMap of the row's own
 * columns, dcols = groupwidth) to read_row / read_row_tolerant.
 *
 * API stable from its first version; only additive changes after that.
 */
#ifndef TSK_RAID_RAIDZ_HPP
#define TSK_RAID_RAIDZ_HPP

#include "partial.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <tuple>
#include <vector>

namespace tsk_raid {
namespace raidz {

constexpr int MAX_NPARITY = 3;

/** RAIDZError: an invalid geometry or an unrecoverable row. */
class RAIDZError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/** One column's participation in a single RAID-Z row map. */
struct RaidzColumn {
    int map_index;   /* position in the row's map (0..nparity-1 are parity) */
    int devidx;      /* child vdev (0-based) */
    uint64_t offset; /* byte offset within that child vdev */
    uint64_t size;   /* byte length of this column's contribution */
    bool operator==(const RaidzColumn &o) const {
        return map_index == o.map_index && devidx == o.devidx && offset == o.offset && size == o.size;
    }
};

/** The full column map for one RAID-Z read, in map order (parity first). */
struct RaidzMap {
    int dcols = 0;
    int nparity = 0;
    std::vector<RaidzColumn> columns;

    std::vector<RaidzColumn> data_columns() const;
    std::vector<RaidzColumn> parity_columns() const;
    bool is_parity_index(int map_index) const { return map_index < nparity; }
};

/** devidx -> child Source; absent or nullptr = unavailable. */
using Children = std::map<int, SourcePtr>;

/** vdev_raidz_map_alloc(): the columns of [offset, offset+size) of the vdev address space.
 *  Throws RAIDZError on bad nparity/dcols/alignment/zero size. */
RaidzMap compute_row_map(uint64_t offset, uint64_t size, int ashift, int dcols, int nparity);

/** vdev_raidz_psize_to_asize(): allocator-padded footprint of a row of row_size data bytes. */
uint64_t compute_row_asize(uint64_t row_size, int ashift, int dcols, int nparity);

/** Literal read of every data column (no reconstruction). Throws RAIDZError for an unavailable
 *  child or a short read, and ReadError for a read that hits a gap. */
std::vector<uint8_t> read_row_literal(const RaidzMap &rmap, const Children &children);

/** A failed child read: some byte of the request is a Gap. */
class ReadError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/** read_row(): reconstruct missing columns via P / Q / R (decided by children membership only). */
std::vector<uint8_t> read_row(const RaidzMap &rmap, const Children &children);

/** read_row_partial(): column-granular literal fallback. present devidx -> bytes; missing cols. */
std::pair<std::map<int, std::vector<uint8_t>>, std::vector<RaidzColumn>>
read_row_partial(const RaidzMap &rmap, const Children &children);

/* ---- checksums ------------------------------------------------------------------------- */

using CksumWords = std::array<uint64_t, 4>;

/** ZFS fletcher-4 over little-endian 32-bit words, 64-bit sums. len % 4 != 0 throws
 *  std::invalid_argument ("fletcher4 needs a multiple of 4 bytes"). */
CksumWords fletcher4(const uint8_t *data, size_t len);
/** SHA-256 digest (32 bytes) and as ZFS's four big-endian 64-bit words. */
std::array<uint8_t, 32> sha256(const uint8_t *data, size_t len);
CksumWords sha256_words(const uint8_t *data, size_t len);

/** SUPPORTED_CHECKSUMS = ("fletcher4", "sha256") */
const std::vector<std::string> &supported_checksums();

/** zio_checksum_matches(): the algorithm among `algorithms` under which data has checksum
 *  `cksum`, or nullopt. Order: fletcher4, then sha256. */
std::optional<std::string> zio_checksum_matches(const uint8_t *data, size_t len, const CksumWords &cksum,
                                                const std::vector<std::string> &algorithms = supported_checksums());

/** calibrate_checksum_algorithms(samples): which supported algorithms literally read blocks match,
 *  in SUPPORTED_CHECKSUMS order; empty if none. */
std::vector<std::string>
calibrate_checksum_algorithms(const std::vector<std::pair<std::vector<uint8_t>, CksumWords>> &samples);

/** The `verify` predicate of read_row_tolerant: true / false / nullopt ("cannot decide"). */
class Verifier {
  public:
    virtual ~Verifier() = default;
    virtual std::optional<bool> verify(const uint8_t *data, size_t len) = 0;
};

/** make_blkptr_verifier(cksum, algorithms): true iff data has the block pointer's checksum under
 *  one of `algorithms` (nullopt = every supported one); with `algorithms` empty, verify() returns
 *  nullopt. The algorithm that matched (last call) is kept in `matched`. */
class BlkptrVerifier : public Verifier {
  public:
    BlkptrVerifier(const CksumWords &cksum, std::optional<std::vector<std::string>> algorithms);
    std::optional<bool> verify(const uint8_t *data, size_t len) override;
    std::optional<std::string> matched;

  private:
    CksumWords m_words;
    std::vector<std::string> m_algs;
};

std::unique_ptr<BlkptrVerifier> make_blkptr_verifier(const CksumWords &cksum,
                                                     std::optional<std::vector<std::string>> algorithms = std::nullopt);

/** Uncalibrated fallback: the known-zero decision when calibration found no
 *  algorithm: true iff data has the block pointer's checksum under ANY supported algorithm (a match proves the
 *  data), else nullopt (cannot decide: the dataset may use an unsupported algorithm) -- never false. The
 *  algorithm that matched (last call) is kept in `matched`. With calibrated algorithms the caller keeps its
 *  make_blkptr_verifier(cksum, algorithms). */
class KnownZeroVerifier : public Verifier {
  public:
    explicit KnownZeroVerifier(const CksumWords &cksum);
    std::optional<bool> verify(const uint8_t *data, size_t len) override;
    std::optional<std::string> matched;

  private:
    BlkptrVerifier m_inner;
};

std::unique_ptr<KnownZeroVerifier> make_known_zero_verifier(const CksumWords &cksum);

/* ---- the tolerant row solver ----------------------------------------------------------- */

/** PARITY_INCONSISTENT / REBUILD_CKSUM_MISMATCH reason prefixes, SUBSECTOR_PROBE piece size. */
extern const char *const PARITY_INCONSISTENT;   /* "parity_inconsistent" */
extern const char *const REBUILD_CKSUM_MISMATCH; /* "rebuild_cksum_mismatch" */
constexpr uint64_t SUBSECTOR_PROBE = 512;

/** (row_relative_offset, length, reason) */
struct RowFailure {
    uint64_t off;
    uint64_t len;
    std::string reason;
    bool operator<(const RowFailure &o) const;
    bool operator==(const RowFailure &o) const { return off == o.off && len == o.len && reason == o.reason; }
};

/** One served rebuilt hole of one rebuilt sector position (row-relative), and whether that
 *  position was cross-checked (more than one reconstruction, or directly read pieces of the
 *  same sector). */
struct ServedPosition {
    size_t entry;     /* index of the rebuilt sector position */
    uint64_t off;
    uint64_t len;
    bool cross_checked;
};

struct RowResult {
    std::vector<uint8_t> data;            /* the row's logical data, zero where not served */
    std::vector<RowFailure> failures;     /* sorted by (off, len, reason) */
    std::optional<std::string> detail;    /* nullopt when nothing was rebuilt */
    std::vector<ServedPosition> served;   /* served (not rejected) rebuilt holes, entry order */
    size_t n_rebuilt = 0;                 /* number of rebuilt sector positions */
    size_t n_unsolved = 0;
};

/** read_row_tolerant, with stale-parity probing, the 512-byte re-solve (an unsolvable
 *  sector position re-solved in min_sector pieces, each rebuilt piece an ordinary checked entry; the
 *  stale-parity probe in min_sector units) and the zero-length-column fix. min_sector >= sector disables
 *  the refinement and the probe.
 *  verify and rebuilt_out are optional (nullptr = none). If rebuilt_out is
 *  given, the served rebuilt (row-relative) ranges are appended (sorted, adjacent ones coalesced,
 *  also with the list's existing last element). */
RowResult read_row_tolerant(const RaidzMap &rmap, const Children &children, uint64_t sector,
                            Verifier *verify = nullptr,
                            std::vector<std::pair<uint64_t, uint64_t>> *rebuilt_out = nullptr,
                            uint64_t min_sector = 512);

/** Mirror block read, plain and tolerant, for one
 *  DVA of a mirror top-level vdev: every child holds the block at dva_off (vdev-relative; the
 *  children are the vdev data areas, as for read_row). ck: the blkptr's fletcher-4 words, or
 *  nullopt when the algorithm is not verified. failures are block-relative (offset, length, why). */
struct MirrorRead {
    bool has_data = false;
    std::vector<uint8_t> data;
    std::optional<bool> checksum_ok;
    std::vector<std::string> rejected;
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> failures;
    bool pieced = false;
    /* block-relative (offset, length) of the bytes of data served by a copy other than the first one
     * (child 0), for whatever reason child 0 did not serve them (missing, read failed, checksum
     * mismatch); adjacent pieces coalesced, clipped to psize. Empty when child 0 served everything. */
    std::vector<std::pair<uint64_t, uint64_t>> copy_ranges;
};
MirrorRead mirror_read_block(uint64_t dva_off, uint64_t psize, int ashift, int nchildren, const Children &children,
                             const std::optional<CksumWords> &ck);
MirrorRead mirror_read_block_tolerant(uint64_t dva_off, uint64_t psize, int ashift, int nchildren,
                                      const Children &children, const std::optional<CksumWords> &ck);

/** The per-range verdict labels of one read_row_tolerant call
 *  (row-relative, before the caller's clipping): if "block checksum verified" is in the detail,
 *  every range of `own` (the call's rebuilt_out entries) is BlockChecksumVerified; otherwise
 *  each served position is ParityCrossCheckAgrees (cross-checked) or UnverifiableRebuild.
 *  Empty when detail is nullopt. */
struct LabelledRange {
    uint64_t off;
    uint64_t len;
    Verdict verdict;
};
std::vector<LabelledRange> rebuilt_labels(const RowResult &res,
                                          const std::vector<std::pair<uint64_t, uint64_t>> &own);

/** One verdict for everything a read_row_tolerant call rebuilt, for callers that report the row as a
 *  whole: BlockChecksumVerified if the detail says the block checksum verified, ParityCrossCheckAgrees
 *  if every served rebuilt position was cross-checked, otherwise UnverifiableRebuild (a range that
 *  mixes both is labelled by the weaker claim). */
Verdict row_verdict(const RowResult &res);

/* ---- known zero sectors past the file's EOF ---------------------------------------------
 *
 * A file's last ZFS record is written whole. In an uncompressed block (lsize == psize) the bytes
 * after EOF are stored zeros, covered by the block checksum. The scorer counts every 512-byte
 * data sector lying wholly at or past EOF as known (see eof_known_sectors below);
 * the plain read does not use them, so it reports lost what parity plus those zeros rebuild.
 * Contract:
 *   1. the row reader takes an optional set of known sectors (eof_known_sectors' definition; never
 *      a sector straddling EOF, none in a compressed block -- the caller decides that);
 *   2. a known sector counts as an available zero sector when a position is solved, which may let a
 *      position with more than nparity unreadable columns be solved;
 *   3. a result that used a known sector is served only if the BLOCK checksum verifies the whole
 *      block; otherwise the plain result stays, gaps and all, and the reason is returned;
 *   4. the caller derives the set from the file size it already has (the zdb listing's file_size);
 *   5. no set = byte-identical to the plain read (read_row_tolerant itself is unchanged; these are additions);
 *   6. a sector rebuilt that way is labelled BlockChecksumVerified (the detail says so);
 *   7. if gaps remain in the re-read (other bytes of the block stay lost, so the block checksum
 *      cannot decide), nothing in it was rejected, every READABLE known sector reads as zero and the
 *      caller knows the block to be unencrypted (allow_unverified, default false), the re-read is served with its
 *      gaps (SERVE_UNVERIFIED_EOF_PADDING); each rebuilt range keeps its own parity verdict
 *      (ParityCrossCheckAgrees or UnverifiableRebuild), never BlockChecksumVerified. */

/** Serve a known-zero rebuild the block checksum cannot decide (contract step 7). Default true. */
extern bool SERVE_UNVERIFIED_EOF_PADDING;

/** (map_index, column-relative byte offset) of each known 512-byte data sector of one row. */
using KnownSectors = std::set<std::pair<int, uint64_t>>;
constexpr uint64_t KNOWN_UNIT = 512;

/** The known sectors of `rmap`, whose first data byte is at file offset row_file_off and which
 *  carries data_size bytes of the block (RAID-Z: psize; a dRAID row: its data_size): data column
 *  i in map order, 512-byte piece at column offset o, d = (sizes of the earlier data columns) + o,
 *  is known iff row_file_off + d >= file_size and d + 512 <= data_size. Empty when the row ends at
 *  or before EOF. Pass it only for an uncompressed block. */
KnownSectors eof_known_sectors(const RaidzMap &rmap, uint64_t row_file_off, uint64_t data_size, uint64_t file_size);

/** The children with every known sector served as zeros wherever it does not read (an unreadable
 *  range, or an absent child). A known sector that reads is served as read; any other byte is
 *  exactly the child's (an absent child stays unreadable outside its known sectors). Children with
 *  no known sector are passed through unchanged. */
Children known_zero_children(const RaidzMap &rmap, const Children &children, const KnownSectors &known);

/** How many known sectors do not read on `children` (an absent child, or an unreadable byte). */
size_t known_unreadable(const RaidzMap &rmap, const Children &children, const KnownSectors &known);

/** How many known sectors that DO read on `children` are not all zeros (contract step 7). */
size_t readable_known_nonzero(const RaidzMap &rmap, const Children &children, const KnownSectors &known);

/** "EOF zero padding: N unreadable 512-byte pieces wholly past the file's EOF taken as known zeros;
 *  M other bytes of the block stay gaps, so the block checksum cannot decide" (step 7). */
std::string known_unverified_note(size_t n_unreadable, uint64_t n_lost);
std::optional<std::string> known_add_unverified_note(const std::optional<std::string> &detail, size_t n_unreadable,
                                                     uint64_t n_lost);

/** What the known sectors did for one row (RAID-Z block) or one dRAID block. */
struct KnownOutcome {
    size_t n_known = 0;      /* known sectors in the row / block */
    size_t n_unreadable = 0; /* of those, not readable */
    bool attempted = false;  /* the re-read with known zeros closes some gap of the plain result */
    bool served = false;     /* ... and was served (no gap left, block checksum verified; or unverified below) */
    bool unverified = false; /* served with gaps left, so the block checksum could not decide (see
                              * SERVE_UNVERIFIED_EOF_PADDING): each rebuilt range keeps its parity verdict */
    uint64_t unsolved_bytes = 0; /* bytes still gaps in the re-read with known zeros */
    std::string why;         /* why it was not served (empty when served or not attempted) */
    std::vector<std::pair<uint64_t, uint64_t>> closable; /* (off, len) of the plain gaps it would close */
};

/** "eof_known_zero_not_served": appended as " [eof_known_zero_not_served: <why>]" to the reason of
 *  every plain-read gap the known zeros would have closed when their rebuild is not served (the gap
 *  itself stays exactly the plain one). */
extern const char *const EOF_KNOWN_ZERO_NOT_SERVED;

/** "EOF zero padding: N unreadable 512-byte pieces wholly past the file's EOF taken as known zeros;
 *  block checksum verified", appended ("; " + note) to a served result's detail (the note alone if
 *  it has none). */
std::string known_detail_note(size_t n_unreadable);
std::optional<std::string> known_add_note(const std::optional<std::string> &detail, size_t n_unreadable);
/** (off, len) ranges of `a` not covered by `b`. */
std::vector<std::pair<uint64_t, uint64_t>> known_ranges_minus(const std::vector<std::pair<uint64_t, uint64_t>> &a,
                                                              const std::vector<std::pair<uint64_t, uint64_t>> &b);
/** A rebuilt-but-rejected run (block checksum mismatch / parity disagreement), not an unsolved one. */
bool known_is_rejection(const std::string &reason);
/** Why a closable rebuild is not served, as a fixed text (ok: the verifier's answer). */
std::string known_why(uint64_t unsolved_bytes, const std::vector<std::string> &rejected_reasons, bool have_verify,
                      const std::optional<bool> &ok);
std::string known_mark(const std::string &reason, const std::string &why);
bool known_overlaps(uint64_t off, uint64_t len, const std::vector<std::pair<uint64_t, uint64_t>> &ranges);

/** read_row_tolerant with known sectors (contract above, step 4):
 *   res0 = read_row_tolerant(rmap, children, sector, verify, ..., min_sector), the plain call;
 *   if res0 has no failure, or no known sector is unreadable: res0;
 *   res1 = read_row_tolerant(rmap, known_zero_children(...), sector, known_verify, ...);
 *   closable = res0's gaps minus res1's unsolved (not rejected) gaps; none: res0;
 *   served iff res1 has no gap at all and known_verify(res1.data) is true: res1, detail + the note;
 *   otherwise res0 with the closable gaps' reasons marked (known_mark) and outcome->why.
 *   rebuilt_out receives the served result's ranges only. known_verify may be `verify`.
 *  known_decide, if given, replaces known_verify in the served decision only (res1 is still
 *  read with known_verify). nullptr = known_verify decides, byte for byte. */
RowResult read_row_tolerant_known(const RaidzMap &rmap, const Children &children, uint64_t sector, Verifier *verify,
                                  std::vector<std::pair<uint64_t, uint64_t>> *rebuilt_out, uint64_t min_sector,
                                  const KnownSectors &known, Verifier *known_verify, KnownOutcome *outcome,
                                  Verifier *known_decide = nullptr, bool allow_unverified = false);

/* ---- GF(2^8), ZFS's tables (exposed for tests and the dRAID backend) ------------------- */
uint8_t gf_mul(uint8_t a, uint8_t b);
uint8_t gf_div(uint8_t a, uint8_t b); /* throws RAIDZError("GF(2**8) division by zero") */
uint8_t gf_exp2(int64_t exp);         /* 2**exp, exp mod 255 */

} // namespace raidz

/* ---- additive (after the first API version) --------------------------------------------- */

class Json;
class MemberSource;

/** The RAID-Z / dRAID children of a --zfs-blocks listing (keys children[{devidx, image_index}]):
 *  devidx -> the member's window at its largest GPT partition + 4 MiB (VDEV_LABEL_START_SIZE),
 *  each a window over the member read through its mapfile. */
raidz::Children zfs_children_from_blocks(const Json &zb, const std::vector<std::shared_ptr<MemberSource>> &members,
                                         const std::vector<std::string> &images);

/** The file-mode tally of the known-zero rule (--eof-known), written to the meta as
 *  stats["zfs_eof_known"] by the RAID-Z and dRAID file readers. Absent without --eof-known. */
struct EofKnownTally {
    uint64_t blocks_not_uncompressed = 0;  /* blocks holding EOF with a gap and lsize != psize (or no lsize): no mask */
    uint64_t blocks_known_unreadable = 0;  /* blocks with a plain-read gap and an unreadable known sector */
    uint64_t known_sectors_unreadable = 0; /* over those blocks */
    uint64_t blocks_attempted = 0;         /* ... whose known zeros close some plain-read gap */
    uint64_t blocks_served = 0;            /* ... served: no gap left, block checksum verified (or unverified, below) */
    uint64_t blocks_served_unverified = 0; /* ... of those, served with gaps left (step 7) */
    std::vector<std::pair<std::string, std::string>> not_served; /* (block id, why) of the others */
    void add(const std::string &blkid, const raidz::KnownOutcome &oc);
    Json json() const;
};

/** blocks[i]["cksum"] of a zdb listing file as exact words (the scan zfs_read_file uses);
 *  nullopt where a block has none. Throws if the listing has not `nblocks` blocks. */
std::vector<std::optional<raidz::CksumWords>> zfs_listing_cksums(const std::string &path, size_t nblocks);

/** True iff a zdb listing block says "encrypted": false (the block is known to be unencrypted); a
 *  listing without the field (unknown) or with true gives false. */
bool listing_block_unencrypted(const Json &blk);

} // namespace tsk_raid

#endif
