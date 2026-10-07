/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * ZFS dRAID (declustered parity): a C++ port of dissect.zfs's dissect/zfs/draid.py (geometry,
 * the generated and self-checked permutation table, the single-row map) and draid_stream.py
 * (vdev_draid_asize / vdev_draid_map_alloc rows, DraidStream.read_partial).
 * Names are the Python's (leading underscore dropped), so the
 * two read side by side; every error / reason / detail string is the Python's, byte for byte.
 *
 * Reconstruction is not new arithmetic: each dRAID row is handed to the RAID-Z row solver
 * (tsk/raid/raidz.hpp) as a RaidzMap of the row's own columns, exactly as
 * draid_stream.py hands it to dissect.zfs.raidz.read_row.
 */
#ifndef TSK_RAID_DRAID_HPP
#define TSK_RAID_DRAID_HPP

#include "partial.hpp"
#include "raidz.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace tsk_raid {

class MemberSource;

namespace draid {

using raidz::RAIDZError;

/** VDEV_DRAID_SEED (include/sys/vdev_draid.h) */
constexpr uint64_t VDEV_DRAID_SEED = 0xD7A1D5EEDULL;
/** VDEV_DRAID_ROWHEIGHT = 1 << SPA_MAXBLOCKSHIFT = 16 MiB */
constexpr uint64_t VDEV_DRAID_ROWHEIGHT = 1ULL << 24;

/** One draid_maps[] entry: (nperms, dm_seed, dm_checksum). */
struct DraidMapEntry {
    uint64_t nperms;
    uint64_t seed;
    uint64_t checksum;
};

/** DRAID_MAPS: ONLY the child counts the Python carries (5, 6). An unlisted count raises, as there. */
const std::map<int, DraidMapEntry> &draid_maps();

/** A permutation table: nperms rows of children child ids (children <= 255, so bytes). */
using Perms = std::vector<std::vector<uint8_t>>;

/** vdev_draid_rand(): xoroshiro128++ over a two-word state, mutated in place. */
uint64_t draid_rand(std::array<uint64_t, 2> &state);

/** fletcher_4_native_varsize()'s zc_word[0]; len % 4 != 0 raises RAIDZError. */
uint64_t fletcher4_word0(const uint8_t *data, size_t len);

/** OpenZFS's two checks (every row a permutation, fletcher-4 word 0 == checksum); raises
 *  RAIDZError. A checksum of nullopt or 0 skips the second check (Python: `if checksum:`). */
void verify_perms(const Perms &perms, int children, std::optional<uint64_t> checksum);

/** vdev_draid_generate_perms(): Fisher-Yates rows, each from the PREVIOUS row; then verify_perms. */
Perms generate_perms(int children, uint64_t nperms, uint64_t dm_seed, std::optional<uint64_t> checksum = std::nullopt);

/** bytes(v for row in perms for v in row) */
std::vector<uint8_t> flatten(const Perms &perms);

/** One column of a single dRAID row (draid.DraidColumn). */
struct DraidColumn {
    int map_index;
    int devidx;
    uint64_t offset;
    uint64_t size;
    bool operator==(const DraidColumn &o) const {
        return map_index == o.map_index && devidx == o.devidx && offset == o.offset && size == o.size;
    }
};

/** draid.DraidMap */
struct DraidMap {
    int children = 0;
    int nparity = 0;
    uint64_t perm = 0;
    uint64_t iter = 0;
    int groupstart = 0;
    std::vector<DraidColumn> columns;
    std::vector<DraidColumn> data_columns() const;
    std::vector<DraidColumn> parity_columns() const;
};

/** draid.DraidConfig: the label's geometry plus vdev_draid_init()'s derived constants.
 *  The constructor raises RAIDZError exactly where __post_init__ does. */
class DraidConfig {
  public:
    DraidConfig(int children, int nparity, int ndata, int nspares, int ngroups, int ashift);

    int children, nparity, ndata, nspares, ngroups, ashift;

    int groupwidth() const { return ndata + nparity; }
    int ndisks() const { return children - nspares; }
    uint64_t groupsz() const { return uint64_t(groupwidth()) * VDEV_DRAID_ROWHEIGHT; }
    uint64_t devslicesz() const { return (groupsz() * uint64_t(ngroups)) / uint64_t(ndisks()); }
    uint64_t nperms() const;
    /** The verified permutation table for this child count (generated, then self-checked). */
    Perms perms() const;
};

/** vdev_draid_get_perm(): (permutation row, rotation) */
std::pair<const std::vector<uint8_t> *, uint64_t> get_perm(const DraidConfig &config, const Perms &perms,
                                                           uint64_t pindex);

/** vdev_draid_permute_id(): (base[index] + iter) % children */
int permute_id(const DraidConfig &config, const std::vector<uint8_t> &base, uint64_t iteration, int index);

/** vdev_draid_logical_to_physical() -> (physical_offset, perm, groupstart) */
std::tuple<uint64_t, uint64_t, int> logical_to_physical(const DraidConfig &config, uint64_t logical_offset);

/** draid.compute_row_map(): one fixed-width row of ndata single-sector columns. */
DraidMap compute_row_map(const DraidConfig &config, uint64_t logical_offset, uint64_t size,
                         const Perms *perms = nullptr);

/* ---- draid_stream.py --------------------------------------------------------------------- */

/** vdev_draid_asize() (psize == 0 raises "psize must be > 0, got 0") */
uint64_t draid_asize(const DraidConfig &config, uint64_t psize);
/** vdev_draid_asize_to_psize() */
uint64_t draid_asize_to_psize(const DraidConfig &config, uint64_t asize);

/** One raidz_row_t of a dRAID block (draid_stream.DraidBlockRow). */
struct DraidBlockRow {
    uint64_t abd_offset; /* offset of this row's data within the block's own psize bytes */
    uint64_t data_size;  /* data bytes this row carries */
    uint64_t io_offset;  /* dRAID logical offset this row starts at */
    uint64_t perm;
    uint64_t iteration;
    int groupstart;
    raidz::RaidzMap rmap; /* parity first, map order */
};

/** vdev_draid_map_alloc(): the one or two rows of a block of psize bytes at its DVA offset. */
std::vector<DraidBlockRow> compute_block_rows(const DraidConfig &config, uint64_t logical_offset, uint64_t psize,
                                              const Perms *perms = nullptr);

/** One L0 block: DVA offset + psize (draid_stream.DraidBlock). */
struct DraidBlock {
    uint64_t dva_offset;
    uint64_t psize;
};

/**
 * A child "file" as the Python sees one: read(off, n) returns bytes (short at EOF) or throws
 * raidz::ReadError (the Python's OSError) with the Python's own message. Implemented by
 * PyFlakySource below; any other child Source is read through read_partial (a Gap = OSError
 * carrying the Gap's reason, never short).
 */
class PyFile {
  public:
    virtual ~PyFile() = default;
    virtual std::vector<uint8_t> py_read(uint64_t off, uint64_t n) = 0;
};

/**
 * The Python's child handle over a member image: OffsetFile / RelativeStream(base[, size]) over
 * badrange's MapfileFlakyFile(fh, mapfile). A read overlapping one of the mapfile's merged
 * unreadable ranges fails WHOLE, with FlakyFile's text "simulated bad sector: read [s:e)
 * overlaps [bs:be)" in image-absolute offsets (the first overlapping range in sorted order);
 * otherwise the raw image bytes, short at the window / image end. As a Source (what the RAID-Z
 * row solver reads), the failing read is one Gap over the request with that text, and a read past
 * the end is a Gap "read past end of member image".
 */
class PyFlakySource : public Source, public PyFile {
  public:
    static constexpr uint64_t TO_END = ~uint64_t(0);
    /* size TO_END = to the end of the image (OffsetFile); else the RelativeStream window size */
    PyFlakySource(std::shared_ptr<MemberSource> member, uint64_t base, uint64_t size = TO_END);
    uint64_t size() const override { return m_size; }
    PartialRead read_partial(uint64_t off, size_t len) override;
    std::vector<uint8_t> py_read(uint64_t off, uint64_t n) override;
    std::string describe() const override;

  private:
    std::optional<std::string> overlap(uint64_t abs_start, uint64_t n) const;
    std::shared_ptr<MemberSource> m_member;
    uint64_t m_base, m_size;
};

/**
 * draid_stream.DraidStream: a file on a dRAID vdev, as the concatenation of its L0 blocks, read
 * best-effort with column-granular failures and recovered spans. Also a Source over [0, size())
 * (a request past size() gets the tail as a Gap "read past end of source", as every Source).
 */
class DraidStream : public Source {
  public:
    DraidStream(const DraidConfig &config, const raidz::Children &children, std::vector<DraidBlock> blocks,
                std::shared_ptr<const Perms> perms = nullptr);

    uint64_t size() const override { return m_size; }
    std::string describe() const override { return "DraidStream"; }

    const DraidConfig &config() const { return m_config; }
    /** self.children: the present children only (None / absent dropped) */
    const raidz::Children &children() const { return m_children; }
    const std::vector<DraidBlock> &blocks() const { return m_blocks; }
    const std::vector<uint64_t> &starts() const { return m_starts; }
    const Perms &perms() const { return *m_perms; }
    const std::vector<DraidBlockRow> &block_rows(size_t index) const { return m_rows.at(index); }

    /** Block `index`'s psize bytes, offsets relative to the block's first byte. */
    PartialRead read_block_partial(size_t index);

    /** The Python's read_partial: clipped to the file's size (possibly shorter / empty). */
    PartialRead read_partial_py(uint64_t offset, uint64_t length);

    /** Source::read_partial: exactly len bytes; the part past size() is one Gap. */
    PartialRead read_partial(uint64_t off, size_t len) override;

    /** Known zeros past EOF: turn the known-zero rule on for read_block_partial (see block_known).
     *  blocks[i] = block i's file offset, whether it is uncompressed (lsize == psize) and its block
     *  pointer checksum; file_size = the object's size. Not called = the plain read, byte for byte. */
    struct BlockEof {
        uint64_t file_off = 0;
        bool uncompressed = false;
        std::optional<raidz::CksumWords> cksum;
    };
    void set_eof_known(uint64_t file_size, std::vector<BlockEof> blocks);
    const EofKnownTally &eof_tally() const { return m_eof_tally; }

  private:
    std::vector<uint8_t> read_exact(int devidx, const SourcePtr &fh, uint64_t offset, uint64_t size);
    /** the plain read_block_partial (no known-zero rule), verbatim */
    PartialRead read_block_partial_base(size_t index);

    DraidConfig m_config;
    raidz::Children m_children;
    std::vector<DraidBlock> m_blocks;
    std::shared_ptr<const Perms> m_perms;
    std::vector<uint64_t> m_starts;
    uint64_t m_size = 0;
    std::vector<std::vector<DraidBlockRow>> m_rows;
    bool m_eof = false;
    uint64_t m_eof_size = 0;
    std::vector<BlockEof> m_eof_blocks;
    EofKnownTally m_eof_tally;
};

/** Known zeros past EOF: dissect.zfs DraidStream._read_block_eof_known_zero for one dRAID block (a
 *  block may span two rows, so the checksum is checked over the whole block). first_gaps: the plain
 *  read's gaps, block-relative. Every row is re-read with read_row_tolerant (no verifier) on
 *  known_zero_children of its known sectors (eof_known_sectors at file_off + abd_offset, the row's
 *  data_size). closable = first_gaps minus the re-read's unsolved gaps; served iff the re-read has
 *  no gap at all and the assembled psize bytes have the block pointer's checksum (fletcher4 or
 *  sha256). Not served and closable: oc.why / oc.closable say which gaps to mark. Call it only for
 *  an uncompressed block holding EOF. */
struct BlockKnown {
    raidz::KnownOutcome oc;
    std::vector<uint8_t> data;          /* served: the block's psize bytes */
    std::vector<raidz::RowResult> rows; /* served: each row's re-read result */
    std::vector<std::vector<std::pair<uint64_t, uint64_t>>> served; /* served: each row's rebuilt_out */
};
BlockKnown block_known(const std::vector<DraidBlockRow> &rows, const raidz::Children &children, uint64_t sector,
                       uint64_t psize, uint64_t file_off, uint64_t file_size,
                       const std::optional<raidz::CksumWords> &cksum,
                       const std::vector<std::pair<uint64_t, uint64_t>> &first_gaps);

/* ---- small helpers shared with the tests ---------------------------------------------------- */

/** f"{v:#x}" */
std::string py_hex(uint64_t v);
/** repr(sorted list of ints) */
std::string py_list(const std::vector<int> &v);
/** str(exc) of the Python exception the C++ one stands for (RAIDZError / OSError text). */
std::string py_exc_text(const std::exception &e);

/**
 * Elimination check: draid_stream.check_child_by_checksums. Does a child that no label identifies (placed
 * by elimination) carry THIS pool's bytes? Every block the child holds data for is read; each complete
 * one (no failure) with a checksum is compared with its block pointer's fletcher-4. verdict(): "failed"
 * (any mismatch), "verified" (>= 1 match, no mismatch), "unverifiable" (nothing checkable). Reads only.
 * checksums[i]: block i's four fletcher-4 words, or nullopt when the caller has none; a size different
 * from the stream's block count throws std::invalid_argument.
 */
struct ChildChecksumCheck {
    int child = -1;
    uint64_t n_blocks = 0, contributed = 0, checked = 0, verified = 0, failed = 0;
    std::vector<uint64_t> failed_blocks;
    uint64_t unchecked() const { return contributed - checked; }
    std::string verdict() const { return failed ? "failed" : verified ? "verified" : "unverifiable"; }
};
ChildChecksumCheck check_child_by_checksums(DraidStream &stream, int child,
                                            const std::vector<std::optional<std::array<uint64_t, 4>>> &checksums);

/** gpt_first_partition of the evaluation harness's dRAID reader: (offset, size) in bytes of GPT entry 0,
 *  read from the raw image "rb"; throws std::runtime_error with the Python's text. */
std::pair<uint64_t, uint64_t> gpt_first_partition(const std::string &image_path);

} // namespace draid
} // namespace tsk_raid

#endif
