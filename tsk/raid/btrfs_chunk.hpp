/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * Btrfs: the C++ port of dissect.btrfs
 * (dissect/btrfs/stream.py ChunkStream + read_partial, dissect/btrfs/tree.py BTree/Cursor, and
 * the parts of dissect/btrfs/btrfs.py the harness's file-mode reader uses: superblock selection, chunk
 * tree, root tree, default subvolume, path lookup, inode size, file extents, csum tree).
 *
 * Purely additive header (not one of the frozen contract headers); used by
 * tsk/raid/btrfs_raid.cpp (the backend), tsk/pool/btrfs_pool.cpp (BtrfsPool::read_partial) and
 * test/raid/test_btrfs.cpp.
 *
 * Member reads follow the Python file-object semantics the Dissect reader runs on under the
 * evaluation harness (raidcorpusgen/badrange.py's MapfileFlakyFile over an image opened "rb"):
 *   - a read overlapping any range the member's ddrescue mapfile does not mark finished raises
 *     (here: OsError) with badrange's own message
 *     "simulated bad sector: read [s:e) overlaps [bs:be)";
 *   - a read past the end of the image is SHORT (fewer bytes), not an error;
 *   - any other unreadable byte (an I/O error of the image itself) raises OsError(reason).
 *
 * Where this port deliberately differs from the Python, the code says so ("DIFFERS:").
 */
#ifndef TSK_RAID_BTRFS_CHUNK_HPP
#define TSK_RAID_BTRFS_CHUNK_HPP

#include "member.hpp"
#include "mix_identity.hpp"
#include "partial.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace tsk_raid {
namespace btrfs {

/* c_btrfs.BTRFS_BLOCK_GROUP */
enum : uint64_t {
    BG_DATA = 0x0001,
    BG_SYSTEM = 0x0002,
    BG_METADATA = 0x0004,
    BG_RAID0 = 0x0008,
    BG_RAID1 = 0x0010,
    BG_DUP = 0x0020,
    BG_RAID10 = 0x0040,
    BG_RAID5 = 0x0080,
    BG_RAID6 = 0x0100,
    BG_RAID1C3 = 0x0200,
    BG_RAID1C4 = 0x0400,
};
constexpr uint64_t BG_PROFILE_MASK =
    BG_RAID0 | BG_RAID1 | BG_RAID1C3 | BG_RAID1C4 | BG_RAID5 | BG_RAID6 | BG_DUP | BG_RAID10;
constexpr uint64_t BG_RAID56_MASK = BG_RAID5 | BG_RAID6;
constexpr uint64_t BG_RAID1_MASK = BG_RAID1 | BG_RAID1C3 | BG_RAID1C4;
constexpr uint64_t BG_STRIPE_MASK = BG_RAID0 | BG_RAID10 | BG_RAID56_MASK;

/* "SINGLE", "RAID0", "RAID1", "RAID1C3", "RAID1C4", "DUP", "RAID10", "RAID5", "RAID6" */
std::string profile_name(uint64_t type);
/* "DATA", "METADATA", "SYSTEM", "DATA|METADATA", ... */
std::string block_group_kind(uint64_t type);

/* Python's f"{v:#x}" */
std::string hex(uint64_t v);
/* uuid.UUID(bytes=...) str(): 8-4-4-4-12 lowercase */
std::string uuid_str(const uint8_t *b16);

/* dissect.btrfs.exceptions.Error */
class Error : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/* OSError raised by a member file object (bad sector / I/O error / short read where the Dissect
 * code turns a short read into an OSError). */
class OsError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/* A metadata (tree node) read that had a Gap: metadata is right or absent, never placeholder. */
class MetadataError : public std::runtime_error {
  public:
    MetadataError(uint64_t off, uint64_t len, const std::string &reason);
    uint64_t off, len;
    std::string reason;
};

/* One member image as the Python file object the Dissect reader reads. */
class Device {
  public:
    explicit Device(SourcePtr src, std::string name = "");
    /* fh.seek(off); fh.read(len): the bytes (short at the end of the image), or throws OsError */
    std::vector<uint8_t> read(uint64_t off, size_t len) const;
    const std::string &name() const { return m_name; }
    SourcePtr source() const { return m_src; }

  private:
    SourcePtr m_src;
    const MemberSource *m_member; /* non-null when m_src is a MemberSource (mapfile semantics) */
    std::string m_name;
};
using DevicePtr = std::shared_ptr<Device>;

struct Stripe {
    DevicePtr dev; /* nullptr: the device is missing */
    uint64_t offset;
    uint64_t devid;
    std::string dev_uuid;
};

struct Chunk {
    uint64_t offset;
    uint64_t length;
    uint64_t stripe_length; /* from the chunk item, never a constant */
    uint64_t type;
    uint16_t num_stripes;
    uint16_t sub_stripes;
    uint16_t data_stripes;
    std::vector<Stripe> stripes;
    /* Chunk.beyond_tolerance (dissect.btrfs, an examiner's opt-in): more of this chunk's devices
     * are missing than its profile tolerates. Only ever set when the stream was opened with
     * allow_missing_beyond_tolerance; a stripe of such a chunk with no surviving copy raises Error
     * on read (a Gap in read_partial) instead of being substituted. */
    bool beyond_tolerance = false;
};

/* (ncopies, nparity, tolerated_failures) of BTRFS_RAID_ATTRIBUTES; throws Error on an unknown
 * profile combination (Python: KeyError) */
void raid_attributes(uint64_t type, int &ncopies, int &nparity, int &tolerated);

/* The csum-tree side ChunkStream._verify_rebuilt calls into (Btrfs.verify_data_sector etc.). */
class CsumVerifier {
  public:
    virtual ~CsumVerifier() = default;
    virtual uint32_t sector_size() const = 0;
    /* true/false match/mismatch; nullopt: cannot be checked. May throw (a damaged csum tree). */
    virtual std::optional<bool> verify_data_sector(uint64_t logical, const uint8_t *data, size_t len) = 0;
    virtual std::string csum_unverified_reason(uint64_t logical) = 0;
};

/* PARTIAL_SUBBLOCK_SIZES */
extern const uint64_t PARTIAL_SUBBLOCK_SIZES[2];
/* REBUILD_CSUM_MISMATCH */
extern const char *const REBUILD_CSUM_MISMATCH;

/* dissect.btrfs.stream.ChunkStream: the logical address space over the chunks. */
class ChunkStream : public Source {
  public:
    ChunkStream() = default;
    /* ChunkStream.add: `item` is the raw btrfs_chunk (48 + 32 * num_stripes bytes); devices by
     * devid. Throws Error "Missing stripe disk for chunk offset ..." beyond tolerance. */
    void add(uint64_t offset, const uint8_t *item, size_t item_len, const std::map<uint64_t, DevicePtr> &devices);
    /* Add an already-built chunk (unit tests: synthetic chunk layouts). Same tolerance check. */
    void add_chunk(Chunk c);

    /* end of the last chunk (Dissect's stream has no size; reads past it are Gaps) */
    uint64_t size() const override;
    PartialRead read_partial(uint64_t off, size_t len) override { return read_partial(off, len, true); }
    PartialRead read_partial(uint64_t off, size_t len, bool verify_csum);
    std::string describe() const override { return "btrfs ChunkStream"; }

    /* Strict read for metadata (tree nodes, csum items): read_partial without the csum pass; a
     * single Gap throws MetadataError(off, len, first reason). */
    std::vector<uint8_t> read_strict(uint64_t off, size_t len);

    void set_verifier(CsumVerifier *v) { m_verifier = v; }
    /* Btrfs(..., allow_missing_beyond_tolerance=True) (dissect.btrfs, opt-in; default off:
     * add() still throws for a chunk beyond its profile's tolerance). Set before add(). */
    void set_allow_missing_beyond_tolerance(bool v) { m_allow_beyond = v; }
    bool allow_missing_beyond_tolerance() const { return m_allow_beyond; }
    const std::vector<Chunk> &chunks() const { return m_chunks; }
    /* the chunk containing `logical`, or nullptr */
    const Chunk *chunk_at(uint64_t logical) const;

  private:
    std::vector<Rebuilt> verify_rebuilt(uint64_t offset, size_t length, std::vector<uint8_t> &buf,
                                        std::vector<Gap> &failures, const std::vector<Rebuilt> &recovered);
    std::vector<Chunk> m_chunks;
    std::vector<uint64_t> m_offsets;
    CsumVerifier *m_verifier = nullptr;
    bool m_allow_beyond = false;
};

/* -------------------------------------------------------------------------------- the FS side */

struct Key {
    uint64_t objectid;
    uint8_t type;
    uint64_t offset;
};

enum : uint8_t {
    INODE_ITEM_KEY = 1,
    INODE_REF_KEY = 12,
    DIR_ITEM_KEY = 84,
    DIR_INDEX_KEY = 96,
    EXTENT_DATA_KEY = 108,
    EXTENT_CSUM_KEY = 128,
    ROOT_ITEM_KEY = 132,
    CHUNK_ITEM_KEY = 228,
};
constexpr uint64_t ROOT_TREE_DIR_OBJECTID = 6;
constexpr uint64_t CSUM_TREE_OBJECTID = 7;
constexpr uint64_t FS_TREE_OBJECTID = 5;
constexpr uint64_t FIRST_CHUNK_TREE_OBJECTID = 256;
constexpr uint64_t EXTENT_CSUM_OBJECTID = 0xFFFFFFFFFFFFFFF6ULL; /* -10 */

struct Superblock {
    std::vector<uint8_t> raw; /* the 4096 bytes as read */
    uint8_t fsid[16];
    uint64_t bytenr, generation, root, chunk_root, total_bytes, num_devices;
    uint32_t sectorsize, nodesize, stripesize, sys_chunk_array_size;
    uint16_t csum_type;
    uint64_t devid;
    uint8_t dev_uuid[16];
    std::string label;
    static Superblock parse(const std::vector<uint8_t> &raw);
};

/* dissect.btrfs.stream.Extent */
struct Extent {
    uint8_t compression;
    uint8_t encryption;
    uint64_t disk_offset;
    uint64_t disk_length;
    uint64_t offset;
    uint64_t length;
};

struct Inode {
    uint64_t tree_root; /* the subvolume tree holding it */
    uint64_t subvol;
    uint64_t inum;
    uint64_t size;
    uint32_t mode;
};

class Fs;

struct Node {
    std::vector<uint8_t> raw;
    uint32_t nritems;
    uint8_t level;
};
using NodeP = std::shared_ptr<const Node>;

/* dissect.btrfs.tree.Cursor (search / iter / next exactly as tree.py) */
class Cursor {
  public:
    Cursor(Fs &fs, uint64_t root);
    void reset();
    bool search(std::optional<uint64_t> objectid, std::optional<uint8_t> type, std::optional<uint64_t> offset);
    /* next leaf item; false at the end (Python: ValueError "Reached end") */
    bool next();
    Key key() const;               /* key of the current leaf item */
    std::vector<uint8_t> data() const; /* data of the current leaf item */
    uint32_t item_size() const;
    bool valid() const { return m_index.has_value() && m_node; }

  private:
    void push(uint64_t address);
    void pop();
    bool next_node();
    Key read_key(int64_t index) const;
    uint64_t blockptr(int64_t index) const;
    Fs &m_fs;
    uint64_t m_root;
    NodeP m_node;
    std::optional<int64_t> m_index;
    std::vector<std::pair<NodeP, std::optional<int64_t>>> m_path;
};

int cmp_key(const Key &k, std::optional<uint64_t> objectid, std::optional<uint8_t> type, std::optional<uint64_t> offset);

/* dissect.btrfs.btrfs.Btrfs (the parts used here) */
class Fs : public CsumVerifier {
  public:
    /* Btrfs(fhs): members in the caller's order (the harness's --images order). Throws Error /
     * OsError / MetadataError / std::runtime_error as the Python constructor raises.
     * Member-set identity: Btrfs(fhs, configuration=) of dissect.btrfs (member_set.py): the members
     * are grouped by configuration ID, one is selected, verified
     * against the anchor and deduplicated (newest generation wins); a refusal throws
     * mix::MemberSetError. member_set() discloses the outcome. */
    explicit Fs(std::vector<DevicePtr> members, bool allow_missing_beyond_tolerance = false,
                const std::optional<std::string> &configuration = std::nullopt);
    ~Fs() override;
    Fs(const Fs &) = delete;
    Fs &operator=(const Fs &) = delete;

    std::shared_ptr<ChunkStream> stream() { return m_stream; }
    const Superblock &sb() const { return m_sb; }
    const std::vector<Superblock> &member_superblocks() const { return m_member_sbs; }
    const std::map<uint64_t, DevicePtr> &devices() const { return m_devices; }
    uint64_t default_subvolume() const { return m_default_subvol; }

    /* Btrfs.get(path) */
    Inode get(const std::string &path);
    /* INode.extents(); nullopt where Dissect's is None (inline data, or a size-0 inode) */
    std::optional<std::vector<Extent>> extents(const Inode &ino);

    /* tree access */
    NodeP read_node(uint64_t address);
    uint64_t tree_root(uint64_t objectid); /* Btrfs._open_tree(objectid).root_offset */
    /* BTree.find: throws std::out_of_range (Python KeyError) when absent */
    std::pair<Key, std::vector<uint8_t>> find(uint64_t root, std::optional<uint64_t> objectid,
                                              std::optional<uint8_t> type, std::optional<uint64_t> offset);

    /* CsumVerifier (Btrfs.data_csum / verify_data_sector / csum_unverified_reason) */
    uint32_t sector_size() const override { return m_sb.sectorsize; }
    std::optional<bool> verify_data_sector(uint64_t logical, const uint8_t *data, size_t len) override;
    std::string csum_unverified_reason(uint64_t logical) override;
    std::optional<std::vector<uint8_t>> data_csum(uint64_t logical);

    /* Btrfs.root: the default subvolume's root directory (size/mode not loaded) */
    Inode root_inode();
    /* INode.iterdir() without "." and "..", in DIR_INDEX order. Each entry's Inode carries only
     * tree_root / subvol / inum (Dissect reads the inode item lazily, on ino.mode / ino.size);
     * dtype is the dir_item type (BTRFS_FT_*; 2 for a subvolume root). */
    struct DirEntry {
        std::string name;
        Inode ino;
        uint8_t dtype;
    };
    std::vector<DirEntry> iterdir(const Inode &dir);
    /* INode.inode: the inode item -> ino.size / ino.mode (throws as BTree.find) */
    void load_inode(Inode &ino);
    /* INode.open().read(size): the inline item decoded, or the ExtentStream (sparse zeros,
     * compressed extents decoded); every data read is strict (a Gap raises Error(reason)). */
    std::vector<uint8_t> read_inode(const Inode &ino);

    /* [[off, len, reason]] of every metadata read that had a Gap (StrictPartialView's list) */
    const std::vector<Gap> &metadata_failures() const { return m_meta_failures; }

    /* the member-set identity (its meta keys) and, per placed input, how its
     * membership was verified ("sys_chunk_array" / "chunk_tree_dev_item" / "unverified(...)") */
    const mix::Info &member_set() const { return m_member_set; }
    /* superblock fallback: {input: reason} of the inputs whose superblock came from a mirror copy (the primary
     * at 64 KiB unreadable), and of the inputs none of whose copies could be read (absent devices,
     * excluded member_metadata_unreadable) -- dissect.btrfs Btrfs.superblock_fallback / _unreadable */
    const std::map<int, std::string> &superblock_fallback() const { return m_superblock_fallback; }
    const std::map<int, std::string> &superblock_unreadable() const { return m_superblock_unreadable; }
    const std::map<int, std::string> &member_verification() const { return m_member_verification; }

  private:
    void initialize_chunks();
    std::map<uint64_t, std::string> chunk_tree_dev_items(); /* devid -> dev_uuid hex (DEV_ITEMs) */
    mix::Info m_member_set;
    std::map<int, std::string> m_member_verification;
    std::map<int, std::string> m_superblock_fallback, m_superblock_unreadable;
    Superblock m_sb;
    std::vector<Superblock> m_member_sbs;
    std::vector<DevicePtr> m_members;
    std::map<uint64_t, DevicePtr> m_devices;
    std::shared_ptr<ChunkStream> m_stream;
    std::map<uint64_t, NodeP> m_node_cache;
    std::map<uint64_t, uint64_t> m_tree_roots;
    uint64_t m_default_subvol = 0;
    std::vector<Gap> m_meta_failures;
    /* _csum_item_cache: (first, n, item_bytes) */
    bool m_csum_cache_valid = false;
    uint64_t m_csum_first = 0, m_csum_n = 0;
    std::vector<uint8_t> m_csum_bytes;
};

/* f"{type(e).__name__}: {e}" as the Dissect shims format an exception, for the C++ exception
 * this port raises where Dissect raises that type (Error, OSError, KeyError, NotImplementedError,
 * ValueError, zlib's error; anything else RuntimeError) */
std::string py_exc(const std::exception &e);
/* str(BTRFS_BLOCK_GROUP(type)), e.g. "BTRFS_BLOCK_GROUP.DATA|RAID0" */
std::string block_group_str(uint64_t type);
/* stream.decode_extent (zlib ported; LZO / ZSTD raise NotImplemented: not ported) */
std::vector<uint8_t> decode_extent(const std::vector<uint8_t> &buf, uint8_t compression, uint8_t encryption);

/* crc32c (Castagnoli), dissect.util.hash.crc32c.crc32c (init ~0, final ~) */
uint32_t crc32c(const uint8_t *data, size_t len);
/* btrfs name hash: (crc32c.update(1, name) ^ 0xFFFFFFFF), i.e. the kernel's crc32c(~1, ...) */
uint32_t name_hash(const std::string &name);

} // namespace btrfs
} // namespace tsk_raid

#endif
