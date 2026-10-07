/*
 * The Sleuth Kit
 *
 * Btrfs pool support -- a pool-layer-only port of a fork's BTRFS_POOL class
 * (RAID0/1/5/6/10 availability checking, RAID5/6 GF(2^8) parity
 * reconstruction, CSUM_TREE crc32c verification) onto the mainline TSKPool
 * framework, which -- unlike the old fork's TSK_POOL/TSK_POOL_INFO base --
 * is offset-aware: each member image carries its own TSK_OFF_T start
 * offset (img_t = pair<TSK_IMG_INFO*, TSK_OFF_T>), which real GPT-wrapped
 * multi-device images need. See BtrfsDevice::getOffset() and every
 * tsk_img_read() call site below for where that offset is actually applied
 * (the source fork had the *field* but hardcoded it to 0 and never added it
 * into any read -- that's the specific bug this port closes).
 *
 * Scope: pool layer only. No TSK_FS_INFO-conformant filesystem class, no
 * fls/icat/istat/fsstat/Autopsy/JNI support -- this class never builds a
 * FilesystemTree (TreeExaminer here only ever builds rootTree + chunkTree,
 * via initializeRootTree()). Reconstructing a RAID5/6 stripe
 * (getPhysicalAddress()/reconstructRaid56Stripe()) and indexing the
 * CSUM_TREE (CsumTreeExaminer) only ever need chunkTree/rootTree, never the
 * FS tree, which is why this restriction doesn't cost anything the pool
 * layer needs.
 *
 * This software is distributed under the Common Public License 1.0
 */
/** \@file Public C++ API for the Btrfs pool type. */
#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <ostream>
#include <string>
#include <vector>

#include "tsk_pool.hpp"
#include "btrfs_device.hpp"
#include "tsk/fs/btrfs/Basics/Basics.h"
#include "tsk/raid/partial.hpp"

namespace btrForensics {
    class SuperBlock;
    class TreeExaminer;
    class ChunkItem;
    class CsumTreeExaminer;
}

namespace tsk_raid {
    namespace btrfs {
        class Fs;
    }
}

class BtrfsPool : public TSKPool {
 public:
  explicit BtrfsPool(std::vector<img_t>&& imgs);

  // Not copyable (raw pointers to devices/examiner/superblock).
  BtrfsPool(const BtrfsPool&) = delete;
  BtrfsPool& operator=(const BtrfsPool&) = delete;

  ~BtrfsPool();

  ssize_t read(uint64_t address, char* buf, size_t buf_size) const
      noexcept final;

  //! Read `size` logical bytes starting at `logicalAddr`, resolving through
  //! the chunk tree (RAID0/1/5/6/10-aware) and, for every stripe actually
  //! read, verifying it against the CSUM_TREE (see verifyBlockChecksum()).
  //! Missing devices are zero-filled if `fillWithZeros` (the default) unless
  //! RAID5/RAID6 reconstruction can recover the real content instead.
  void readData(uint64_t logicalAddr, uint64_t size, std::vector<char>& buffer,
                bool fillWithZeros = true) const;

  //! Read `size` raw bytes at `offset` within the (already offset-adjusted)
  //! device identified by `deviceId`. Throws if no such device is part of
  //! this pool or the underlying tsk_img_read() fails/short-reads.
  void readRawData(uint64_t deviceId, uint64_t offset, uint64_t size,
                    std::vector<char>& buffer) const;

  BtrfsDevice* getDeviceByID(uint64_t) const;

  bool isChunkDataAvailable(const btrForensics::ChunkItem*) const;
  void printChunkInformation(std::ostream& os) const;
  void print(std::ostream& os) const;

  //! Verify the crc32c of every whole CSUM_BLOCK_SIZE-aligned block fully
  //! contained in [logicalAddr, logicalAddr + len) against the CSUM_TREE,
  //! appending any mismatch found to `checksumFailures`. Called from
  //! readData()'s post-read step for every stripe actually read (directly
  //! or via RAID5/6 reconstruction); a no-op if the CSUM_TREE index isn't
  //! ready yet (e.g. during the pool's own bootstrap) or doesn't support
  //! crc32c on this image, and silently skips any block the CSUM_TREE
  //! doesn't cover (metadata, holes, NODATACOW extents).
  void verifyBlockChecksum(uint64_t logicalAddr, const char* data, uint64_t len) const;

  //! Every crc32c mismatch found so far by verifyBlockChecksum(). Mutable
  //! because verifyBlockChecksum() is logically const w.r.t. pool identity
  //! (it's only ever called as a side effect of reading data).
  mutable std::vector<ChecksumFailure> checksumFailures;

  std::vector<BTRFSPhyAddr> getPhysicalAddress(uint64_t) const;
  uint64_t getChunkLogicalAddr(uint64_t) const;

  // ---- the RAID reader contract (tsk/raid) over this pool ----
  //
  // read_partial() reads the pool's logical address space through
  // tsk_raid's Btrfs ChunkStream (the port of dissect.btrfs's
  // ChunkStream.read_partial, tsk/raid/btrfs_chunk.hpp), built lazily over
  // this pool's FSUUID-matching members: exactly `len` bytes, every
  // unrecoverable sub-range a Gap (never an unmarked placeholder zero),
  // every parity-rebuilt range a Rebuilt with its csum-tree verdict. The
  // old read()/readData() API above is unchanged in behaviour (its
  // fillWithZeros placeholder stays what it was for the old tools); there
  // is no fillWithZeros switch here. Throws std::runtime_error if the pool
  // cannot be opened this way (e.g. a chunk missing more devices than its
  // profile tolerates, in Dissect's words).
  tsk_raid::PartialRead read_partial(uint64_t logical, size_t len) const;
  //! The same logical address space as a tsk_raid::Source.
  tsk_raid::SourcePtr logicalSource() const;
  //! End of the last chunk (the logical address space's extent).
  uint64_t logicalSize() const;
  //! The 4096 raw bytes of the superblock the logical reader selected
  //! (highest generation across the members, as dissect.btrfs selects it).
  std::vector<uint8_t> logicalSuperblock() const;

  btrForensics::SuperBlock* getSuperblock() const { return _superblock; }
  //! FSUUID string (as SuperBlock::UUID::encode() renders it) of this pool.
  const std::string& getFSUUIDString() const { return pool_guid; }

  //! Root/chunk tree examiner (pool-layer scope: no FS tree -- see class
  //! comment). Exposed for tools (e.g. tsk_pool_verify) that need to walk
  //! the chunk/root trees directly.
  btrForensics::TreeExaminer* examiner;

  uint16_t no_all_devices;       //!< Number of devices the superblock says this pool has.
  uint16_t no_available_devices;  //!< Number of member devices actually offered (and FSUUID-matched).
  std::string pool_guid;          //!< FSUUID string, set from the first successfully-parsed member.

 private:
  //! Reconstruct a single missing RAID5/RAID6 data stripe from its row
  //! siblings (other data stripes, and parity P/Q where available). See
  //! the .cpp for the full contract; unchanged from the source fork besides
  //! the offset fix applied by readRawData().
  bool reconstructRaid56Stripe(const std::vector<BTRFSPhyAddr>& addresses,
                                uint64_t size, std::vector<char>& out) const;

  std::vector<BtrfsDevice*> _devices;
  btrForensics::SuperBlock* _superblock;

  //! Members actually used (normally _members; a raw split image whose
  //! segments are each a member device of this pool is expanded into one
  //! entry per segment, opened here and closed in the destructor -- this is
  //! how `fls/icat/istat -P btrfs -B 1 dev0.img dev1.img ...` reaches every
  //! device without a tool change).
  std::vector<img_t> _expandedMembers;
  std::vector<TSK_IMG_INFO*> _ownedImages;

  tsk_raid::btrfs::Fs &raidFs() const;
  mutable std::mutex _raidLock;
  mutable std::unique_ptr<tsk_raid::btrfs::Fs> _raidFs;

  //! Indexes the CSUM_TREE and provides crc32c; nullptr until construction
  //! reaches that point (verifyBlockChecksum() no-ops until it's set).
  btrForensics::CsumTreeExaminer* _csumExaminer;
};
