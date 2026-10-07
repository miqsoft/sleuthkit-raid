#ifndef BASICS_H
#define BASICS_H

#define BLOCK_FLAG_DATA         0x001
#define BLOCK_FLAG_SYSTEM       0x002
#define BLOCK_FLAG_METADATA     0x004
#define BLOCK_FLAG_RAID0        0x008
#define BLOCK_FLAG_RAID1        0x010
#define BLOCK_FLAG_DUPLICATE    0x020
#define BLOCK_FLAG_RAID10       0x040
#define BLOCK_FLAG_RAID5        0x080
#define BLOCK_FLAG_RAID6        0x100
#define BLOCK_FLAG_RAID1C3      0x200
#define BLOCK_FLAG_RAID1C4      0x400
#define BTRFS_NUM_BACKUP_ROOTS 4

#include "Exceptions.h"
#include "Enums.h"
#include "BtrfsKey.h"
#include "BtrfsHeader.h"
#include "ItemHead.h"
#include "BtrfsItem.h"
#include "KeyPtr.h"

#include "InodeData.h"
#include "InodeItem.h"
#include "RootItem.h"
#include "RootRef.h"

#include "InodeRef.h"
#include "DevData.h"
#include "DirItem.h"

#include "ExtentData.h"
#include "ChunkItem.h"
#include "ExtentItem.h"
#include "BlockGroupItem.h"

#include "ChecksumItem.h"
#include "UnknownItem.h"
#include "../../../../tools/fiwalk/src/sha2.h"

typedef struct BTRFSPhyAddr{
    uint64_t offset;
    uint16_t device;
    //! Chunk type flags (BLOCK_FLAG_*) this address was computed from.
    //! Only populated/used by the RAID5/RAID6 path; 0 (unused) for the
    //! single/RAID0/RAID1/RAID10 branches, which never inspect it.
    uint64_t type = 0;
    //! RAID5/RAID6 row role of this address: 0..(ndata-1) identifies which
    //! data stripe slot this is, ndata marks the P parity stripe, and
    //! ndata+1 marks the Q parity stripe (RAID6 only). Unused otherwise.
    uint16_t role = 0;
    //! stripe_len of the chunk item this address was computed from, and the
    //! chunk's logical start (set by getChunkAddr() for every profile), so a
    //! reader never has to assume a constant stripe length.
    uint64_t stripeLength = 0;
    uint64_t chunkLogical = 0;
} BTRFSPhyAddr;

//! A single crc32c mismatch detected by BtrfsPool::verifyBlockChecksum():
//! the CSUM_TREE said `expected`, but the 4K block actually read back (via
//! BtrfsPool::readData(), direct or RAID5/6-reconstructed) hashed to
//! `actual`.
typedef struct ChecksumFailure {
    uint64_t logicalAddr; //!< Logical byte address of the start of the 4K block.
    uint32_t expected;    //!< crc32c value stored in the CSUM_TREE.
    uint32_t actual;      //!< crc32c value computed over the data actually read.
} ChecksumFailure;

typedef struct btrfs_root_backup {
    uint64_t tree_root;
    uint64_t tree_root_gen;

    uint64_t chunk_root;
    uint64_t chunk_root_gen;

    uint64_t extent_root;
    uint64_t extent_root_gen;

    uint64_t fs_root;
    uint64_t fs_root_gen;

    uint64_t dev_root;
    uint64_t dev_root_gen;

    uint64_t csum_root;
    uint64_t csum_root_gen;

    uint64_t total_bytes;
    uint64_t bytes_used;
    uint64_t num_devices;
    uint64_t unused_64[4];

    uint8_t tree_root_level;
    uint8_t chunk_root_level;
    uint8_t extent_root_level;
    uint8_t fs_root_level;
    uint8_t dev_root_level;
    uint8_t csum_root_level;
} btrfs_root_backup;

#endif

