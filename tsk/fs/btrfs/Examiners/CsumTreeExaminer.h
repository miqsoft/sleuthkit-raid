//! \file
//! \author RAID/BTRFS forensics work
//!
//! Header file of class CsumTreeExaminer.
//!
//! Before this class, btrfs support in this code base had ZERO CSUM_TREE / crc32c
//! verification anywhere: EXTENT_CSUM items were parsed only as opaque
//! UnknownItem blobs (see LeafNode.cpp's default case prior to this change),
//! and nothing in BtrfsPool::readData() ever checked read-back data against
//! them. This is a real gap relative to Hilgert et al.'s 2018 description of
//! multi-device Btrfs forensic support, which explicitly discusses CSUM_TREE
//! verification as part of the analysis. This class (together with
//! ChecksumItem and BtrfsPool::verifyBlockChecksum()) is the first CSUM_TREE
//! support of any kind in this code base.

#ifndef CSUM_TREE_EXAMINER_H
#define CSUM_TREE_EXAMINER_H

#include <vector>
#include <cstdint>
#include <cstddef>
#include <tsk/libtsk.h>
#include "../Basics/Basics.h"
#include "../Trees/Trees.h"

class BtrfsPool;

namespace btrForensics {
    class TreeExaminer;

    //! Locates and indexes the btrfs CSUM_TREE (the tree of per-4K-block
    //! data checksums) and provides both a lookup of the checksum expected
    //! for a given logical block and the actual crc32c implementation used
    //! to verify blocks read via BtrfsPool::readData().
    //!
    //! Construction is best-effort: if the CSUM_TREE root can't be located
    //! or its content can't be parsed (e.g. this image predates a proper
    //! commit, or is itself damaged), this class just leaves itself in an
    //! "unsupported" state rather than throwing -- callers must check
    //! isCrc32cSupported() (or simply rely on getExpectedChecksum() always
    //! returning false in that case) rather than assume construction success
    //! implies verification is possible.
    class CsumTreeExaminer {
    public:
        static const uint64_t CSUM_TREE_OBJECTID = 7; //!< Root tree's objId for the CSUM_TREE's ROOT_ITEM.
        static const uint32_t CSUM_BLOCK_SIZE = ChecksumItem::BLOCK_SIZE; //!< Fixed btrfs csum granularity (4096).
        static const uint16_t BTRFS_CSUM_TYPE_CRC32C = 0; //!< The only checksum algorithm this class interprets.

        //! \param pool The pool to read tree nodes from (via pool->readData()).
        //! \param rootTreeExaminer The already-initialized TreeExaminer whose
        //!        rootTree (tree of tree roots) is searched for the CSUM_TREE's
        //!        ROOT_ITEM. Must have its rootTree already built
        //!        (i.e. call this after TreeExaminer::initializeRootTree()).
        CsumTreeExaminer(BtrfsPool* pool, const TreeExaminer* rootTreeExaminer);
        ~CsumTreeExaminer();

        //! True if the superblock declares BTRFS_CSUM_TYPE_CRC32C *and* a
        //! CSUM_TREE was successfully located and indexed. False means
        //! getExpectedChecksum() will always return false (nothing to check).
        bool isCrc32cSupported() const { return supported; }

        //! Look up the checksum stored in the CSUM_TREE for the 4K block
        //! starting at `logicalAddr` (must be CSUM_BLOCK_SIZE-aligned).
        //!
        //! \param logicalAddr Logical byte address of the start of a 4K block.
        //! \param expected Set to the stored crc32c value on success.
        //! \return true if a CSUM_TREE entry covers this block (so `expected`
        //!         was filled in); false if not -- which is the normal,
        //!         non-error case for metadata blocks, holes, and NODATACOW
        //!         extents, none of which are ever indexed in the CSUM_TREE.
        bool getExpectedChecksum(uint64_t logicalAddr, uint32_t& expected) const;

        //! Compute the crc32c checksum of a buffer using btrfs's convention.
        //!
        //! Empirically derived (see CsumTreeExaminer.cpp for the derivation
        //! log) against real CSUM_TREE entries from a known-good, non-
        //! degraded btrfs image: reflected CRC-32C (Castagnoli, polynomial
        //! 0x1EDC6F41 / reflected 0x82F63B78), seeded with 0xFFFFFFFF, with a
        //! final XOR of 0xFFFFFFFF -- i.e. the same convention as the SSE4.2
        //! CRC32 instruction / Linux kernel crc32c() / the "standard" CRC-32C
        //! used by iSCSI and SCTP. This was verified to reproduce all 8
        //! checksums independently spot-checked from a real 5MB known-content
        //! file's CSUM_TREE entry before being trusted for use here.
        static uint32_t crc32c(const void* data, size_t len);

    private:
        struct CsumRange {
            uint64_t start;                    //!< First logical byte covered.
            std::vector<uint32_t> checksums;   //!< checksums[i] covers [start + i*CSUM_BLOCK_SIZE, start + (i+1)*CSUM_BLOCK_SIZE).
        };

        bool supported;
        const BtrfsNode* csumRoot; //!< Root node of the CSUM_TREE (owned by this examiner); nullptr if not found.
        std::vector<CsumRange> ranges; //!< Sorted by `start`; built once at construction.

        //! Locate the CSUM_TREE root and walk it, filling in `ranges`.
        //! Any failure along the way (root not found, tree unparsable, ...)
        //! leaves `supported` false and `ranges` empty rather than throwing.
        void buildIndex(BtrfsPool* pool, const TreeExaminer* rootTreeExaminer);
    };
}

#endif
