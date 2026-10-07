//! \file
//! \author RAID/BTRFS forensics work
//!
//! Implementation of class CsumTreeExaminer.
//!
//! ---------------------------------------------------------------------
//! Empirical derivation of the crc32c convention (see crc32c() below):
//!
//! Dumped the real CSUM_TREE of a pristine, non-degraded raid1pool test
//! fixture (mkfs.btrfs-produced) via a throwaway probe built against this
//! extension's own BtrfsPool/TreeExaminer/ItemHead classes, and independently
//! via `btrfs inspect-internal dump-tree -t csum`. Both agreed: a single
//! EXTENT_CSUM item, key.offset == 88145920, dataSize == 5120 bytes
//! (== 1280 * 4-byte entries), covering the pool's known_content.bin
//! (5,242,880 bytes == 1280 * 4096).
//!
//! Extracted that same file's bytes back out via this extension's own `icat -P`
//! (i.e. through the exact BtrfsPool::readData() path being instrumented
//! here) and tried all 4 combinations of {init 0, init 0xFFFFFFFF} x
//! {no final XOR, final XOR 0xFFFFFFFF} against the reflected CRC-32C
//! (Castagnoli) polynomial for the first stored checksum (0x148cc809):
//!
//!   init=0          xorout=none        -> 0x8c758980  (no match)
//!   init=0          xorout=0xFFFFFFFF  -> 0x738a767f  (no match)
//!   init=0xFFFFFFFF xorout=none        -> 0xeb7337f6  (no match)
//!   init=0xFFFFFFFF xorout=0xFFFFFFFF  -> 0x148cc809  MATCH
//!
//! Then independently re-verified against the next 7 stored entries
//! (0x0582460b, 0xb8e32e9f, 0x883ec544, 0x3804f45c, 0xcf138451, 0x3348bcf2,
//! 0x35247b54) computed over the corresponding 4096-byte blocks of the
//! extracted file: all 7 matched exactly with init=0xFFFFFFFF/xorout=
//! 0xFFFFFFFF and none matched with any other combination.
//!
//! Conclusion: btrfs's on-disk crc32c is the standard/textbook CRC-32C
//! (Castagnoli) -- same convention as the SSE4.2 CRC32 instruction and the
//! Linux kernel's crc32c() -- with no non-standard init/xorout quirks.
//! ---------------------------------------------------------------------

#include <stdexcept>
#include <algorithm>
#include "CsumTreeExaminer.h"
#include "TreeExaminer.h"
#include "Functions.h"
#include "../../../pool/btrfs_pool.hpp"

using namespace std;

namespace {
    //! Reflected CRC-32C (Castagnoli) lookup table, generator polynomial
    //! 0x1EDC6F41 (reflected: 0x82F63B78). Built once, lazily, on first use.
    struct Crc32cTable {
        uint32_t table[256];
        Crc32cTable() {
            const uint32_t poly = 0x82F63B78u;
            for (uint32_t i = 0; i < 256; i++) {
                uint32_t c = i;
                for (int k = 0; k < 8; k++)
                    c = (c & 1) ? (poly ^ (c >> 1)) : (c >> 1);
                table[i] = c;
            }
        }
    };
    const Crc32cTable crc32cTable;
}

namespace btrForensics {

    //! See file-level comment for the empirical derivation of this
    //! convention (init 0xFFFFFFFF, reflected Castagnoli polynomial,
    //! final XOR 0xFFFFFFFF).
    uint32_t CsumTreeExaminer::crc32c(const void* data, size_t len)
    {
        const uint8_t* bytes = static_cast<const uint8_t*>(data);
        uint32_t crc = 0xFFFFFFFFu;
        for (size_t i = 0; i < len; i++)
            crc = crc32cTable.table[(crc ^ bytes[i]) & 0xff] ^ (crc >> 8);
        return crc ^ 0xFFFFFFFFu;
    }

    CsumTreeExaminer::CsumTreeExaminer(BtrfsPool* pool, const TreeExaminer* rootTreeExaminer)
        :supported(false), csumRoot(nullptr)
    {
        buildIndex(pool, rootTreeExaminer);
    }

    CsumTreeExaminer::~CsumTreeExaminer()
    {
        if (csumRoot != nullptr)
            delete csumRoot;
    }

    void CsumTreeExaminer::buildIndex(BtrfsPool* pool, const TreeExaminer* rootTreeExaminer)
    {
        try {
            if (pool->getSuperblock()->getCsumType() != BTRFS_CSUM_TYPE_CRC32C) {
                // Some other checksum algorithm (xxhash/sha256/blake2) is in
                // use on this filesystem; this class only knows crc32c, so
                // leave itself unsupported rather than misinterpret the
                // stored digests.
                return;
            }

            const BtrfsItem* foundItem = nullptr;
            bool found = rootTreeExaminer->treeSearchById(rootTreeExaminer->rootTree, CSUM_TREE_OBJECTID,
                [&foundItem](const LeafNode* leaf, uint64_t targetId) {
                    return searchForItem(leaf, targetId, ItemType::ROOT_ITEM, foundItem);
                });

            if (!found) {
                // No CSUM_TREE ROOT_ITEM in the root tree at all -- nothing
                // to index. Not necessarily an error (e.g. a stripped-down
                // or heavily damaged root tree), just means verification
                // can't happen.
                return;
            }

            const RootItem* rootItm = static_cast<const RootItem*>(foundItem);
            uint64_t blkNum = rootItm->getBlockNumber();

            vector<char> headerArr;
            pool->readData(blkNum, BtrfsHeader::SIZE_OF_HEADER, headerArr);
            BtrfsHeader* header = new BtrfsHeader(TSK_LIT_ENDIAN, (uint8_t*)headerArr.data());
            uint64_t itemOffset = blkNum + BtrfsHeader::SIZE_OF_HEADER;

            if (header->isLeafNode())
                csumRoot = new LeafNode(pool, header, TSK_LIT_ENDIAN, itemOffset);
            else
                csumRoot = new InternalNode(pool, header, TSK_LIT_ENDIAN, itemOffset);

            vector<const BtrfsItem*> csumItems;
            rootTreeExaminer->treeTraverse(csumRoot, [&csumItems](const LeafNode* leaf) {
                filterItems(leaf, ItemType::EXTENT_CSUM, csumItems);
            });

            ranges.reserve(csumItems.size());
            for (auto item : csumItems) {
                const ChecksumItem* csumItem = static_cast<const ChecksumItem*>(item);
                CsumRange range;
                range.start = item->itemHead->key.offset;
                range.checksums = csumItem->checksums;
                ranges.push_back(std::move(range));
            }

            std::sort(ranges.begin(), ranges.end(),
                [](const CsumRange& a, const CsumRange& b) { return a.start < b.start; });

            supported = true;
        } catch (...) {
            // Any parsing failure (damaged tree, unexpected structure, ...)
            // degrades to "no verification possible" rather than taking
            // down BtrfsPool construction with it.
            supported = false;
        }
    }

    bool CsumTreeExaminer::getExpectedChecksum(uint64_t logicalAddr, uint32_t& expected) const
    {
        if (!supported || ranges.empty())
            return false;
        if (logicalAddr % CSUM_BLOCK_SIZE != 0)
            return false; // caller contract: block-aligned queries only.

        // Find the last range with start <= logicalAddr.
        auto it = std::upper_bound(ranges.begin(), ranges.end(), logicalAddr,
            [](uint64_t addr, const CsumRange& r) { return addr < r.start; });
        if (it == ranges.begin())
            return false;
        --it;

        uint64_t blockIndex = (logicalAddr - it->start) / CSUM_BLOCK_SIZE;
        if (blockIndex >= it->checksums.size())
            return false; // logicalAddr falls past the end of this range.

        expected = it->checksums[blockIndex];
        return true;
    }
}
