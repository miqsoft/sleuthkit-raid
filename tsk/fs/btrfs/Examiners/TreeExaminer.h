//! \file
//! \author Shujian Yang
//!
//! Header file of class TreeExaminer.
//!
//! Pool-layer-only port note: the original class also built and navigated a
//! FilesystemTree (fsTree/fsTreeDefault members, initializeFSTree(),
//! reInitializeFSTree(), navigateNodes(), switchFsTrees(), getDefaultFsId()).
//! None of that is needed by the pool layer -- getPhysicalAddr()/
//! getChunkLogicalAddr() (RAID reconstruction) only ever touch chunkTree,
//! and CsumTreeExaminer only ever touches rootTree, both built via
//! initializeRootTree() alone. Those FS-tree members/methods (and the
//! FilesystemTree/DirContent classes they depended on) were intentionally
//! not ported -- see tsk/pool/btrfs_pool.hpp for the full rationale.

#ifndef TREE_EXAMINER_H
#define TREE_EXAMINER_H

#include <iostream>
#include <vector>
#include <functional>
#include <tsk/libtsk.h>
#include "../Basics/Basics.h"
#include "../Trees/Trees.h"
#include "../../../pool/btrfs_pool.hpp"

namespace btrForensics {
    //! Examine a tree in btrfs (pool-layer scope: root tree + chunk tree only).
    class TreeExaminer {
    public:
        ChunkTree* chunkTree; //!< The chunk tree.
        const BtrfsNode* rootTree; //!< Root node of the root tree.

        TSK_IMG_INFO* image; //!< Image file.
        TSK_ENDIAN_ENUM endian; //!< Endianness.
        BtrfsPool* pool;

    public:
        TreeExaminer(BtrfsPool*, TSK_ENDIAN_ENUM, const SuperBlock*);
        ~TreeExaminer();

        vector<BTRFSPhyAddr> getPhysicalAddr(uint64_t logicalAddr) const;
        uint64_t getChunkLogicalAddr(uint64_t logicalAddr) const;
        void initializeRootTree(const SuperBlock* superBlk);

        void treeTraverse(const BtrfsNode* node,
            std::function<void(const LeafNode*)> readOnlyFunc) const;

        bool treeSearch(const BtrfsNode* node,
            std::function<bool(const LeafNode*)> searchFunc) const;

        bool treeSearchById(const BtrfsNode* node, uint64_t targetId,
            std::function<bool(const LeafNode*, uint64_t)> searchFunc) const;
    };
}

#endif
