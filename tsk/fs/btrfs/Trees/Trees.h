#ifndef TREES_H_H
#define TREES_H_H

#include "../Basics/Basics.h"
#include "SuperBlock.h"

#include "BtrfsNode.h"
#include "InternalNode.h"
#include "LeafNode.h"

#include "ChunkTree.h"

// NOTE (pool-layer-only port): FilesystemTree.h/DirContent.h intentionally
// NOT included here. This port is scoped to the pool layer (RAID0/1/5/6/10
// availability + RAID5/6 reconstruction + CSUM_TREE checksum verification)
// and never builds a TSK_FS_INFO-conformant filesystem view -- see
// tsk/pool/btrfs_pool.hpp for the full rationale. TreeExaminer in this port
// only ever builds rootTree/chunkTree (via initializeRootTree()), never
// fsTree, so the FilesystemTree/DirContent classes are never instantiated
// and were not ported.

#endif
