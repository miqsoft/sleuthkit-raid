/*
 * ObjectSet.h
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/fs/zfs/ObjectSet.h. ZFS_POOL -> ZFSPool; include repointed at
 * tsk/pool/zfs_pool.hpp.
 */

/**
 * \file ObjectSet.h
 * Describes the ObjectSet object in ZFS
 */

#ifndef ZFS_FTK_OBJECTSET_H
#define ZFS_FTK_OBJECTSET_H

#include <cstdint>
#include <iostream>
#include <vector>

#include "tsk/base/tsk_base.h"
#include "tsk/pool/zfs_pool.hpp"

class Dnode;

class ObjectSet{

private:
    Dnode* metadnode;
    std::vector<Dnode*> dnodes;

public:
    ObjectSet(TSK_ENDIAN_ENUM endian, uint8_t data[], ZFSPool* pool);
    ~ObjectSet();

    Dnode* getDnode(uint64_t i)const;
};


#endif //ZFS_FTK_OBJECTSET_H
