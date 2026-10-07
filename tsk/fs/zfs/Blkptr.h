/*
 * Blkptr.h
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/fs/zfs/Blkptr.h. ZFS_POOL -> ZFSPool; include paths repointed at
 * this port's tree (tsk/pool/zfs_pool.hpp, tsk/pool/lz4.h,
 * tsk/base/tsk_base_i.h in place of utils/ReadInt.h).
 */

/**
 * \file Blkptr.h
 * Describes the Blkptr object in ZFS
 */

#ifndef ZFS_FTK_BLKPTR_H
#define ZFS_FTK_BLKPTR_H

#include <iostream>
#include <string>
#include <vector>
#include <sstream>
#include <cstdint>

#include "tsk/base/tsk_base_i.h"
#include "Tools.h"
#include "tsk/pool/lz4.h"
#include "Structs.h"

class ZFSPool;
class Dnode;
class Blkptr{

private:
    dva blk_dva[3];
    uint64_t blk_lsize;
    uint64_t blk_psize;
    uint64_t blk_asize;
    uint8_t blk_compression;
    uint64_t blk_checksum[4];
    uint8_t blk_checksum_type;
    uint64_t embedded;
    TSK_ENDIAN_ENUM endian;
    ZFSPool* pool;
    Dnode* parent_dnode;
    uint64_t blk_calculated_checksum[4];
    std::vector<char> ownData;
    bool dataAvailable;

    bool checkChecksum();

public:
    Blkptr(TSK_ENDIAN_ENUM endian, uint8_t data[], ZFSPool* pool, Dnode* parent_dnode=nullptr);
    ~Blkptr() = default;

    void getData(std::vector<char>& dataVector, int level=1, bool decompress=true);
    std::stringstream level0Blocks(int level);

    friend std::ostream& operator<<(std::ostream& os, const Blkptr& blkptr);
    dva getDVA(int i)const {return this->blk_dva[i];}
    uint64_t getLsize()const {return this->blk_lsize;}
    uint64_t getPsize()const {return this->blk_psize;}

};

#include "Dnode.h"

#endif //ZFS_FTK_BLKPTR_H
