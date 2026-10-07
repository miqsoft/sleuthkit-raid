/*
 * Dnode.h
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/fs/zfs/Dnode.h. ZFS_POOL -> ZFSPool.
 */

/**
 * \file Dnode.h
 * Describes the Dnode object in ZFS
 */

#ifndef ZFS_FTK_DNODE_H
#define ZFS_FTK_DNODE_H

#include <iostream>
#include <map>
#include <string>
#include <vector>
#include <cstdint>

#include "tsk/base/tsk_base_i.h"
#include "Blkptr.h"
#include "ZFS_Structures.h"

class ZFSPool;
class Dnode{

private:
    dmu_object_type_t dn_type;
    uint8_t dn_nlevels;
    uint8_t dn_nblkptr;
    uint8_t dn_bonustype;
    uint16_t dn_bonuslen;
    uint64_t dn_datablkszsec;
    uint64_t dn_maxblkid;
    std::vector<Blkptr*> dn_blkptr;
    Blkptr* dn_bonus_blkptr;
    TSK_ENDIAN_ENUM endian;
    ZFSPool* pool;

    void generateBonus(TSK_ENDIAN_ENUM endian, uint8_t * data);

public:
    Dnode(TSK_ENDIAN_ENUM endian, uint8_t data[], ZFSPool* pool);
    ~Dnode();

    void getData(std::vector<char>& data);
    void getBonusBlkptrData(std::vector<char>& data);
    dmu_object_type_t getType() {return dn_type;};
    uint64_t getBonusValue(std::string name);
    uint64_t getDatablkszsec() {return dn_datablkszsec;};
    uint64_t getMaxblkid() {return dn_maxblkid;};
    Blkptr* getBonusBlkptr();
    std::map<std::string, uint64_t> dn_bonus;

    friend std::ostream& operator<<(std::ostream& os, const Dnode& dnode);
};

#endif //ZFS_FTK_DNODE_H
