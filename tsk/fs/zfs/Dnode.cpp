/*
 * Dnode.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported near-verbatim (pool-layer-only ZFS port) from
 * sleuthkit-pool-verify's tsk/fs/zfs/Dnode.cpp. read16Bit/read64Bit ->
 * tsk_getu16/tsk_getu64. operator<<'s Dnode-printing content (used by
 * ZFS_POOL::istat(), out of scope for this pool-layer-only port) is kept
 * only for completeness/debuggability but is not exercised by anything in
 * this port's build.
 */

/**
 * \file Dnode.cpp
 * Describes the Dnode object in ZFS
 */

#include "Dnode.h"
#include "Tools.h"

using namespace std;

Dnode::Dnode(TSK_ENDIAN_ENUM endian, uint8_t *data, ZFSPool *pool)
        : dn_type(DMU_OT_NONE), dn_nlevels(0), dn_nblkptr(0), dn_bonustype(0), dn_bonuslen(0), dn_datablkszsec(0),
          dn_maxblkid(0), dn_blkptr(), dn_bonus_blkptr(nullptr), endian(endian), pool(pool),
          dn_bonus() {
    dn_type = static_cast<dmu_object_type_t>((uint8_t) data[0]);
    dn_nlevels = (uint8_t) data[2];
    dn_nblkptr = (uint8_t) data[3];
    dn_bonustype = (uint8_t) data[4];
    dn_datablkszsec = tsk_getu16(endian, data + 8) * 512;
    dn_bonuslen = tsk_getu16(endian, data + 10);
    dn_maxblkid = tsk_getu64(endian, data + 16);

    //not a valid dnode => throw exception
    if ((this->dn_nlevels > 8) || (dn_nlevels == 0) || (dn_nblkptr > 3)) {
        throw (0);
    }

    //store all valid block pointers
    for (int i = 0; i < dn_nblkptr; ++i) {
        try {
            dn_blkptr.push_back(new Blkptr(endian, data + 64 + (i * 128), pool, this));
        }
        catch (...) {
            break;
        }
    }

    //check and create bonus member
    if (dn_bonuslen > 0) {
        generateBonus(endian, data + (dn_nblkptr * 128) + 64);
    }
}

void Dnode::getData(std::vector<char> &data) {
    for (auto &it : dn_blkptr) {
        it->getData(data, dn_nlevels);
    }
}

void Dnode::getBonusBlkptrData(std::vector<char> &data) {
    if (dn_bonus_blkptr != nullptr) {
        dn_bonus_blkptr->getData(data);
    }
}

void Dnode::generateBonus(TSK_ENDIAN_ENUM endian, uint8_t *data) {
    switch (unsigned(dn_bonustype)) {
        case 16:
            this->dn_bonus["ds_dir_obj"] = tsk_getu64(endian, data);
            this->dn_bonus["ds_prev_snap_obj"] = tsk_getu64(endian, data + 8);
            this->dn_bonus["ds_prev_snap_txg"] = tsk_getu64(endian, data + 16);
            this->dn_bonus["ds_next_snap_obj"] = tsk_getu64(endian, data + 24);
            this->dn_bonus["ds_snapnames_zapobj"] = tsk_getu64(endian, data + 32);
            this->dn_bonus["ds_num_children"] = tsk_getu64(endian, data + 40);
            this->dn_bonus["ds_creation_time"] = tsk_getu64(endian, data + 48);
            this->dn_bonus["ds_creation_txg"] = tsk_getu64(endian, data + 56);
            this->dn_bonus["ds_deadlist_obj"] = tsk_getu64(endian, data + 64);
            this->dn_bonus["ds_used_bytes"] = tsk_getu64(endian, data + 72);
            this->dn_bonus["ds_compressed_bytes"] = tsk_getu64(endian, data + 80);
            this->dn_bonus["ds_uncompressed_bytes"] = tsk_getu64(endian, data + 88);
            this->dn_bonus["ds_unique_bytes"] = tsk_getu64(endian, data + 96);
            this->dn_bonus["ds_fsidguid"] = tsk_getu64(endian, data + 104);
            this->dn_bonus["ds_guid"] = tsk_getu64(endian, data + 112);
            try {
                dn_bonus_blkptr = new Blkptr(endian, data + 128, this->pool);
            }
            catch (...) {
                //in case of empty, it points to no object set
                dn_bonus_blkptr = nullptr;
            }
            break;
        case 44:
            this->dn_bonus["zp_atime"] = tsk_getu64(endian, data + 64);
            this->dn_bonus["zp_mtime"] = tsk_getu64(endian, data + 80);
            this->dn_bonus["zp_ctime"] = tsk_getu64(endian, data + 96);
            this->dn_bonus["zp_crtime"] = tsk_getu64(endian, data + 112);
            this->dn_bonus["zp_size"] = tsk_getu64(endian, data + 16);
            this->dn_bonus["zp_parent"] = tsk_getu64(endian, data + 48);
            break;
        case 12:
            this->dn_bonus["dd_creation_time"] = tsk_getu64(endian, data);
            this->dn_bonus["dd_head_dataset"] = tsk_getu64(endian, data + 8);
            this->dn_bonus["dd_parent_obj"] = tsk_getu64(endian, data + 16);
            this->dn_bonus["dd_child_dir_zapobj"] = tsk_getu64(endian, data + 32);
            break;
        default:
            break;
    }
}

uint64_t Dnode::getBonusValue(std::string name) {
    if (dn_bonus.find(name) == dn_bonus.end())
        return 0;
    else
        return dn_bonus[std::string(name)];
}

Blkptr *Dnode::getBonusBlkptr() {
    return dn_bonus_blkptr;
}

std::ostream &operator<<(std::ostream &os, const Dnode &dnode) {
    os << "type: " << dnode.dn_type << " | lvl: " << unsigned(dnode.dn_nlevels) << " | nblkptrs: "
       << unsigned(dnode.dn_nblkptr) << " | maxblkid: " << unsigned(dnode.dn_maxblkid) <<
       " | datablkszsec: " << unsigned(dnode.dn_datablkszsec) <<
       " |  bonus type/len: " << unsigned(dnode.dn_bonustype) << "/"
       << dnode.dn_bonuslen << std::endl;
    os << std::endl;

    if (dnode.dn_bonuslen > 0) {
        for (auto &it : dnode.dn_bonus) {
            if (it.first.find("time") != std::string::npos)
                os << it.first << " = " << timestampToDateString(it.second) << std::endl;
            else
                os << it.first << " = " << it.second << std::endl;
        }
        os << std::endl;
    }

    if (dnode.dn_bonus_blkptr != nullptr) {
        os << "Bonus Block Pointer" << std::endl;
        os << *dnode.dn_bonus_blkptr << std::endl;
    }

    //show only highest level block pointer
    os << "Block pointer" << std::endl;
    for (size_t i = 0; i < dnode.dn_blkptr.size(); ++i) {
        os << *dnode.dn_blkptr[i];
    }

    //show level 0 block pointer
    os << std::endl << "Level 0 blocks:" << std::endl;
    for (size_t i = 0; i < dnode.dn_blkptr.size(); ++i) {
        os << dnode.dn_blkptr[i]->level0Blocks(dnode.dn_nlevels).str() << std::endl;
    }

    return os;
}

Dnode::~Dnode() {
    for (size_t i = 0; i < this->dn_blkptr.size(); ++i) {
        delete this->dn_blkptr[i];
    }

    delete this->dn_bonus_blkptr;
}
