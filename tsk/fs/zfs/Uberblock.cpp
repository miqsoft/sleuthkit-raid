/*
 * Uberblock.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported near-verbatim (pool-layer-only ZFS port) from
 * sleuthkit-pool-verify's tsk/fs/zfs/Uberblock.cpp. read64Bit ->
 * tsk_getu64.
 */

/**
 * \file Uberblock.cpp
 * Describes the Uberblock object in ZFS
 */

#include "Uberblock.h"

using namespace std;

Uberblock::Uberblock(TSK_ENDIAN_ENUM endian, uint8_t *data, ZFSPool* pool)
        : ub_magic(0), ub_version(0), ub_txg(0), ub_timestamp(0), ub_offset(0), ub_rootbp(nullptr), pool(pool),
          endian(endian) {
    this->ub_magic = tsk_getu64(endian, data + 0);
    if (ub_magic != UB_MAGIC_BIG){
        throw(0);
    }

    this->ub_version = tsk_getu64(endian, data + 8);
    this->ub_txg = tsk_getu64(endian, data + 16);
    this->ub_timestamp = tsk_getu64(endian, data + 32);
    this->ub_rootbp = new Blkptr(endian, data + 40, this->pool);
}

Uberblock::~Uberblock() {
    delete this->ub_rootbp;
}
