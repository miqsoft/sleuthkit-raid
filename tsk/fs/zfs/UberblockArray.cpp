/*
 * UberblockArray.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/fs/zfs/UberblockArray.cpp. One deliberate bug fix versus the source:
 * `mostRecent` is now initialized to nullptr in the member-initializer
 * list. In the original, it was left uninitialized and only ever assigned
 * inside the "found a higher TXG" branch -- harmless there because every
 * ZFS_POOL was built from a directory of only-present disks, so at least
 * one uberblock always parsed. This port's constructor instead calls
 * UberblockArray(...) once per *top-level vdev* (see ZFSPool's
 * constructor) to elect the newest array by TXG, including vdevs that may
 * be entirely unusable/zero-filled at read time -- getMostrecent() must be
 * a safe nullptr in that case, not an uninitialized-pointer read.
 */

/**
 * \file UberblockArray.cpp
 * Describes an array of Uberblocks in ZFS
 */

#include "UberblockArray.h"
#include "Tools.h"

using namespace std;

UberblockArray::UberblockArray(TSK_ENDIAN_ENUM endian, uint8_t *data, ZFSPool *pool) : mostRecent(nullptr) {
    uint64_t highestTXG = 0;

    //check all 128 possible uberblocks
    for (int i = 0; i < 128; i++) {
        try {
            uberblocks[i] = new Uberblock(endian, data + i * 0x400, pool);
            uberblocks[i]->setOffset(START_UBERBLOCKARRAY + i * 0x400);
            if (uberblocks[i]->getTXG() > highestTXG) {
                highestTXG = uberblocks[i]->getTXG();
                mostRecent = uberblocks[i];
            };
        }
        catch (...) {
            //TODO: keep uberblocks with corrupted block pointers for information
            uberblocks[i] = nullptr;
        }
    }
}

Uberblock *UberblockArray::getByTXG(int txg) const {
    for (int i = 0; i < 128; i++) {
        if ((uberblocks[i] != nullptr) && (uberblocks[i]->getTXG() == (uint64_t) txg))
            return uberblocks[i];
    }

    return nullptr;
}

ostream &operator<<(ostream &os, const UberblockArray &uberblockArray) {
    for (int i = 0; i < 128; i++) {
        if(uberblockArray.uberblocks[i] != nullptr){
            os << setw(3) << i << ". Uberblock: " << hex << setw(10) << uberblockArray.uberblocks[i]->getOffset() << dec
               << "\t/\t" << timestampToDateString(uberblockArray.uberblocks[i]->getTimestamp())
               << "\t/\t TXG:" << uberblockArray.uberblocks[i]->getTXG() << endl;
        }
    }
    return os;
}

UberblockArray::~UberblockArray() {
    for (int i = 0; i < 128; i++) {
        delete uberblocks[i];
    }
}
