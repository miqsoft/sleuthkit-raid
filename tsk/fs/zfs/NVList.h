/*
 * NVList.h
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/fs/zfs/NVList.h. Deviation from that fork: the original depended on
 * a small bundled tsk/utils/ReadInt.h (read16Bit/read32Bit/read64Bit).
 * Mainline already has byte-for-byte equivalents as the tsk_getu16/
 * tsk_getu32/tsk_getu64 macros in tsk/base/tsk_base_i.h (same
 * (TSK_ENDIAN_ENUM, pointer) argument order, same assembly order per
 * endianness -- confirmed by direct comparison), so this port repoints
 * onto those instead of dragging in a redundant helper.
 */

/**
 * \file NVList.h
 * Describes the NVList object in ZFS
 */

#ifndef ZFS_FTK_NVLIST_H
#define ZFS_FTK_NVLIST_H

#include <iostream>
#include <map>
#include <string>
#include <vector>
#include <cstdint>
#include "tsk/base/tsk_base_i.h"

class NVList {

private:
    uint64_t beginningNV;
    std::map<std::string, uint64_t> elements_int;
    std::map<std::string, std::string> elements_string;
    std::map<std::string, NVList*> elements_nvlist;
    std::map<std::string, std::vector<NVList*>> elements_nvListArray;
    TSK_ENDIAN_ENUM endian;
    int nestedLevel;
    int size;

    void parseNVElement(uint8_t* data, int index, uint64_t length);

public:
    std::string getStringValue(std::string name);
    uint64_t getIntValue(std::string name);
    std::vector<NVList*> getNVListArray(std::string name);

    int getSize() { return size; };
    friend std::ostream& operator<<(std::ostream& os, const NVList& nvlist);
    NVList(TSK_ENDIAN_ENUM endian, uint8_t data[], int nestedLevel = 0);
    ~NVList();
};

#endif //ZFS_FTK_NVLIST_H
