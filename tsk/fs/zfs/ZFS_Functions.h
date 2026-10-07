/*
 * ZFS_Functions.h
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/fs/zfs/ZFS_Functions.h.
 */

/**
 * \file ZFS_Functions.h
 * Contains helper functions used for ZFS support
 */

#ifndef ZFS_FTK_ZFS_FUNCTIONS_H
#define ZFS_FTK_ZFS_FUNCTIONS_H
#include <cstdint>
#include <map>
#include <string>

class ObjectSet;
class ZAP;
class Dnode;

uint64_t getHeaddatasetID(ObjectSet* MOS, uint64_t directoryID);

uint64_t getRootdatasetDirectoryID(ObjectSet* MOS);

uint64_t getRootdatasetID(ObjectSet* MOS);

ZAP* getZAPFromDnode(Dnode* dnode);

std::map<std::string, uint64_t> getZapEntriesFromChildZapObject(Dnode *childZAPObject);

void getChildDatasets(ObjectSet* MOS, uint64_t datasetDirectoryID, std::map<std::string, uint64_t>* datasets, std::string path);

void getSnapshots(ObjectSet* MOS, uint64_t datasetDirectoryID, std::map<std::string, uint64_t>* snapshots);

#endif //ZFS_FTK_ZFS_FUNCTIONS_H
