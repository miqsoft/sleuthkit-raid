/*
 * ZFS_Functions.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported near-verbatim (pool-layer-only ZFS port) from
 * sleuthkit-pool-verify's tsk/fs/zfs/ZFS_Functions.cpp.
 */

/**
 * \file ZFS_Functions.cpp
 * Contains helper functions used for ZFS support
 */

#include "ZFS_Functions.h"
#include "ObjectSet.h"
#include "Dnode.h"
#include "ZAP.h"

#include <stdexcept>

using namespace std;

// ObjectSet::getDnode() legitimately returns nullptr for a dnode this pool
// can't reconstruct (e.g. a degraded raidz2 with too few surviving members
// for that specific block's DVAs) -- every function below used to
// dereference its getDnode() result unconditionally, which is a real,
// reproducible SIGSEGV (found via this project's own
// c4_zfs_raidz2/clean k=1-of-4 disk-count sweep point, well beyond raidz2's
// 2-parity tolerance) rather than a hypothetical case. Throwing here lets
// the existing exception-based "unrecoverable" signal (see zfs_pool.cpp's
// own getObjectSetFromDnode()/ZAP.cpp's empty-data guard) propagate the same
// way it already does for the other unreconstructable-data cases in this
// pool-layer-only port.
static Dnode *requireDnode(ObjectSet *MOS, uint64_t id) {
    Dnode *dnode = MOS->getDnode(id);
    if (dnode == nullptr) {
        throw std::runtime_error("ZFS_Functions: dnode " + std::to_string(id) +
            " could not be reconstructed (missing/insufficient devices)");
    }
    return dnode;
}

uint64_t getHeaddatasetID(ObjectSet *MOS, uint64_t directoryID) {
    Dnode *rootDatasetDirectory = requireDnode(MOS, directoryID);
    return rootDatasetDirectory->getBonusValue("dd_head_dataset");
}

uint64_t getRootdatasetDirectoryID(ObjectSet *MOS) {
    std::vector<char> objectDirectoryData;
    Dnode *objectDirectory = requireDnode(MOS, 1);
    objectDirectory->getData(objectDirectoryData);
    ZAP zap(TSK_LIT_ENDIAN, (uint8_t *) &objectDirectoryData[0], objectDirectoryData.size());
    return zap.getValue("root_dataset");

}

uint64_t getRootdatasetID(ObjectSet *MOS) {
    //object directory
    Dnode *objectDirectory = requireDnode(MOS, 1);
    ZAP *zap = getZAPFromDnode(objectDirectory);
    uint64_t root_dataset_directory_id = zap->getValue("root_dataset");
    uint64_t result = getHeaddatasetID(MOS, root_dataset_directory_id);
    delete zap;
    return result;
}

ZAP *getZAPFromDnode(Dnode *dnode) {
    if (dnode == nullptr) {
        throw std::runtime_error("getZAPFromDnode: null dnode");
    }
    std::vector<char> data;
    dnode->getData(data);
    return new ZAP(TSK_LIT_ENDIAN, (uint8_t *) data.data(), data.size());
}


void getChildDatasets(ObjectSet *MOS, uint64_t datasetDirectoryID, std::map<string, uint64_t> *datasets, string path) {
    Dnode *datasetDirectory = requireDnode(MOS, datasetDirectoryID);
    uint64_t childDirID = datasetDirectory->getBonusValue("dd_child_dir_zapobj");
    auto childZAPObject = requireDnode(MOS, childDirID);

    std::vector<char> childZAPObjectData;
    childZAPObject->getData(childZAPObjectData);
    char *start = &childZAPObjectData[0];
    ZAP zap = ZAP(TSK_LIT_ENDIAN, (uint8_t *) start, childZAPObjectData.size());
    auto entries = zap.entries;

    for (auto& it : entries) {
        if (it.first[0] != '$') {
            datasets->insert(std::pair<string, uint64_t>((path + "/" + it.first), it.second));
            getChildDatasets(MOS, it.second, datasets, (path + "/" + it.first));
        }
    }
}

std::map<string, uint64_t> getZapEntriesFromChildZapObject(Dnode *childZAPObject) {
    if (childZAPObject == nullptr) {
        throw std::runtime_error("getZapEntriesFromChildZapObject: null dnode");
    }
    std::vector<char> childZAPObjectData;
    childZAPObject->getData(childZAPObjectData);
    auto start = childZAPObjectData.data();
    ZAP zap = ZAP(TSK_LIT_ENDIAN, (uint8_t *) start, childZAPObjectData.size());
    return zap.entries;
}

void getSnapshots(ObjectSet *MOS, uint64_t datasetDirectoryID, std::map<string, uint64_t> *snapshots) {
    uint64_t datasetID = getHeaddatasetID(MOS, datasetDirectoryID);
    auto dataset = requireDnode(MOS, datasetID);
    auto snapnames = dataset->getBonusValue("ds_snapnames_zapobj");
    auto snapnamesZAPObject = requireDnode(MOS, snapnames);

    std::vector<char> snapnamesZAPObjectData;
    snapnamesZAPObject->getData(snapnamesZAPObjectData);
    auto start = snapnamesZAPObjectData.data();
    ZAP zap = ZAP(TSK_LIT_ENDIAN, (uint8_t *) start, snapnamesZAPObjectData.size());

    for (auto& it : zap.entries) {
        snapshots->insert(std::pair<string, uint64_t>(it.first, it.second));
        //TODO: Recursive snapshots?!
        //getChildDatasets(MOS, it->second, datasets, (path + "/" + it->first));
    }
}
