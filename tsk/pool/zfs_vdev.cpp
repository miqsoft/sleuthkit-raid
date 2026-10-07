/*
 * zfs_vdev.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/pool/ZFS_VDEV.cpp. addDevice()'s GUID-matching logic is unchanged
 * (it is already offset-agnostic); it now takes the
 * (TSK_IMG_INFO pointer, offset) pair directly instead of a <path, TSK_IMG_INFO*>
 * pair pulled from a directory-scanned map, and stores the offset into the
 * new ZFSDevice::offset field. The unused per-child `type` field and the
 * `accessedVia` display string (both dead weight once the source is no
 * longer a directory of named files) were dropped; getChild() now throws
 * std::out_of_range instead of falling off the end of the function with no
 * return (a latent bug in the original).
 */

/**
 * \file zfs_vdev.cpp
 * Used to handle top-level virtual devices of ZFS.
 */

#include "zfs_vdev.hpp"

#include <stdexcept>

using namespace std;

ZFSVdev::ZFSVdev(NVList *list) : pool_guid(0), guid(0), id(0), noActiveChildren(0), nparity(0), ashift(0), usable(false), create_txg(0), draid_ndata(0), draid_nspares(0), draid_ngroups(0) {
    pool_guid = list->getIntValue("pool_guid");

    NVList *vdev_tree = list->getNVListArray("vdev_tree").at(0);
    id = vdev_tree->getIntValue("id");
    guid = vdev_tree->getIntValue("guid");
    type = vdev_tree->getStringValue("type");
    // Present on every top-level vdev regardless of type (confirmed via
    // `zdb -l` against this project's own corpus); getIntValue() returns 0
    // if genuinely absent, which readData()'s raidz branch falls back from.
    ashift = vdev_tree->getIntValue("ashift");

    if (type == "raidz" || type == "draid") {
        nparity = vdev_tree->getIntValue("nparity");
    }
    if (type == "draid") {
        draid_ndata = vdev_tree->getIntValue("draid_ndata");
        draid_nspares = vdev_tree->getIntValue("draid_nspares");
        draid_ngroups = vdev_tree->getIntValue("draid_ngroups");
    }

    usable = false;
    noActiveChildren = 0;

    if (type == "file" || type == "disk") {
        ZFSDevice temp{};
        temp.create_txg = vdev_tree->getIntValue("create_txg");
        temp.id = 0;
        temp.available = false;
        temp.path = vdev_tree->getStringValue("path");
        temp.guid = vdev_tree->getIntValue("guid");
        temp.img = nullptr;
        temp.offset = 0;
        this->children.push_back(temp);
    } else if (type == "mirror" || type == "raidz" || type == "draid") {
        // dRAID's `children[]` array in the label is flat, exactly like
        // mirror/raidz's -- confirmed via `zdb -l` against this project's
        // real c5_zfs_draid corpus: every children[N] entry is a real,
        // physical `type: 'disk'` device (id 0..4 for a 5-wide dRAID), with
        // no separate NVList entries for the distributed-spare capacity at
        // all. The spare capacity is carved out of this same flat children
        // list's address space by the permutation math in
        // ZFSPool::readData()'s "draid" branch, not by any distinct
        // label-level child entry -- so no special-casing is needed here.
        vector<NVList *> childList = vdev_tree->getNVListArray("children");
        for (size_t i = 0; i < childList.size(); i++) {
            ZFSDevice temp{};
            temp.create_txg = childList.at(i)->getIntValue("create_txg");
            temp.id = childList.at(i)->getIntValue("id");
            temp.available = false;
            temp.path = childList.at(i)->getStringValue("path");
            temp.guid = childList.at(i)->getIntValue("guid");
            temp.img = nullptr;
            temp.offset = 0;
            //TODO: order by ID (inherited from original; children are matched
            //by id at read time via getChild(), not by vector position, so
            //this is cosmetic only)
            this->children.push_back(temp);
        }
    }
}

bool ZFSVdev::addDevice(uint64_t deviceGuid, TSK_IMG_INFO *img, TSK_OFF_T offset) {
    for (auto &it : this->children) {
        if (it.guid == deviceGuid) {
            if (!it.available) {
                it.available = true;
                noActiveChildren++;
                checkUsable();
                it.img = img;
                it.offset = offset;
                return true;
            } else {
                return false;
            }
        }
    }
    return false;
}

void ZFSVdev::checkUsable() {
    if (!usable) {
        if (type == "mirror") {
            if (noActiveChildren > 0)
                usable = true;
        } else if (type == "file" || type == "disk") {
            if (noActiveChildren == children.size())
                usable = true;
        } else if (type == "raidz") {
            if (noActiveChildren >= (this->children.size() - nparity))
                usable = true;
        } else if (type == "draid") {
            // Same tolerance as raidz with the same nparity: dRAID's
            // distributed spares are reserved *capacity* within these same
            // physical children, not additional physical redundancy beyond
            // nparity -- losing more than nparity of the total children
            // makes the vdev unusable exactly like raidz would be.
            if (noActiveChildren >= (this->children.size() - nparity))
                usable = true;
        }
    }
}

ZFSDevice ZFSVdev::getChild(uint64_t childID) const {
    for (auto &it : children) {
        if (it.id == childID) {
            return it;
        }
    }
    throw std::out_of_range("ZFSVdev::getChild: no child with the given id in this vdev");
}

ostream &operator<<(ostream &os, const ZFSVdev &vdev) {
    os << vdev.type << " (ID:  " << vdev.id << ")" << endl;
    for (size_t i = 0; i < vdev.children.size(); i++) {
        os << "    " << vdev.children.at(i).path << " (ID: " << vdev.children.at(i).id << ") ";
        if (vdev.children.at(i).available) {
            os << "AVAILABLE" << endl;
        } else
            os << "UNAVAILABLE" << endl;
    }

    return os;
}
