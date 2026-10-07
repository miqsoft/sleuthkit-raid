/*
 * zfs_vdev.hpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/pool/ZFS_VDEV.h (ZFS_VDEV -> ZFSVdev, ZFS_DEVICE -> ZFSDevice, for
 * naming consistency with this port's ZFSPool). The one structural
 * adaptation: ZFSDevice gains an `offset` field -- the GPT/MBR-derived
 * per-image offset (TSKPool::img_t.second) for whichever image this
 * device was matched into, populated by addDevice() below and added to
 * every tsk_img_read() against `img` from ZFSPool (mirroring how mainline
 * data model makes that offset a first-class field instead of the old
 * fork's hardcoded byte-0 assumption).
 */

/**
 * \file zfs_vdev.hpp
 * Used to handle top-level virtual devices of ZFS.
 */

#pragma once

#include <iostream>
#include <string>
#include <vector>
#include <cstdint>

#include "tsk/libtsk.h"  // TSK_OFF_T, TSK_IMG_INFO

#include "tsk/fs/zfs/NVList.h"

//! One physical/child device (disk, file, or raidz/mirror member) beneath a
//! top-level vdev.
typedef struct ZFSDevice {
    std::string type;
    std::string path;
    uint64_t id;
    uint64_t guid;
    uint64_t create_txg;
    TSK_IMG_INFO* img;
    TSK_OFF_T offset;  //!< GPT/MBR-derived start offset of `img` (img_t.second); added to every tsk_img_read() against this device.
    bool available;
} ZFSDevice;

//! One column slot in a RAID-Z stripe transfer (see ZFSPool::readData()'s
//! raidz branch).
typedef struct RAIDZ_COL {
    uint64_t devid;
    uint64_t offset;
    uint64_t size;
} RAIDZ_COL;

class ZFSVdev {

private:
    std::vector<ZFSDevice> children;
    std::string type;
    uint64_t pool_guid;
    uint64_t guid;
    uint64_t id;
    uint64_t noActiveChildren;
    uint64_t nparity;
    uint64_t ashift;
    bool usable;
    uint64_t create_txg;
    // dRAID-only fields (all 0 for every other vdev type). See
    // ZFSPool::readData()'s "draid" branch (zfs_pool.cpp) for how these
    // combine with `children`/`nparity` to reproduce OpenZFS's declustered
    // permutation layout -- verified empirically against a real OpenZFS
    // 2.2.2 dRAID pool built with the exact same topology as this project's
    // c5_zfs_draid corpus (draid1:3d:5c:1s: 1 parity, 3 data, 5 total
    // children, 1 distributed spare, 1 redundancy group), not derived from
    // OpenZFS source directly.
    uint64_t draid_ndata;
    uint64_t draid_nspares;
    uint64_t draid_ngroups;

public:
    explicit ZFSVdev(NVList* list);
    ~ZFSVdev() = default;

    uint64_t getID() const { return this->id; }
    uint64_t getNoChildren() const { return children.size(); }
    uint64_t getNoActiveChildren() const { return noActiveChildren; }
    uint64_t getParity() const { return nparity; }
    //! log2 of this top-level vdev's sector size (e.g. 12 for a 4K-sector
    //! pool created with `zpool create -o ashift=12`), read from the
    //! label's vdev_tree. Real ZFS uses this -- not a fixed 512-byte
    //! sector size -- as the RAID-Z column-striping unit (see
    //! vdev_raidz_map_alloc() in OpenZFS); a pool created at any ashift
    //! other than 9 will read back garbage if this is hardcoded to 9
    //! instead, which is exactly what this project's own real ZFS corpus
    //! fixtures use (ashift=12, pinned deliberately by their provisioning
    //! scripts). Returns 0 if absent (e.g. a corrupted/incomplete label);
    //! callers should fall back to 9 in that case.
    uint64_t getAshift() const { return ashift; }
    std::string getType() const { return this->type; }
    bool isUsable() const { return this->usable; }
    //! dRAID-only: number of data columns per redundancy group (label's
    //! `draid_ndata`). 0 for every other vdev type.
    uint64_t getDraidNdata() const { return draid_ndata; }
    //! dRAID-only: number of distributed-spare "columns" worth of capacity
    //! carved out of the same permutation space (label's `draid_nspares`).
    //! 0 for every other vdev type.
    uint64_t getDraidNspares() const { return draid_nspares; }
    //! dRAID-only: redundancy groups per row/iteration (label's
    //! `draid_ngroups`). 0 for every other vdev type.
    uint64_t getDraidNgroups() const { return draid_ngroups; }

    friend std::ostream& operator<<(std::ostream& os, const ZFSVdev& vdev);

    //! Matches `guid` against this vdev's known children (populated from the
    //! label's vdev_tree at construction time); if found and not already
    //! marked available, records `img`/`offset` for it. Returns false if the
    //! guid is unknown to this vdev or already claimed by another image
    //! (mirrors the original fork's addDevice() semantics exactly).
    bool addDevice(uint64_t guid, TSK_IMG_INFO* img, TSK_OFF_T offset);

    //! Returns the child device with the given (topology) child index.
    //! Throws std::out_of_range if no such child exists -- callers in
    //! ZFSPool::readData() only ever pass indices derived from this same
    //! vdev's own topology, so this should never be hit in practice.
    ZFSDevice getChild(uint64_t child) const;

    void checkUsable();
};
