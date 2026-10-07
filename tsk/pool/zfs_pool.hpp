/*
 * zfs_pool.hpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Pool-layer-only port of sleuthkit-pool-verify's ZFS_POOL onto mainline's
 * offset-aware TSKPool framework (tsk/pool/tsk_pool.hpp). See
 * zfs_pool.cpp for the constructor/readData adaptation notes. Ported
 * methods: getMOS(), getDatasets(), getObjectSetFromDnode(), getPoolName(),
 * getMostrecentUberblock(), getUberblockArray(), getVdevByID(), and the
 * blockFailures/ZfsBlockFailure member (all consumed by tsk_pool_verify's
 * walk). Deliberately NOT ported: ZFS_POOL::fsstat()/fls()/istat()/icat()/
 * listFiles() -- FS-browsing/CLI-printing methods out of scope for this
 * pool-layer-only port (nothing in tsk_pool_verify or pstat calls them).
 */

/**
 * \file zfs_pool.hpp
 * Creates a ZFSPool object, subclass of TSKPool.
 */

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "tsk/pool/tsk_pool.hpp"
#include "tsk/pool/zfs_vdev.hpp"
#include "tsk/fs/zfs/UberblockArray.h"
#include "tsk/fs/zfs/ZFS_Functions.h"

class Blkptr;
class Uberblock;
class ObjectSet;
class Dnode;

//! A single block-level integrity problem found while constructing a Blkptr
//! (see Blkptr::checkChecksum() and its call site in Blkptr.cpp): either a
//! checksum mismatch ("checksum") or a block whose DVAs all point at
//! currently-missing top-level vdevs ("availability").
typedef struct ZfsBlockFailure {
    uint64_t vdev;          //!< Top-level vdev id from the block's first DVA.
    uint64_t offset;        //!< Byte offset within that vdev from the same DVA.
    std::string type;       //!< "checksum" or "availability".
    uint8_t checksumType;   //!< blk_checksum_type; only meaningful when type == "checksum".
} ZfsBlockFailure;

class ZFSPool : public TSKPool {

public:
    explicit ZFSPool(std::vector<img_t> &&imgs);
    ~ZFSPool() override;

    // TSKPool::read() is pure virtual, so an override is required, but ZFS
    // addressing is inherently vdev-relative (top-level-vdev-id + in-vdev
    // offset -- see readData() below), not linear-pool-address-relative
    // like APFS. There is no meaningful single flat address space to
    // implement this against (mirroring LVMPool::read()'s own "// TODO
    // implement, this function appears to be only used by the JNI
    // bindings" stub -- documented honestly here rather than pretending
    // this is a real access path). Always fails.
    ssize_t read(uint64_t address, char *buf, size_t buf_size) const noexcept override;

    ZFSVdev *getVdevByID(uint64_t i) const;

    void checkReconstructable();

    //! Reads and (optionally) decompresses the data a Blkptr's best
    //! available DVA points at.
    void readData(Blkptr *blkptr, std::vector<char> &buffer, bool decompress = true);
    //! Reads `length` bytes at vdev-relative `offset` from top-level vdev
    //! `tvdev_id`, reconstructing via RAID-Z parity if necessary.
    void readData(int tvdev_id, uint64_t offset, uint64_t length, std::vector<char> &buffer);
    //! Reads directly from the `dev`-th member image (used only by
    //! getPoolName(), which needs the label NVList before any vdev
    //! topology has necessarily been matched).
    void readRawData(int dev, uint64_t offset, uint64_t size, std::vector<char> &buffer);

    //! May return nullptr if no top-level vdev currently has enough
    //! redundancy to reconstruct even its own uberblock ring (see
    //! zfs_pool.cpp's constructor notes) -- callers that need to actually
    //! read pool data (getMOS() and beyond) must check for this.
    Uberblock *getMostrecentUberblock() const { return uberblock_array != nullptr ? uberblock_array->getMostrecent() : nullptr; }
    UberblockArray *getUberblockArray() const { return uberblock_array; }

    std::string getPoolName();
    uint64_t getPoolGuid() const { return pool_guid; }
    const std::string &getName() const { return name; }
    uint64_t getNoAllVdevs() const { return no_all_vdevs; }
    const std::vector<ZFSVdev *> &getVdevs() const { return vdevs; }
    bool isReconstructable() const { return reconstructable; }

    ObjectSet *getMOS(Uberblock *uberblock);
    std::map<std::string, uint64_t> getDatasets(ObjectSet *MOS);
    ObjectSet *getObjectSetFromDnode(Dnode *dnode);

    //! Every checksum mismatch or availability failure found so far by
    //! Blkptr's construction-time checks (see ZfsBlockFailure above).
    std::vector<ZfsBlockFailure> blockFailures;

private:
    std::vector<ZFSVdev *> vdevs;
    std::vector<uint64_t> availableIDs;
    uint64_t no_all_vdevs;
    uint64_t pool_guid;
    std::string name;
    bool reconstructable;
    UberblockArray *uberblock_array;
};
