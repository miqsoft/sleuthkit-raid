/*
 * zfs_pool.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Pool-layer-only port of sleuthkit-pool-verify's ZFS_POOL.cpp onto
 * mainline's offset-aware TSKPool framework.
 *
 * Adaptation from the source fork:
 *  - The constructor iterates TSKPool::_members (a vector<img_t>, each a
 *    <TSK_IMG_INFO*, TSK_OFF_T> pair already carrying a GPT/MBR-derived
 *    per-image offset) instead of a directory-scanned map<path, IMG_INFO*>.
 *  - ZFSDevice gained an `offset` field (see zfs_vdev.hpp); every
 *    tsk_img_read() call site below adds `device.offset` on top of the
 *    vdev-relative address the original fork computed, so a real,
 *    GPT-wrapped `zpool create`-produced image is read correctly instead
 *    of assuming every member image starts at byte 0 of the raw vdev.
 *  - GUID-based device-to-vdev matching (ZFSVdev::addDevice) is otherwise
 *    untouched, exactly as in the source fork.
 *  - RAID-Z parity reconstruction (GF256 + raidzReconstructColumns()) is a
 *    pure function of column buffers/geometry; the actual reconstruction
 *    math is unchanged, but two real correctness bugs were found and fixed
 *    by verifying against this project's own real ZFS corpus (ashift=12):
 *    the source fork hardcoded the RAID-Z column-striping unit to 9 (512
 *    bytes) instead of the vdev's actual ashift, and separately never
 *    accounted for a read length that isn't itself a whole multiple of
 *    that unit (always true for Blkptr::getPsize(), which is only ever a
 *    512-byte multiple). See the `unit_shift`/`alignedLength` comments in
 *    readData() below for the full story.
 *  - The uberblock-array election in the constructor reads via
 *    readRawData() (a flat single-member-image read), matching the source
 *    fork's actual behavior (which went through TSK_POOL_INFO::readData(),
 *    not the vdev-topology-aware ZFS_POOL::readData()) -- see that loop's
 *    own comment for why, and its documented limitation for pools with
 *    more than one top-level vdev.
 */

/**
 * \file zfs_pool.cpp
 * Creates a ZFSPool object, subclass of TSKPool.
 */

#include "zfs_pool.hpp"

#include <stdexcept>
#include <algorithm>
#include <cinttypes>

#include "tsk/base/tsk_base_i.h"
#include "tsk/img/tsk_img.h"
#include "tsk/vs/tsk_vs.h"
#include "tsk/pool/lz4.h"

#include "tsk/fs/zfs/NVList.h"
#include "tsk/fs/zfs/ObjectSet.h"
#include "tsk/fs/zfs/Dnode.h"
#include "tsk/fs/zfs/ZAP.h"
#include "tsk/fs/zfs/Blkptr.h"
#include "tsk/fs/zfs/Uberblock.h"

using namespace std;

namespace {

/**
 * Minimal GF(2^8) arithmetic used for RAID-Z parity reconstruction.
 * Uses the same primitive polynomial (0x11D) as OpenZFS's vdev_raidz_math
 * and the standard RAID6/Reed-Solomon literature.
 */
struct GF256 {
    uint8_t expTable[512];
    uint8_t logTable[256];

    GF256() {
        uint16_t x = 1;
        for (int i = 0; i < 255; i++) {
            expTable[i] = (uint8_t) x;
            logTable[x] = (uint8_t) i;
            x <<= 1;
            if (x & 0x100) {
                x ^= 0x11D;
            }
        }
        for (int i = 255; i < 512; i++) {
            expTable[i] = expTable[i - 255];
        }
        logTable[0] = 0; // log(0) is undefined; never consulted
    }

    uint8_t mul(uint8_t a, uint8_t b) const {
        if (a == 0 || b == 0) return 0;
        return expTable[(unsigned) logTable[a] + (unsigned) logTable[b]];
    }

    // 2^e in GF(256); e may be any non-negative exponent (reduced mod 255).
    uint8_t pow2(unsigned e) const {
        return expTable[e % 255];
    }

    // a / b in GF(256); b must be non-zero.
    uint8_t div(uint8_t a, uint8_t b) const {
        if (a == 0) return 0;
        unsigned diff = (unsigned) logTable[a] + 255 - (unsigned) logTable[b];
        return expTable[diff % 255];
    }
};

const GF256 gf256;

/**
 * Reconstructs missing RAID-Z data column(s) in place, using either the
 * single P (XOR) parity or, for a double erasure, both the P and Q
 * syndromes -- the same math as OpenZFS's vdev_raidz_reconstruct().
 *
 * See the original source fork (sleuthkit-pool-verify's ZFS_POOL.cpp) for
 * the full derivation notes; ported unchanged EXCEPT that the "sector"
 * (row) size used to walk column buffers is now the caller's actual
 * unit_shift (vdev ashift) instead of a hardcoded 512 -- the source fork
 * hardcoded 9, which silently produced all-zero-filled "reconstructed"
 * data on any pool created at a different ashift (this project's own real
 * ZFS corpus fixtures use ashift=12; discovered and fixed via direct
 * verification against them).
 */
void raidzReconstructColumns(const std::vector<RAIDZ_COL> &dataCols,
                             std::vector<std::vector<char>> &colData,
                             uint64_t firstDataCol,
                             uint64_t rmCols,
                             const std::vector<uint64_t> &candidateMissing,
                             bool pAvailable, bool qAvailable,
                             uint8_t unit_shift) {
    const uint64_t sectorSize = 1ULL << unit_shift;

    uint64_t maxRows = 0;
    for (auto &rc : dataCols) {
        maxRows = MAX(maxRows, rc.size / sectorSize);
    }

    for (uint64_t row = 0; row < maxRows; row++) {
        uint64_t byteOff = row * sectorSize;

        std::vector<uint64_t> rowMissing;
        for (uint64_t m : candidateMissing) {
            if (byteOff + sectorSize <= dataCols.at(m).size) rowMissing.push_back(m);
        }

        if (rowMissing.empty()) continue; // fully present in this row already

        bool useP = pAvailable;
        bool useQ = qAvailable;
        if (rowMissing.size() == 1 && !pAvailable && !qAvailable) continue; // no redundancy left; leave zero-filled
        if (rowMissing.size() >= 2 && !(pAvailable && qAvailable)) continue; // insufficient redundancy; leave zero-filled
        if (rowMissing.size() == 1 && pAvailable) useQ = false; // prefer the simpler P/XOR path when available

        uint64_t mx = rowMissing.at(0);
        uint64_t my = (rowMissing.size() == 2) ? rowMissing.at(1) : mx;

        for (uint64_t b = 0; b < sectorSize; b++) {
            uint8_t pKnown = 0, qKnown = 0;

            for (uint64_t c = firstDataCol; c < dataCols.size(); c++) {
                if (c == mx || (rowMissing.size() == 2 && c == my)) continue;
                if (byteOff + sectorSize > dataCols.at(c).size) continue; // column absent this row

                uint8_t val = (uint8_t) colData.at(c).at(byteOff + b);
                pKnown ^= val;
                if (useQ) {
                    qKnown ^= gf256.mul(val, gf256.pow2((unsigned) (rmCols - 1 - c)));
                }
            }

            uint8_t pActual = useP ? (uint8_t) colData.at(0).at(byteOff + b) : 0;
            uint8_t qActual = useQ ? (uint8_t) colData.at(1).at(byteOff + b) : 0;

            if (rowMissing.size() == 1) {
                unsigned pos = (unsigned) (rmCols - 1 - mx);
                uint8_t result;
                if (useP) {
                    result = pActual ^ pKnown; // P = XOR of all data columns
                } else {
                    uint8_t qUnknown = qActual ^ qKnown;
                    result = gf256.div(qUnknown, gf256.pow2(pos));
                }
                colData.at(mx).at(byteOff + b) = (char) result;
            } else {
                unsigned px = (unsigned) (rmCols - 1 - mx);
                unsigned py = (unsigned) (rmCols - 1 - my);
                uint8_t a = gf256.pow2(px);
                uint8_t bq = gf256.pow2(py);

                uint8_t pUnknown = pActual ^ pKnown; // dx ^ dy
                uint8_t qUnknown = qActual ^ qKnown; // dx*a ^ dy*b

                uint8_t denom = a ^ bq;
                uint8_t dy = gf256.div((uint8_t) (qUnknown ^ gf256.mul(pUnknown, a)), denom);
                uint8_t dx = pUnknown ^ dy;

                colData.at(mx).at(byteOff + b) = (char) dx;
                colData.at(my).at(byteOff + b) = (char) dy;
            }
        }
    }
}

// Real ZFS keeps 4 redundant copies of each vdev's label (see OpenZFS's
// vdev_label.h): L0/L1 anchored 0/256KiB from the *start* of the vdev, L2/L3
// anchored 512KiB/256KiB before the *end* of the vdev, each label occupying
// a fixed VDEV_LABEL_SIZE (256KiB) region whose NVList config sub-region
// starts NVLIST_CONFIG_OFF (0x4004) bytes in (after an 8KiB blank pad + 8KiB
// boot header). The constructor below previously read only L0, so a single
// corrupted L0 copy (this project's own metadata_corrupt_vdev_label fixture)
// made an otherwise-fine member look entirely unusable.
constexpr uint64_t VDEV_LABEL_SIZE = 0x40000;
constexpr uint64_t NVLIST_CONFIG_OFF = 0x4004;

/**
 * Returns the true on-disk size (in bytes) of the ZFS vdev backing member
 * image `img` at partition-start offset `off`.
 *
 * This is NOT simply `img->size - off`: this project's real corpus disks are
 * GPT-wrapped, and `mmls` confirms the ZFS partition is followed by a small
 * Solaris Reserved partition and a final unallocated tail -- so `img->size -
 * off` overshoots the true vdev end by several MB, landing L2/L3 inside that
 * trailing slop instead of the real label. Opens a volume system on `img`
 * (same tsk_vs_open() pattern tsk_pool_verify.cpp's findZfsPartitionOffset()
 * already uses to find the ZFS partition's *start*) and looks for the
 * partition whose start matches `off`, returning that partition's own
 * length. Falls back to `img->size - off` when there's no volume system at
 * all on this image (a raw, non-partitioned member), which is the correct
 * vdev size in that case.
 */
uint64_t getVdevSize(TSK_IMG_INFO *img, TSK_OFF_T off) {
    TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
    if (vs == nullptr) {
        tsk_error_reset();
        return (uint64_t) img->size - (uint64_t) off;
    }

    uint64_t size = 0;
    bool found = false;
    for (const TSK_VS_PART_INFO *part = vs->part_list; part != nullptr; part = part->next) {
        TSK_OFF_T partStart = (TSK_OFF_T) part->start * vs->block_size + vs->offset;
        if (partStart == off) {
            size = (uint64_t) part->len * vs->block_size;
            found = true;
            break;
        }
    }
    tsk_vs_close(vs);

    if (!found) {
        return (uint64_t) img->size - (uint64_t) off;
    }
    return size;
}

/**
 * Computes the vdev-relative byte offset of the start of label `labelIdx`'s
 * (0-3) 256KiB (VDEV_LABEL_SIZE) region, given the vdev's true size in
 * bytes (see getVdevSize()). Returns false (leaving *labelStart untouched)
 * if the vdev is too small to plausibly hold a trailing L2/L3 copy -- e.g.
 * vdevSize wasn't determinable at all, or this is a tiny/corrupt image.
 *
 * Shared by every vdev-label reader in this file (NVList config lookup,
 * uberblock ring lookup, and any future dRAID label lookup) so the L0-L3
 * geometry is defined in exactly one place.
 */
bool labelStartOffset(int labelIdx, uint64_t vdevSize, uint64_t *labelStart) {
    switch (labelIdx) {
        case 0: *labelStart = 0; return true;
        case 1: *labelStart = VDEV_LABEL_SIZE; return true;
        case 2:
            if (vdevSize < 2 * VDEV_LABEL_SIZE) return false; // vdev too small/unknown for a trailing label
            *labelStart = vdevSize - 2 * VDEV_LABEL_SIZE;
            return true;
        case 3:
            if (vdevSize < VDEV_LABEL_SIZE) return false;
            *labelStart = vdevSize - VDEV_LABEL_SIZE;
            return true;
        default:
            return false; // unreachable (caller only ever passes 0-3)
    }
}

/**
 * Reads and parses whichever of a vdev member's 4 redundant label copies
 * (L0-L3) parses first, tried in physical order (L0, L1, L2, L3).
 *
 * NOTE: real ZFS instead selects the label with the freshest, checksum-
 * verified uberblock transaction group across all 4 copies (see
 * vdev_uberblock_load()/vdev_validate() in OpenZFS's vdev_label.c) --
 * reproducing that newest-uberblock-wins priority is out of scope here. This
 * is a simpler, honest "first one that parses successfully wins" fallback:
 * good enough to recover a member whose L0 alone is corrupted (this port's
 * actual target case), but it will not always pick the label OpenZFS itself
 * would consider authoritative if multiple copies parse but disagree. A
 * later dRAID port can reuse this same helper for its own label reads.
 *
 * Throws only if all 4 offsets fail to produce a parseable NVList.
 */
NVList *readVdevLabelNVList(TSK_IMG_INFO *img, TSK_OFF_T off, uint64_t vdevSize) {
    std::vector<char> diskData(112 * 1024);

    for (int labelIdx = 0; labelIdx < 4; labelIdx++) {
        uint64_t labelStart;
        if (!labelStartOffset(labelIdx, vdevSize, &labelStart)) continue;

        ssize_t n = tsk_img_read(img, off + (TSK_OFF_T) (labelStart + NVLIST_CONFIG_OFF),
                                  diskData.data(), diskData.size());
        if (n <= 0) continue;

        try {
            return new NVList(TSK_BIG_ENDIAN, (uint8_t *) diskData.data());
        }
        catch (...) {
            continue;
        }
    }

    throw std::runtime_error("ZFSPool: not a valid ZFS pool (bad vdev label NVList in all 4 label copies)");
}

/**
 * Reads and validates whichever of a vdev member's 4 redundant label copies
 * (L0-L3) yields a usable uberblock ring first, tried in the same physical
 * order as readVdevLabelNVList(). Each 256KiB label's uberblock-ring
 * sub-region lives at the same UberblockArray::START_UBERBLOCKARRAY offset
 * relative to *that label's own start* (see the file-level layout comment
 * above), so this reuses labelStartOffset() exactly like the NVList reader
 * does -- only the within-label sub-offset differs.
 *
 * This is what actually lets a pool recover from this project's own
 * metadata_corrupt_vdev_label fixture: that fixture corrupts a member's
 * entire L0 region (blank pad + boot header + NVList config + uberblock
 * ring together, not just the NVList config sub-region readVdevLabelNVList()
 * cares about) -- so a fix that only re-tried the NVList lookup would fix
 * pool *assembly* but still leave this constructor unable to elect any
 * uberblock at all for that member, hard-erroring one step later.
 *
 * Returns nullptr (never throws) if no label copy yields a ring with any
 * valid (non-corrupt) uberblock -- callers already treat "no uberblock
 * available from this member" as a normal, non-fatal outcome.
 */
UberblockArray *readVdevUberblockArray(TSK_IMG_INFO *img, TSK_OFF_T off, uint64_t vdevSize, ZFSPool *pool) {
    for (int labelIdx = 0; labelIdx < 4; labelIdx++) {
        uint64_t labelStart;
        if (!labelStartOffset(labelIdx, vdevSize, &labelStart)) continue;

        std::vector<char> ubData(UberblockArray::SIZE_UBERBLOCKARRAY);
        ssize_t n = tsk_img_read(img, off + (TSK_OFF_T) (labelStart + UberblockArray::START_UBERBLOCKARRAY),
                                  ubData.data(), ubData.size());
        if (n <= 0) continue;

        UberblockArray *candidate = new UberblockArray(TSK_LIT_ENDIAN, (uint8_t *) ubData.data(), pool);
        if (candidate->getMostrecent() != nullptr) {
            return candidate;
        }
        delete candidate;
    }
    return nullptr;
}

} // namespace

ZFSPool::ZFSPool(std::vector<img_t> &&imgs)
        : TSKPool(std::move(imgs)), blockFailures(), vdevs(), availableIDs(), no_all_vdevs(0), pool_guid(0),
          name(""), reconstructable(true), uberblock_array(nullptr) {
    if (_members.empty()) {
        throw std::runtime_error("ZFSPool: no member images supplied");
    }

    NVList *list = nullptr;
    NVList *vdev_tree = nullptr;
    uint64_t current_guid = 0;
    bool initialized = false;

    for (auto &member : _members) {
        TSK_IMG_INFO *img = member.first;
        TSK_OFF_T off = member.second;

        // Try all 4 redundant label copies (L0-L3), not just L0 -- see
        // readVdevLabelNVList()'s own comment above for why (this project's
        // metadata_corrupt_vdev_label fixture corrupts exactly L0). Throws
        // "not a valid ZFS pool" only if every one of the 4 copies fails to
        // parse.
        uint64_t vdevSize = getVdevSize(img, off);
        list = readVdevLabelNVList(img, off, vdevSize);

        current_guid = list->getIntValue("guid");
        auto vdevTreeArr = list->getNVListArray("vdev_tree");
        if (vdevTreeArr.empty()) {
            delete list;
            throw std::runtime_error("ZFSPool: vdev label NVList has no vdev_tree");
        }
        vdev_tree = vdevTreeArr.at(0);

        //initialize using first image (take its pool_guid and number of top-level vdevs)
        if (!initialized) {
            no_all_vdevs = list->getIntValue("vdev_children");
            pool_guid = list->getIntValue("pool_guid");
            name = list->getStringValue("name");
            initialized = true;
        }

        //if vdev not yet created
        ZFSVdev *temp = getVdevByID(vdev_tree->getIntValue("id"));
        if (temp == nullptr) {
            temp = new ZFSVdev(list);
            vdevs.push_back(temp);
        }
        delete list;

        if (!temp->addDevice(current_guid, img, off)) {
            if (tsk_verbose) {
                tsk_fprintf(stderr, "ZFSPool: device with GUID %" PRIu64 " is already present in the pool\n",
                            current_guid);
            }
        }
    }

    checkReconstructable();

    //get uberblock array
    //TODO: multiple uberblock arrays from available disks
    //until then: get the array with the most recent block
    //get any child that is available
    uint64_t highestTXG = 0;
    UberblockArray *temp_array = nullptr;
    for (auto *vdev : vdevs) {
        // NOTE: `vdev->getID()` is used directly as a *member image index*
        // below, not resolved via any vdev-topology/child lookup. This
        // matches the *source* fork's actual behavior exactly: its
        // constructor calls `pool->readData(vdevs.at(i)->getID(), ...)`
        // where `pool` is its TSK_POOL_INFO member -- i.e.
        // TSK_POOL_INFO::readData(), a raw `tsk_img_read()` against the Nth
        // *member image* at an absolute offset, using the top-level vdev's
        // ID as if it were a member-position index. That coincidentally
        // does the right thing only because every pool in scope here has a
        // single top-level vdev with id 0 (this project's own corpus is
        // exactly that: one raidz2 vdev) -- it is not a generally correct
        // way to locate "some available member of this vdev" for a
        // multi-top-level-vdev pool, but reproducing the source's exact
        // behavior (rather than inventing new vdev-aware logic not present
        // in the source) is the safer, narrower fix here; a known
        // limitation of this port. NOT touched by the label-copy
        // fallback below -- only which of *that same, possibly-wrong*
        // member's own 4 label copies gets tried is new.
        uint64_t memberIdx = vdev->getID();
        if (memberIdx >= _members.size()) continue;
        auto &member = _members.at(memberIdx);

        // Try all 4 redundant label copies' uberblock rings (L0-L3), not
        // just L0 -- see readVdevUberblockArray()'s own comment for why
        // this matters even after the NVList-config fallback above: this
        // project's metadata_corrupt_vdev_label fixture corrupts a
        // member's entire L0 region, uberblock ring included, so without
        // this the pool would still assemble but never find a usable
        // uberblock whenever the corrupted member happens to be the one
        // `memberIdx` points at.
        uint64_t vdevSize = getVdevSize(member.first, member.second);
        UberblockArray *candidate = readVdevUberblockArray(member.first, member.second, vdevSize, this);
        if (candidate == nullptr) {
            continue;
        }

        if (candidate->getMostrecent()->getTXG() > highestTXG) {
            delete temp_array;
            temp_array = candidate;
            highestTXG = candidate->getMostrecent()->getTXG();
        } else {
            delete candidate;
        }
    }
    uberblock_array = temp_array;

    // Deliberately NOT a hard failure: pool *assembly* (label/vdev-topology
    // parsing, which needs only one present disk's own label) is
    // independent of whether enough top-level-vdev redundancy is present to
    // reconstruct the uberblock ring (which needs the vdev's own fault
    // tolerance satisfied -- e.g. a raidz2 vdev with 3 of 4 children
    // missing cannot reconstruct anything, including its own uberblocks).
    // A pool with no accessible uberblock still has a valid, reportable
    // name/GUID/topology (see ZFSPoolCompat::poolstat()); only operations
    // that need to actually read pool *data* (getMOS() and beyond) require
    // a real uberblock and are guarded individually where used (see
    // getMostrecentUberblock() and tsk_pool_verify.cpp's verifyZfs()).

    // Required TSKPool base fields. ZFS has no native 128-bit UUID (its
    // pool_guid is a 64-bit value, reported separately via getPoolGuid()/
    // poolstat()), so _uuid is left at its default (all-zero) value.
    _block_size = 512; // matches unit_shift = 9 used throughout readData()/RAID-Z geometry
    _dev_block_size = _members[0].first->sector_size;
    uint64_t totalBytes = 0;
    for (auto &m : _members) totalBytes += (uint64_t) m.first->size;
    _num_blocks = _block_size != 0 ? totalBytes / _block_size : 0;
    _num_vols = 0; // ZFS pool-layer-only port has no APFS-style "volumes" concept
}

ZFSPool::~ZFSPool() {
    for (auto it : vdevs) {
        delete it;
    }
    delete uberblock_array;
}

ssize_t ZFSPool::read(uint64_t /*address*/, char * /*buf*/, size_t /*buf_size*/) const noexcept {
    // See zfs_pool.hpp: ZFS addressing is inherently vdev-relative, not
    // linear-pool-address-relative, so there is no meaningful
    // implementation of this pure-virtual method for ZFS. Always fails,
    // same spirit as LVMPool::read()'s own stub.
    return -1;
}

void ZFSPool::checkReconstructable() {
    //first: check if all top-level vdevs are usable
    for (auto *vdev : vdevs) {
        if (!vdev->isUsable()) {
            reconstructable = false;
            if (tsk_verbose) {
                tsk_fprintf(stderr, "%s top-level vdev with ID %" PRIu64 " is unavailable!\n",
                            vdev->getType().c_str(), vdev->getID());
            }
        } else {
            availableIDs.push_back(vdev->getID());
        }
    }

    //second: check if all top-level vdevs are present (e.g. missing single disk/file)
    if (no_all_vdevs > vdevs.size()) {
        reconstructable = false;
        if (tsk_verbose) {
            tsk_fprintf(stderr, "Missing %" PRIu64 " top-level vdev(s)!\n", (no_all_vdevs - vdevs.size()));
        }
    }
}

ZFSVdev *ZFSPool::getVdevByID(uint64_t id) const {
    for (auto *vdev : vdevs) {
        if (vdev->getID() == id)
            return vdev;
    }
    return nullptr;
}

void ZFSPool::readRawData(int dev, uint64_t offset, uint64_t size, vector<char> &buffer) {
    if (dev < 0 || static_cast<size_t>(dev) >= _members.size()) {
        throw std::out_of_range("ZFSPool::readRawData: member image index out of range");
    }

    auto &member = _members.at(static_cast<size_t>(dev));
    buffer.resize(size);
    ssize_t n = tsk_img_read(member.first, member.second + (TSK_OFF_T) offset, buffer.data(), size);
    if (n < 0) {
        throw std::runtime_error("ZFSPool::readRawData: tsk_img_read failed");
    }
}

void ZFSPool::readData(int tvdev_id, uint64_t offset, uint64_t length, vector<char> &buffer) {
    //get corresponding tvdev
    ZFSVdev *vdev = getVdevByID((uint64_t) tvdev_id);
    if (vdev == nullptr) {
        throw std::runtime_error("ZFSPool::readData: no such top-level vdev");
    }
    string vdev_type = vdev->getType();

    buffer.resize(length);

    if (vdev_type == "file" || vdev_type == "disk") {
        ZFSDevice child = vdev->getChild(0);
        tsk_img_read(child.img, child.offset + (TSK_OFF_T) (offset + 0x400000), buffer.data(), length);
    } else if (vdev_type == "mirror") {
        //get any child that is available
        bool found = false;
        for (uint64_t i = 0; i < vdev->getNoChildren() && !found; i++) {
            ZFSDevice temp = vdev->getChild(i);
            if (temp.available) {
                tsk_img_read(temp.img, temp.offset + (TSK_OFF_T) (offset + 0x400000), buffer.data(), length);
                found = true;
            }
        }
    } else if (vdev_type == "raidz") {
        // algorithm based on: https://github.com/zfsonlinux/zfs/blob/master/module/zfs/vdev_raidz.c
        std::vector<RAIDZ_COL> dataCols;
        RAIDZ_COL temp;
        // Real ZFS uses the vdev's own ashift as the column-striping unit
        // (see vdev_raidz_map_alloc() in OpenZFS), not a fixed 512-byte
        // sector -- this project's own real ZFS corpus fixtures are built
        // with ashift=12 (4K sectors), so hardcoding 9 here (as the source
        // fork did) would silently misalign every column read. Falls back
        // to 9 only if the label genuinely has no ashift recorded.
        uint8_t unit_shift = vdev->getAshift() != 0 ? (uint8_t) vdev->getAshift() : 9;
        uint64_t dcols = vdev->getNoChildren();
        uint64_t nparity = vdev->getParity();

        // blk_psize (the caller's usual `length` here) is always encoded on
        // disk as a multiple of 512 bytes (SPA_MINBLOCKSIZE), regardless of
        // the pool's ashift -- it is NOT guaranteed to be a multiple of
        // (1 << unit_shift) when ashift > 9 (e.g. a 3.5KB compressed block
        // on an ashift=12/4K-sector pool). Computing `s` directly from an
        // unaligned `length` silently truncates it via integer division,
        // under-reading the block and corrupting every downstream checksum
        // -- round the length up to a whole number of vdev sectors first;
        // callers (Blkptr::getData()/checkChecksum()) already truncate the
        // returned buffer back down to the real logical/physical size, so
        // returning a few extra padding bytes here is harmless.
        uint64_t alignedLength = roundup(length, (uint64_t) 1 << unit_shift);
        uint64_t b = offset >> unit_shift;
        uint64_t s = alignedLength >> unit_shift;
        uint64_t f = b % dcols;
        uint64_t o = (b / dcols) << unit_shift;
        uint64_t q, r, c, bc, col, acols, scols, coff, devidx, rc_size;
        uint64_t asize = 0;

        q = s / (dcols - nparity);
        r = s - q * (dcols - nparity);
        bc = (r == 0 ? 0 : r + nparity);

        if (q == 0) {
            acols = bc;
            scols = MIN(dcols, roundup(bc, nparity + 1));
        } else {
            acols = dcols;
            scols = dcols;
        }

        uint64_t rm_firstdatacol = nparity;

        for (c = 0; c < scols; c++) {
            col = f + c;
            coff = o;
            if (col >= dcols) {
                col -= dcols;
                coff += 1ULL << unit_shift;
            }

            if (c >= acols)
                rc_size = 0;
            else if (c < bc)
                rc_size = (q + 1) << unit_shift;
            else
                rc_size = q << unit_shift;

            temp.devid = col;
            temp.offset = coff;
            temp.size = rc_size;
            dataCols.push_back(temp);

            asize += rc_size;
        }

        if (rm_firstdatacol == 1 && (offset & (1ULL << 20))) {
            devidx = dataCols.at(0).devid;
            o = dataCols.at(0).offset;
            dataCols.at(0).devid = dataCols.at(1).devid;
            dataCols.at(0).offset = dataCols.at(1).offset;
            dataCols.at(1).devid = devidx;
            dataCols.at(1).offset = o;
        }

        buffer.resize(0);

        // Determine per-column availability up front (columns beyond acols
        // are zero-size placeholders from the scols rounding and never need
        // to be read or reconstructed).
        std::vector<bool> colAvailable(dataCols.size(), true);
        uint64_t rm_missingdata = 0;
        for (c = 0; c < dataCols.size(); c++) {
            if (dataCols.at(c).size == 0) continue;
            bool avail = vdev->getChild(dataCols.at(c).devid).available;
            colAvailable[c] = avail;
            if (!avail && c >= rm_firstdatacol) {
                rm_missingdata++;
            }
        }

        if (rm_missingdata == 0) {
            // Fast path, byte-identical to the original implementation: no
            // data column is missing, so parity never needs to be read or
            // consulted.
            vector<char> diskData;
            for (c = rm_firstdatacol; c < dataCols.size(); c++) {
                diskData.resize(dataCols.at(c).size);
                ZFSDevice child = vdev->getChild(dataCols.at(c).devid);
                tsk_img_read(child.img, child.offset + (TSK_OFF_T) (dataCols.at(c).offset + 0x400000),
                              diskData.data(), dataCols.at(c).size);
                buffer.insert(buffer.end(), diskData.data(), diskData.data() + dataCols.at(c).size);
            }
        } else {
            // At least one data column is unavailable/missing: read every
            // available column (including parity, which the fast path above
            // never touches) and reconstruct the missing data column(s) from
            // parity, mirroring OpenZFS's vdev_raidz_reconstruct().
            std::vector<std::vector<char>> colData(dataCols.size());
            for (c = 0; c < dataCols.size(); c++) {
                if (dataCols.at(c).size == 0) continue;
                colData[c].resize(dataCols.at(c).size, 0);
                if (colAvailable[c]) {
                    ZFSDevice child = vdev->getChild(dataCols.at(c).devid);
                    tsk_img_read(child.img, child.offset + (TSK_OFF_T) (dataCols.at(c).offset + 0x400000),
                                  colData[c].data(), dataCols.at(c).size);
                }
            }

            std::vector<uint64_t> missingDataIdx;
            for (c = rm_firstdatacol; c < dataCols.size(); c++) {
                if (dataCols.at(c).size != 0 && !colAvailable[c]) {
                    missingDataIdx.push_back(c);
                }
            }

            bool pAvailable = (nparity >= 1) && colAvailable[0];
            bool qAvailable = (nparity >= 2) && colAvailable[1];

            if (!missingDataIdx.empty()) {
                if (!pAvailable && !qAvailable) {
                    if (tsk_verbose) {
                        tsk_fprintf(stderr,
                                    "raidz: cannot reconstruct %zu missing data column(s) on vdev %d -- no parity "
                                    "column available -- returning zero-filled data\n",
                                    missingDataIdx.size(), tvdev_id);
                    }
                } else {
                    raidzReconstructColumns(dataCols, colData, rm_firstdatacol, acols, missingDataIdx, pAvailable,
                                             qAvailable, unit_shift);
                }
            }

            for (c = rm_firstdatacol; c < dataCols.size(); c++) {
                buffer.insert(buffer.end(), colData[c].data(), colData[c].data() + colData[c].size());
            }
        }

        // The column math above operates in whole vdev-sector units, so
        // when the caller's requested `length` (typically a Blkptr's psize,
        // always a 512-byte multiple but not necessarily a multiple of
        // (1 << unit_shift) -- see the alignedLength comment above) isn't
        // itself sector-aligned, `buffer` now holds a few bytes of trailing
        // padding beyond what was actually asked for. That's harmless for
        // most callers (Blkptr::getData()'s level==1 branch already
        // truncates to blk_psize itself) -- but ZFSPool::readData(Blkptr*,
        // ...) compares `buffer.size()` against blk_lsize to decide whether
        // decompression is needed, and a padded buffer.size() that no
        // longer equals blk_psize for a genuinely *uncompressed* block
        // would trip that check into misinterpreting plain, uncompressed
        // bytes as an LZ4 stream. Truncate back down to exactly what was
        // requested so this function's contract matches every other vdev
        // type's branch (return exactly `length` bytes).
        if (buffer.size() > length) {
            buffer.resize(length);
        }
    } else if (vdev_type == "draid") {
        // dRAID vdev-topology recognition (type/children/nparity/ashift,
        // plus draid_ndata/draid_nspares/draid_ngroups -- see ZFSVdev) is
        // implemented and was verified against a real, empirically-built
        // OpenZFS 2.2.2 draid1:3d:5c:1s pool with `zdb -l`: its label's
        // `children[]` array is flat and physical, exactly like raidz's,
        // which is all pstat()/topology reporting needs.
        //
        // Actual data reconstruction is NOT implemented. OpenZFS's dRAID
        // maps logical (row, data-column) pairs onto physical (child,
        // offset) pairs through a declustered *permutation* function
        // (see vdev_draid_permute_id() / draid_config generation in
        // OpenZFS's module/zfs/vdev_draid.c), which is a nontrivial
        // combinatorial algorithm, not a fixed stride like raidz's. That
        // algorithm was never ported from OpenZFS source, and an attempt
        // to reverse-engineer a row/child permutation table empirically
        // (by writing sequential markers to a live reference pool and
        // matching physical sector contents back to logical offsets) did
        // not reach a verified, general result before being abandoned as
        // too slow/fragile to trust. Rather than silently returning wrong
        // bytes, or falling through to the generic "vdev type ... is not
        // supported" catch-all below (indistinguishable from a genuinely
        // unrecognized/unsupported vdev type), fail loudly and specifically
        // here so callers get an honest, actionable signal.
        throw std::runtime_error(
            "ZFSPool::readData: dRAID data reconstruction is not implemented "
            "(vdev topology/pstat parsing for 'draid' is supported; the "
            "declustered permutation algorithm needed to read actual file "
            "content has not been ported/verified)");
    } else {
        throw std::runtime_error("ZFSPool::readData: vdev type '" + vdev_type + "' is not supported");
    }
}

void ZFSPool::readData(Blkptr *blkptr, vector<char> &buffer, bool decompress) {
    ZFSVdev *vdev = nullptr;
    dva goodDVA{};

    for (int i = 0; i < 3 && vdev == nullptr; i++) {
        vdev = this->getVdevByID(blkptr->getDVA(i).vdev);
        goodDVA = blkptr->getDVA(i);
    }

    if (vdev == nullptr) {
        uint64_t size = blkptr->getPsize();
        uint64_t size_decompressed = blkptr->getLsize();
        buffer.resize(size);
        if (buffer.size() != size_decompressed && decompress) {
            buffer.resize(size_decompressed);
        }
        //fill missing blocks with zeros
        std::fill(buffer.begin(), buffer.end(), 0);
        return;
    }

    uint64_t size = blkptr->getPsize();
    uint64_t size_decompressed = blkptr->getLsize();

    this->readData((int) goodDVA.vdev, goodDVA.offset, size, buffer);

    //decompress
    if (buffer.size() != size_decompressed && decompress) {
        vector<char> v(buffer);
        buffer.resize(size_decompressed);
        uint32_t bufferLength = tsk_getu32(TSK_BIG_ENDIAN, (uint8_t *) v.data());
        LZ4_decompress_safe(v.data() + 4, buffer.data(), bufferLength, size_decompressed);
    }
}

//util functions for handling zpools

ObjectSet *ZFSPool::getMOS(Uberblock *uberblock) {
    //read MOS block pointer
    vector<char> diskData;
    Blkptr *mos_ptr = uberblock->getRootbp();
    this->readData(mos_ptr, diskData);
    return new ObjectSet(TSK_LIT_ENDIAN, (uint8_t *) diskData.data(), this);
}

std::map<string, uint64_t> ZFSPool::getDatasets(ObjectSet *MOS) {
    std::map<string, uint64_t> datasets;

    // Same class of guard as ZFS_Functions.cpp's requireDnode() helper:
    // ObjectSet::getDnode() legitimately returns nullptr for a dnode this
    // pool can't reconstruct (e.g. degraded raidz2 with a missing member
    // whose surviving DVAs don't cover this specific block) -- confirmed via
    // this project's own c4_zfs_raidz2/degraded fixture with one disk
    // dropped, which crashed here (SIGSEGV in Dnode::getBonusValue on a null
    // `this`) before this guard existed. This call site lives in zfs_pool.cpp
    // rather than ZFS_Functions.cpp, so it can't reuse that file's static
    // requireDnode() directly; the check is duplicated here instead.
    auto rootDatasetDirectory = MOS->getDnode(getRootdatasetDirectoryID(MOS));
    if (rootDatasetDirectory == nullptr) {
        throw std::runtime_error("ZFSPool::getDatasets: root dataset directory dnode "
            "could not be reconstructed (missing/insufficient devices)");
    }
    auto childDirID = rootDatasetDirectory->getBonusValue("dd_child_dir_zapobj");
    auto entries = getZapEntriesFromChildZapObject(MOS->getDnode(childDirID));
    auto path = this->getPoolName();
    datasets.insert(std::pair<string, uint64_t>(path, getRootdatasetDirectoryID(MOS)));

    for (auto &it : entries) {
        if (it.first[0] != '$') {
            datasets.insert(std::pair<string, uint64_t>((path + "/" + it.first), it.second));
            getChildDatasets(MOS, it.second, &datasets, (path + "/" + it.first));
        }
    }

    return datasets;
}

string ZFSPool::getPoolName() {
    // extracts the pool name from the NV list at the beginning of the
    // first member image's label (raw member index 0, not vdev topology --
    // matches the original fork's readRawData(0, ...) call here). Uses the
    // same 4-label (L0-L3) fallback as the constructor -- see
    // readVdevLabelNVList()'s comment above -- instead of only ever reading
    // L0, so a corrupted L0 on member 0 alone doesn't make this throw.
    TSK_IMG_INFO *img = _members.at(0).first;
    TSK_OFF_T off = _members.at(0).second;
    uint64_t vdevSize = getVdevSize(img, off);

    NVList *list = readVdevLabelNVList(img, off, vdevSize);
    string result = list->getStringValue("name");
    delete list;
    return result;
}

ObjectSet *ZFSPool::getObjectSetFromDnode(Dnode *dnode) {
    std::vector<char> datasetData;
    dnode->getBonusBlkptrData(datasetData);
    // Same class of guard as ZAP.cpp's own fix: a genuinely unreconstructable
    // dataset (e.g. corruption/missing devices leave this dnode's own block
    // pointer tree unreadable) leaves datasetData empty, and
    // datasetData.data() on an empty vector is not guaranteed non-null --
    // dereferencing it inside ObjectSet/Dnode's constructor is a real,
    // reproducible SIGSEGV (found via this project's own
    // c4_zfs_raidz2/partial_failed fixture), not a hypothetical case.
    if (datasetData.empty()) {
        throw std::runtime_error("ZFSPool::getObjectSetFromDnode: no data to parse (empty/unreconstructable dnode read)");
    }
    return new ObjectSet(TSK_LIT_ENDIAN, (uint8_t *) datasetData.data(), this);
}
