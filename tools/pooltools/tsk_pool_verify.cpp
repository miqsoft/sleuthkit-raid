/*
** tsk_pool_verify
** The Sleuth Kit
**
** Walks a ZFS or Btrfs pool's content and reports, as one JSON line per
** failure on stdout, every checksum mismatch or unavailable
** (unreconstructable) block/chunk found along the way.
**
** This is the merged pool-layer-only port of sleuthkit-pool-verify's
** tsk_pool_verify onto mainline's offset-aware TSKPool framework: the ZFS
** side (tsk/pool/zfs_pool.hpp) and Btrfs side (tsk/pool/btrfs_pool.hpp) were
** ported independently (see each header's own comments for the respective
** walk strategy) and are combined here into one dispatching binary, exactly
** as this project's pstat already does via TSK_POOL_TYPE_ENUM/ctype.
**
** Unlike the source fork's directory-scanned, offset-0-assumed
** TSK_POOL_INFO, this port takes one or more explicit image path arguments
** (each opened via tsk_img_open) and calls mainline's tsk_pool_open_img(),
** which needs an explicit per-image offset array. By default each image's
** offset is auto-detected via tsk_vs_open() (GPT/MBR partition scan,
** falling back to 0 for an already-offset-0 image -- e.g. this project's
** real, non-GPT-wrapped Btrfs corpus fixtures); pass -o to force the same
** uniform offset (in sectors) on every image instead (e.g. for a
** GPT-wrapped synthetic fixture where auto-detection should be bypassed).
**
** Exit codes:
**   0 - pool assembled and walked cleanly; zero failures found.
**   2 - pool assembled and walked; one or more checksum/availability
**       failures found (see stdout, one JSON object per line).
**   1 - hard error: the pool could not be assembled at all (image(s)
**       unreadable, or genuinely unrecoverable -- e.g. too many
**       missing/damaged devices).
**
** Usage: tsk_pool_verify [-P zfs|btrfs] [-o imgoffset_sectors] [-b sector_size] image [image ...]
**
** This software is distributed under the Common Public License 1.0
*/

#include "tsk/tsk_tools_i.h"
#include <locale.h>

#include <cstdint>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <tsk/libtsk.h>
#include "tsk/pool/tsk_pool.h"

#include "tsk/pool/zfs_pool.hpp"
#include "tsk/pool/zfs_pool_compat.hpp"
#include "tsk/fs/zfs/ZFS_Functions.h"
#include "tsk/fs/zfs/Dnode.h"
#include "tsk/fs/zfs/ObjectSet.h"
#include "tsk/fs/zfs/ZAP.h"
#include "tsk/fs/zfs/UberblockArray.h"

#include "tsk/pool/btrfs_pool.hpp"
#include "tsk/fs/btrfs/Basics/Basics.h"
#include "tsk/fs/btrfs/Trees/Trees.h"
#include "tsk/fs/btrfs/Trees/SuperBlock.h"
#include "tsk/fs/btrfs/Examiners/Examiners.h"

using namespace std;

static TSK_TCHAR *progname;

static void usage() {
    TFPRINTF(stderr,
        _TSK_T("usage: %s [-P zfs|btrfs] [-o imgoffset_sectors] [-b sector_size] image [image ...]\n"),
        progname);
    exit(1);
}

// Finds the start offset (in bytes, from the start of `img`) of a pool
// member's partition on a real, GPT/MBR-wrapped disk image. Falls back to
// offset 0 if the image has no detectable volume system at all (e.g. an
// already partition-stripped raw fixture, or this project's real Btrfs
// corpus, which mkfs.btrfs writes directly to the raw device with no GPT
// wrapper at all).
static TSK_OFF_T autoDetectPartitionOffset(TSK_IMG_INFO *img) {
    TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
    if (vs == nullptr) {
        tsk_error_reset();
        return 0;
    }

    TSK_OFF_T offset = 0;
    bool found = false;
    const TSK_VS_PART_INFO *fallback = nullptr;

    for (const TSK_VS_PART_INFO *part = vs->part_list; part != nullptr; part = part->next) {
        if (!(part->flags & TSK_VS_PART_FLAG_ALLOC)) continue;

        if (fallback == nullptr) fallback = part;

        if (part->desc != nullptr) {
            string desc(part->desc);
            if (desc.find("ZFS") != string::npos || desc.find("zfs") != string::npos ||
                desc.find("Solaris") != string::npos || desc.find("Linux") != string::npos) {
                offset = (TSK_OFF_T) part->start * vs->block_size + vs->offset;
                found = true;
                break;
            }
        }
    }

    if (!found && fallback != nullptr) {
        offset = (TSK_OFF_T) fallback->start * vs->block_size + vs->offset;
        found = true;
    }

    tsk_vs_close(vs);
    return found ? offset : 0;
}

// ---------------------------------------------------------------------------
// ZFS side: nothing before this ever kept a ZFS failure list -- Blkptr's
// checksum/availability checks just throw, and the constructor's own caller
// silently swallows it and moves on. ZFSPool::blockFailures (populated
// directly from Blkptr.cpp) gives this tool a failure list to read back. The
// walk below just needs to exercise every dnode's getData() so every blkptr
// in the pool actually gets constructed at least once.
// ---------------------------------------------------------------------------

static void walkZfsObjectTree(ZFSPool *zpool, ObjectSet *topMOS, ObjectSet *os, uint64_t dnodeID,
                               std::map<string, uint64_t> &datasets, bool isDirectory, const string &path) {
    ZAP *zap = nullptr;
    ObjectSet *nextObjectSet = nullptr;

    if (!isDirectory) {
        Dnode *dataset = os->getDnode(dnodeID);
        if (dataset == nullptr)
            return;
        nextObjectSet = zpool->getObjectSetFromDnode(dataset);
        Dnode *masterNode = nextObjectSet->getDnode(1);
        if (masterNode == nullptr) {
            delete nextObjectSet;
            return;
        }
        zap = getZAPFromDnode(masterNode);
        uint64_t rootDirectoryId = zap->getValue("ROOT");
        delete zap;
        Dnode *rootDirectory = nextObjectSet->getDnode(rootDirectoryId);
        if (rootDirectory == nullptr) {
            delete nextObjectSet;
            return;
        }
        zap = getZAPFromDnode(rootDirectory);
    } else {
        Dnode *dnode = os->getDnode(dnodeID);
        if (dnode == nullptr)
            return;
        zap = getZAPFromDnode(dnode);
        nextObjectSet = os;
    }

    for (auto &it : zap->entries) {
        uint64_t value = it.second;
        uint8_t type = *(((uint8_t *) &(it.second)) + 7);

        if (type == 0x80) {
            try {
                Dnode *fileDnode = nextObjectSet->getDnode(unsigned(value));
                if (fileDnode != nullptr) {
                    vector<char> data;
                    fileDnode->getData(data);
                }
            } catch (...) {
            }
        } else if (type == 0x40) {
            // A single unreconstructable dataset/directory subtree (e.g.
            // ZFSPool::getObjectSetFromDnode() throwing on genuinely
            // unreadable dnode data -- see its own comment) must not abort
            // the walk of every OTHER sibling dataset still left to visit;
            // scope the catch to just this recursive descent, mirroring the
            // already-local try/catch around the file-read case above.
            try {
                if (datasets.find(path + "/" + it.first) == datasets.end()) {
                    walkZfsObjectTree(zpool, topMOS, nextObjectSet, unsigned(value), datasets, true,
                                       path + "/" + it.first);
                } else {
                    walkZfsObjectTree(zpool, topMOS, topMOS,
                                       getHeaddatasetID(topMOS, datasets[path + "/" + it.first]), datasets, false,
                                       path + "/" + it.first);
                }
            } catch (...) {
            }
        }
    }

    if (!isDirectory)
        delete nextObjectSet;
    delete zap;
}

static int verifyZfs(ZFSPool *zpool) {
    Uberblock *ub = zpool->getMostrecentUberblock();
    if (ub == nullptr) {
        throw std::runtime_error("no top-level vdev has enough redundancy to read any uberblock");
    }

    try {
        ObjectSet *MOS = zpool->getMOS(ub);
        std::map<string, uint64_t> datasets = zpool->getDatasets(MOS);
        uint64_t rootDatasetDirectoryID = getRootdatasetDirectoryID(MOS);

        walkZfsObjectTree(zpool, MOS, MOS, getHeaddatasetID(MOS, rootDatasetDirectoryID), datasets, false,
                           zpool->getPoolName());

        delete MOS;
    } catch (...) {
        cerr << "tsk_pool_verify: warning: ZFS content walk did not complete cleanly; "
                "reporting failures found before the interruption" << endl;
    }

    int failures = 0;
    for (auto &f : zpool->blockFailures) {
        cout << "{\"pool_type\":\"zfs\""
             << ",\"failure_type\":\"" << f.type << "\""
             << ",\"vdev\":" << f.vdev
             << ",\"offset\":" << f.offset;
        if (f.type == "checksum")
            cout << ",\"checksum_type\":" << (unsigned) f.checksumType;
        cout << "}" << endl;
        failures++;
    }

    return failures;
}

// ---------------------------------------------------------------------------
// Btrfs side: see tsk/pool/btrfs_pool.hpp for why this walks each
// subvolume's item tree directly (via TreeExaminer::treeTraverse()) instead
// of going through a FilesystemTree, which was never ported (pool-layer-only
// scope: RAID reconstruction only needs chunkTree, CSUM_TREE indexing only
// needs rootTree, both built by initializeRootTree() alone).
// ---------------------------------------------------------------------------

using namespace btrForensics;

static const BtrfsNode *loadTreeRoot(BtrfsPool *pool, TSK_ENDIAN_ENUM endian, uint64_t blockNum) {
    vector<char> headerArr;
    pool->readData(blockNum, BtrfsHeader::SIZE_OF_HEADER, headerArr);
    BtrfsHeader *header = new BtrfsHeader(endian, (uint8_t *) headerArr.data());

    uint64_t itemListStart = blockNum + BtrfsHeader::SIZE_OF_HEADER;
    if (header->isLeafNode())
        return new LeafNode(pool, header, endian, itemListStart);
    else
        return new InternalNode(pool, header, endian, itemListStart);
}

static void walkBtrfsAllSubvolumes(BtrfsPool *pool) {
    TreeExaminer *examiner = pool->examiner;

    vector<const BtrfsItem *> rootItems;
    examiner->treeTraverse(examiner->rootTree, [&rootItems](const LeafNode *leaf) {
        filterItems(leaf, ItemType::ROOT_ITEM, rootItems);
    });

    for (auto rootItemPtr : rootItems) {
        const RootItem *rootItem = static_cast<const RootItem *>(rootItemPtr);

        const BtrfsNode *subvolRoot = nullptr;
        try {
            subvolRoot = loadTreeRoot(pool, TSK_LIT_ENDIAN, rootItem->getBlockNumber());
        } catch (...) {
            continue;
        }

        vector<const BtrfsItem *> extents;
        examiner->treeTraverse(subvolRoot, [&extents](const LeafNode *leaf) {
            filterItems(leaf, ItemType::EXTENT_DATA, extents);
        });

        for (auto extentPtr : extents) {
            const ExtentData *extent = static_cast<const ExtentData *>(extentPtr);
            if (extent->type == 0)
                continue; // Inline extent: not CSUM_TREE-covered, nothing to verify.
            if (extent->numOfBytes == 0)
                continue; // Hole (no on-disk bytes referenced).

            try {
                vector<char> buffer;
                pool->readData(extent->logicalAddress + extent->extentOffset,
                                extent->numOfBytes, buffer, true);
            } catch (...) {
            }
        }

        delete subvolRoot;
    }
}

static int verifyBtrfs(BtrfsPool *pool) {
    walkBtrfsAllSubvolumes(pool);

    int failures = 0;

    for (auto &f : pool->checksumFailures) {
        cout << "{\"pool_type\":\"btrfs\""
             << ",\"failure_type\":\"checksum\""
             << ",\"logical_addr\":" << f.logicalAddr
             << ",\"expected\":" << f.expected
             << ",\"actual\":" << f.actual
             << "}" << endl;
        failures++;
    }

    vector<const BtrfsItem *> chunks;
    pool->examiner->treeTraverse(pool->examiner->chunkTree->chunkRoot, [&chunks](const LeafNode *leaf) {
        filterItems(leaf, ItemType::CHUNK_ITEM, chunks);
    });

    for (auto item : chunks) {
        const ChunkItem *chunk = static_cast<const ChunkItem *>(item);
        if (!pool->isChunkDataAvailable(chunk)) {
            cout << "{\"pool_type\":\"btrfs\""
                 << ",\"failure_type\":\"availability\""
                 << ",\"logical_addr\":" << chunk->itemHead->key.offset
                 << ",\"chunk_type\":\"" << getRAIDFromFlag(chunk->getType()) << "\""
                 << "}" << endl;
            failures++;
        }
    }

    return failures;
}

int main(int argc, char **argv1) {
    TSK_TCHAR **argv;

#ifdef TSK_WIN32
    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv == NULL) {
        fprintf(stderr, "Error getting wide arguments\n");
        exit(1);
    }
#else
    argv = (TSK_TCHAR **) argv1;
#endif
    progname = argv[0];
    setlocale(LC_ALL, "");

    TSK_OFF_T imgaddrSectors = -1; // -1 == not given: auto-detect per image
    unsigned int ssize = 0;
    TSK_POOL_TYPE_ENUM pooltype = TSK_POOL_TYPE_DETECT;
    int ch;
    TSK_TCHAR *cp;

    while ((ch = GETOPT(argc, argv, _TSK_T("b:o:P:"))) > 0) {
        switch (ch) {
        case _TSK_T('b'):
            ssize = (unsigned int) TSTRTOUL(OPTARG, &cp, 0);
            if (*cp || ssize < 1) {
                TFPRINTF(stderr, _TSK_T("invalid argument: sector size must be positive: %" PRIttocTSK "\n"), OPTARG);
                usage();
            }
            break;
        case _TSK_T('o'):
            if ((imgaddrSectors = tsk_parse_offset(OPTARG)) == -1) {
                tsk_error_print(stderr);
                exit(1);
            }
            break;
        case _TSK_T('P'):
            pooltype = tsk_pool_type_toid(OPTARG);
            if (pooltype != TSK_POOL_TYPE_ZFS && pooltype != TSK_POOL_TYPE_BTRFS) {
                TFPRINTF(stderr, _TSK_T("tsk_pool_verify only supports -P zfs or -P btrfs\n"));
                usage();
            }
            break;
        default:
            usage();
        }
    }

    if (OPTIND >= argc) {
        tsk_fprintf(stderr, "Missing image name(s)\n");
        usage();
    }

    int numImgs = argc - OPTIND;
    vector<std::unique_ptr<TSK_IMG_INFO, decltype(&tsk_img_close)>> imgHolders;
    vector<TSK_IMG_INFO *> imgs;
    vector<TSK_OFF_T> offsets;

    for (int i = 0; i < numImgs; i++) {
        TSK_TCHAR *single[1] = { argv[OPTIND + i] };
        TSK_IMG_INFO *img = tsk_img_open(1, single, TSK_IMG_TYPE_DETECT, ssize);
        if (img == nullptr) {
            tsk_error_print(stderr);
            TFPRINTF(stderr, _TSK_T("tsk_pool_verify: could not open image: %" PRIttocTSK "\n"), single[0]);
            exit(1);
        }

        TSK_OFF_T offset;
        if (imgaddrSectors >= 0) {
            offset = imgaddrSectors * img->sector_size;
            if (offset >= img->size) {
                tsk_fprintf(stderr, "Sector offset supplied is larger than disk image (maximum: %"
                    PRIu64 ")\n", img->size / img->sector_size);
                tsk_img_close(img);
                exit(1);
            }
        } else {
            offset = autoDetectPartitionOffset(img);
        }

        imgHolders.emplace_back(img, tsk_img_close);
        imgs.push_back(img);
        offsets.push_back(offset);
    }

    std::unique_ptr<const TSK_POOL_INFO, decltype(&tsk_pool_close)> pool_info{
        tsk_pool_open_img(numImgs, imgs.data(), offsets.data(), pooltype),
        tsk_pool_close
    };

    if (!pool_info) {
        tsk_error_print(stderr);
        tsk_fprintf(stderr, "tsk_pool_verify: could not assemble a pool from the given "
            "image(s); it may be genuinely unrecoverable (e.g. too many missing/damaged "
            "devices) or not a supported (ZFS/Btrfs) pool\n");
        exit(1);
    }

    int failures = 0;
    try {
        if (pool_info->ctype == TSK_POOL_TYPE_ZFS) {
            ZFSPoolCompat *zpoolCompat = static_cast<ZFSPoolCompat *>(pool_info->impl);
            failures = verifyZfs(static_cast<ZFSPool *>(zpoolCompat));
        } else if (pool_info->ctype == TSK_POOL_TYPE_BTRFS) {
            failures = verifyBtrfs(static_cast<BtrfsPool *>(pool_info->impl));
        } else {
            tsk_fprintf(stderr, "tsk_pool_verify: assembled pool is neither ZFS nor Btrfs "
                "(unsupported/unexpected pool implementation)\n");
            exit(1);
        }
    } catch (...) {
        tsk_fprintf(stderr, "tsk_pool_verify: hard error walking pool contents\n");
        exit(1);
    }

    exit(failures > 0 ? 2 : 0);
}
