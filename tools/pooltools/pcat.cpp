/*
** pcat
** The Sleuth Kit
**
** Reads `length` bytes at a pool-level offset and writes them to stdout.
** The pool-layer counterpart of `icat`: where pstat reports and
** tsk_pool_verify walks, pcat is the one tool in this build that hands a
** caller actual bytes out of a reconstructed (or unreconstructable) pool.
**
** WHY THIS EXISTS. This build ships no fls/istat/icat for the pool layer, so
** the read paths in tsk/pool/btrfs_pool.cpp and tsk/pool/zfs_pool.cpp -- the
** ones that zero-fill a stripe or raidz row they cannot reconstruct -- could
** only ever be inspected by reading their source. That makes the central
** question about them ("when a read crosses the reconstruction boundary, are
** the returned bytes distinguishable from real content, and is the caller
** told?") unanswerable by measurement. pcat exists to make it answerable:
** it is a deliberately minimal, faithful caller of those exact APIs.
**
** PCAT MUST NOT MARK THE GAP. That is the point, and it is a constraint on
** this file, not an oversight in it. Whether the reader localises its own
** failures is precisely what is being measured, so pcat reports only what
** the pool API actually gives a caller back:
**
**   - the byte count it returned (the vector's size / the ssize_t)
**   - whether it threw
**   - whatever the pool itself chose to write to stderr
**
** pcat adds no availability check of its own, consults no chunk tree, and
** never annotates the output stream. Any range list a caller could build
** from pcat's behaviour is a range list the underlying API supports. If a
** future change to this file starts inferring gaps, the measurement it
** exists for is destroyed.
**
** OFFSET SEMANTICS differ per pool type, because the two readers do:
**   btrfs  -s is a pool LOGICAL address, resolved through the chunk tree
**          (RAID0/1/5/6/10-aware) by BtrfsPool::readData().
**   zfs    -s is an offset within one top-level vdev (select it with -V,
**          default 0), as taken by ZFSPool::readData(tvdev_id, off, len, buf).
**          This is the raidz row-reconstruction entry point; it is NOT a
**          linear pool address and NOT a DVA.
**
** -Z disables btrfs's `fillWithZeros` (default on), which selects the other
** documented branch of the same read loop. It is a distinct measurement, not
** a convenience: with zero-filling off, an unreadable stripe is appended to
** the caller's buffer without being cleared first.
**
** -v raises tsk_verbose. Several pool read paths emit their only diagnostic
** about an unreconstructable region behind that flag, so whether a message
** appears at all is itself a measurable property of the reader and needs both
** states to be reachable from the command line.
**
** Exit codes:
**   0 - the read returned at least one byte (bytes are on stdout).
**   1 - hard error: pool could not be assembled, arguments invalid, or the
**       read threw. Nothing usable on stdout.
**   2 - the pool assembled and the read completed but returned zero bytes.
**
** Usage: pcat [-P zfs|btrfs] [-o imgoffset_sectors] [-b sector_size]
**             [-V tvdev_id] [-Z] [-v] -s offset -l length image [image ...]
**
** This software is distributed under the Common Public License 1.0
*/

#include "tsk/tsk_tools_i.h"
#include <locale.h>

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include <tsk/libtsk.h>
#include "tsk/pool/tsk_pool.h"

#include "tsk/pool/zfs_pool.hpp"
#include "tsk/pool/zfs_pool_compat.hpp"
#include "tsk/pool/btrfs_pool.hpp"

using namespace std;

static TSK_TCHAR *progname;

static void usage() {
    TFPRINTF(stderr,
        _TSK_T("usage: %s [-P zfs|btrfs] [-o imgoffset_sectors] [-b sector_size] "
               "[-V tvdev_id] [-Z] [-v] -s offset -l length image [image ...]\n"),
        progname);
    tsk_fprintf(stderr, "\t-s offset: byte offset to read from. For btrfs a pool LOGICAL address; "
                        "for zfs an offset within top-level vdev -V\n");
    tsk_fprintf(stderr, "\t-l length: number of bytes to read\n");
    tsk_fprintf(stderr, "\t-V tvdev_id: zfs top-level vdev id (default 0); ignored for btrfs\n");
    tsk_fprintf(stderr, "\t-Z: btrfs only -- pass fillWithZeros=false to readData()\n");
    tsk_fprintf(stderr, "\t-v: verbose output to stderr (raises tsk_verbose)\n");
    tsk_fprintf(stderr, "\t-o imgoffset_sectors: force this offset on every image "
                        "(default: auto-detect per image)\n");
    tsk_fprintf(stderr, "\t-b sector_size: device sector size in bytes\n");
    exit(1);
}

// Same auto-detection tsk_pool_verify uses, and for the same reason: this
// project's real Btrfs corpus images have no GPT wrapper at all, while
// synthetic fixtures may. Kept a local copy rather than shared, so that
// changing one tool's detection cannot silently change the other's.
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
    TSK_OFF_T readOffset = -1;
    TSK_OFF_T readLength = -1;
    int tvdevId = 0;
    bool fillWithZeros = true;
    int ch;
    TSK_TCHAR *cp;

    while ((ch = GETOPT(argc, argv, _TSK_T("b:l:o:P:s:vV:Z"))) > 0) {
        switch (ch) {
        case _TSK_T('b'):
            ssize = (unsigned int) TSTRTOUL(OPTARG, &cp, 0);
            if (*cp || ssize < 1) {
                TFPRINTF(stderr, _TSK_T("invalid argument: sector size must be positive: %"
                    PRIttocTSK "\n"), OPTARG);
                usage();
            }
            break;
        case _TSK_T('s'):
            if ((readOffset = tsk_parse_offset(OPTARG)) == -1) {
                tsk_error_print(stderr);
                exit(1);
            }
            break;
        case _TSK_T('l'):
            if ((readLength = tsk_parse_offset(OPTARG)) == -1) {
                tsk_error_print(stderr);
                exit(1);
            }
            break;
        case _TSK_T('V'):
            tvdevId = (int) TSTRTOUL(OPTARG, &cp, 0);
            if (*cp) {
                TFPRINTF(stderr, _TSK_T("invalid argument: vdev id: %" PRIttocTSK "\n"), OPTARG);
                usage();
            }
            break;
        case _TSK_T('Z'):
            fillWithZeros = false;
            break;
        case _TSK_T('v'):
            tsk_verbose++;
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
                TFPRINTF(stderr, _TSK_T("pcat only supports -P zfs or -P btrfs\n"));
                usage();
            }
            break;
        default:
            usage();
        }
    }

    if (readOffset < 0 || readLength <= 0) {
        tsk_fprintf(stderr, "Both -s offset and a positive -l length are required\n");
        usage();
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
            TFPRINTF(stderr, _TSK_T("pcat: could not open image: %" PRIttocTSK "\n"), single[0]);
            exit(1);
        }

        TSK_OFF_T offset;
        if (imgaddrSectors >= 0) {
            offset = imgaddrSectors * img->sector_size;
            if (offset >= img->size) {
                tsk_fprintf(stderr, "Sector offset supplied is larger than disk image "
                    "(maximum: %" PRIu64 ")\n", img->size / img->sector_size);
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
        tsk_fprintf(stderr, "pcat: could not assemble a pool from the given image(s); it may be "
            "genuinely unrecoverable (e.g. too many missing/damaged devices) or not a supported "
            "(ZFS/Btrfs) pool\n");
        exit(1);
    }

    vector<char> buffer;
    try {
        if (pool_info->ctype == TSK_POOL_TYPE_ZFS) {
            ZFSPoolCompat *zpoolCompat = static_cast<ZFSPoolCompat *>(pool_info->impl);
            ZFSPool *zpool = static_cast<ZFSPool *>(zpoolCompat);
            zpool->readData(tvdevId, (uint64_t) readOffset, (uint64_t) readLength, buffer);
        } else if (pool_info->ctype == TSK_POOL_TYPE_BTRFS) {
            BtrfsPool *pool = static_cast<BtrfsPool *>(pool_info->impl);
            pool->readData((uint64_t) readOffset, (uint64_t) readLength, buffer, fillWithZeros);
        } else {
            tsk_fprintf(stderr, "pcat: assembled pool is neither ZFS nor Btrfs "
                "(unsupported/unexpected pool implementation)\n");
            exit(1);
        }
    } catch (const std::exception &e) {
        tsk_fprintf(stderr, "pcat: read threw: %s\n", e.what());
        exit(1);
    } catch (...) {
        tsk_fprintf(stderr, "pcat: read threw an unknown exception\n");
        exit(1);
    }

    // The byte count is the ONLY thing pcat reports about the read itself, and
    // it is reported because every caller of these APIs can see it. It is not
    // a gap mark: it says how much came back, never which parts of it are real.
    tsk_fprintf(stderr, "pcat: requested %" PRIdOFF " bytes, returned %zu\n",
                readLength, buffer.size());

    if (buffer.empty())
        exit(2);

    size_t written = fwrite(buffer.data(), 1, buffer.size(), stdout);
    fflush(stdout);
    if (written != buffer.size()) {
        tsk_fprintf(stderr, "pcat: short write to stdout (%zu of %zu bytes)\n",
                    written, buffer.size());
        exit(1);
    }

    exit(0);
}
