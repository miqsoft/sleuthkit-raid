/*
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 */
#include "tsk/base/tsk_base_i.h"

#include "btrfs_pool_compat.hpp"

#include <sstream>
#include <stdexcept>

#include "tsk/fs/btrfs/Trees/SuperBlock.h"
#include "tsk/img/pool.hpp"
#include "tsk/img/legacy_cache.h"
#include "tsk/img/tsk_img_i.h"
#include "btrfs_logical.h"

uint8_t BtrfsPoolCompat::poolstat(FILE *hFile) const noexcept try {
    tsk_fprintf(hFile, "POOL CONTAINER INFORMATION\n");
    tsk_fprintf(hFile, "--------------------------------------------\n\n");
    tsk_fprintf(hFile, "Type: Btrfs\n");
    tsk_fprintf(hFile, "==============================================\n");

    std::ostringstream oss;
    print(oss);
    tsk_fprintf(hFile, "%s", oss.str().c_str());

    return 0;
} catch (const std::exception &e) {
    tsk_error_reset();
    tsk_error_set_errno(TSK_ERR_POOL_GENPOOL);
    tsk_error_set_errstr("%s", e.what());
    return 1;
}

static ssize_t btrfs_logical_img_read(TSK_IMG_INFO *img_info, TSK_OFF_T offset, char *buf, size_t len) {
    IMG_POOL_INFO *pimg = (IMG_POOL_INFO *) img_info;
    return tsk_btrfs_pool_logical_read(pimg->pool_info, offset, buf, len);
}

//! Exact pass-through instead of TSK's 64 KiB read cache: the pool sees
//! exactly the reads the file system code makes, so one unreadable sector
//! never fails a read of its readable neighbours (cf. tsk/raid/fsread.cpp).
static ssize_t btrfs_logical_img_exact_read(TSK_IMG_INFO *img_info, TSK_OFF_T offset, char *buf, size_t len) {
    if (offset < 0 || offset >= img_info->size)
        return 0;
    if ((TSK_OFF_T) len > img_info->size - offset)
        len = (size_t) (img_info->size - offset);
    return btrfs_logical_img_read(img_info, offset, buf, len);
}

static void btrfs_logical_img_close(TSK_IMG_INFO *img_info) {
    tsk_img_free(img_info);
}

static void btrfs_logical_img_imgstat(TSK_IMG_INFO * /*img_info*/, FILE *hFile) {
    tsk_fprintf(hFile, "IMAGE FILE INFORMATION\n");
    tsk_fprintf(hFile, "--------------------------------------------\n");
    tsk_fprintf(hFile, "Image Type: btrfs pool logical address space\n");
}

//! The pool's logical address space as an image: reads go
//! through BtrfsPool::read_partial (tsk/raid's ChunkStream port) and are
//! strict -- a byte that cannot be produced fails the read, it is never
//! returned as zero. tsk/fs/btrfs.cpp recognizes this image (pool image of
//! a Btrfs pool) and opens the file system in logical mode over it, so
//! fls/icat/istat work across the member devices. pvol_block is ignored
//! (a Btrfs pool has one logical address space).
TSK_IMG_INFO* BtrfsPoolCompat::getImageInfo(const TSK_POOL_INFO *pool_info, TSK_DADDR_T pvol_block) noexcept try {
    const int64_t size = tsk_btrfs_pool_logical_size(pool_info);
    if (size < 0)
        return nullptr; // tsk_error set

    IMG_POOL_INFO *pimg = (IMG_POOL_INFO *) tsk_img_malloc(sizeof(IMG_POOL_INFO));
    if (pimg == nullptr)
        return nullptr;
    TSK_IMG_INFO *img_info = (TSK_IMG_INFO *) pimg;
    img_info->tag = TSK_IMG_INFO_TAG;
    img_info->itype = TSK_IMG_TYPE_POOL;
    pimg->pool_info = pool_info;
    pimg->pvol_block = pvol_block;
    pimg->img_info.read = btrfs_logical_img_read;
    pimg->img_info.close = btrfs_logical_img_close;
    pimg->img_info.imgstat = btrfs_logical_img_imgstat;
    pimg->img_info.cache = new LegacyCache();
    pimg->img_info.cache_read = btrfs_logical_img_exact_read;

    TSK_IMG_INFO *origInfo = _members[0].first;
    img_info->size = (TSK_OFF_T) size;
    img_info->sector_size = 512;
    img_info->page_size = origInfo->page_size;
    img_info->spare_size = origInfo->spare_size;
    if (!tsk_img_copy_image_names(img_info, origInfo->images, origInfo->num_img)) {
        tsk_img_free(pimg);
        return nullptr;
    }
    return img_info;
} catch (const std::exception &e) {
    tsk_error_reset();
    tsk_error_set_errno(TSK_ERR_POOL_GENPOOL);
    tsk_error_set_errstr("%s", e.what());
    return nullptr;
}
