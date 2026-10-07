/*
 * The Sleuth Kit
 *
 * Btrfs pool: the logical address space for tsk/fs/btrfs.cpp's "logical mode"
 * (a multi-device Btrfs opened over the pool image BtrfsPoolCompat's
 * getImageInfo() returns).
 *
 * This software is distributed under the Common Public License 1.0
 */
#ifndef TSK_POOL_BTRFS_LOGICAL_H
#define TSK_POOL_BTRFS_LOGICAL_H

#include <cstddef>
#include <cstdint>

#include "tsk/base/tsk_base.h"
#include "tsk/pool/tsk_pool.h"

//! Copy the raw superblock the pool's logical reader selected (highest
//! generation across the members) into out; 1 on success, 0 otherwise.
int tsk_btrfs_pool_logical_superblock(const TSK_POOL_INFO *pool_info, uint8_t *out, size_t out_len);

//! Strict read of the pool's logical address space: len bytes or -1 (an
//! unrecoverable byte fails the read; tsk_error is set with the reason).
ssize_t tsk_btrfs_pool_logical_read(const TSK_POOL_INFO *pool_info, TSK_OFF_T offset, char *buf, size_t len);

//! Extent of the logical address space (end of the last chunk), or -1.
int64_t tsk_btrfs_pool_logical_size(const TSK_POOL_INFO *pool_info);

#endif
