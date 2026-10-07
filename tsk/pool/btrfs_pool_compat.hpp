/*
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 */
/** \@file C -> C++ compatability layer for the Btrfs pool type. */
#pragma once

#include "pool_compat.hpp"
#include "btrfs_pool.hpp"

class BtrfsPoolCompat : public TSKPoolCompat<BtrfsPool> {
 public:
  template <typename... Args>
  BtrfsPoolCompat(Args&&... args)
      : TSKPoolCompat<BtrfsPool>(TSK_POOL_TYPE_BTRFS, std::forward<Args>(args)...) {}

  ~BtrfsPoolCompat() = default;

  uint8_t poolstat(FILE* hFile) const noexcept;

  //! The pool's logical address space as a TSK image (strict reads through
  //! BtrfsPool::read_partial); tsk/fs/btrfs.cpp opens a multi-device Btrfs
  //! over it in logical mode.
  TSK_IMG_INFO* getImageInfo(const TSK_POOL_INFO* pool_info, TSK_DADDR_T pvol_block) noexcept;
};
