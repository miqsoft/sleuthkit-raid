/*
 * zfs_pool_compat.hpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 */
/** \@file C -> C++ compatability layer */
#pragma once

#include "pool_compat.hpp"
#include "zfs_pool.hpp"

class ZFSPoolCompat : public TSKPoolCompat<ZFSPool> {
 public:
  template <typename... Args>
  ZFSPoolCompat(Args&&... args)
      : TSKPoolCompat<ZFSPool>(TSK_POOL_TYPE_ZFS, std::forward<Args>(args)...) {}

  ~ZFSPoolCompat() override = default;

  uint8_t poolstat(FILE* hFile) const noexcept override;

  // Pool-layer-only port: no TSK_FS_INFO-conformant ZFS filesystem class
  // exists in this tree (see zfs_pool.hpp's notes), so
  // this is a documented stub rather than a real implementation -- it sets
  // a clear error and returns nullptr instead of silently returning null
  // with no explanation, which is the one thing this stub
  // still has to do correctly.
  TSK_IMG_INFO* getImageInfo(const TSK_POOL_INFO* pool_info, TSK_DADDR_T pvol_block) noexcept override;
};
