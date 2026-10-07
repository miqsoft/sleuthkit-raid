/*
 * zfs_pool_compat.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 */

#include "zfs_pool_compat.hpp"

#include <sstream>
#include <exception>
#include <cinttypes>

#include "tsk/base/tsk_base_i.h"
#include "tsk/fs/zfs/Uberblock.h"

namespace {

// Best-effort, diagnostics-only conversion of a TSK_IMG_INFO's primary
// image name to a narrow string. Pool-layer-only scope: this is only ever
// used for poolstat()'s human-readable vdev listing, never for any
// path-sensitive logic.
std::string firstImageName(const TSK_IMG_INFO *img) {
  if (img == nullptr || img->images == nullptr || img->num_img == 0 || img->images[0] == nullptr) {
    return "<unknown>";
  }
#ifdef TSK_WIN32
  std::wstring w(img->images[0]);
  return std::string(w.begin(), w.end());
#else
  return std::string(img->images[0]);
#endif
}

}  // namespace

uint8_t ZFSPoolCompat::poolstat(FILE *hFile) const noexcept try {
  tsk_fprintf(hFile, "POOL CONTAINER INFORMATION\n");
  tsk_fprintf(hFile, "--------------------------------------------\n\n");
  tsk_fprintf(hFile, "Type: ZFS\n");
  tsk_fprintf(hFile, "Name: %s\n", getName().c_str());
  tsk_fprintf(hFile, "Pool GUID: %" PRIu64 "\n", getPoolGuid());
  tsk_fprintf(hFile, "Reconstructable: %s\n", isReconstructable() ? "Yes" : "No");
  tsk_fprintf(hFile, "Number of top-level vdevs: %" PRIu64 " (%zu detected)\n", getNoAllVdevs(), getVdevs().size());

  int idx = 0;
  for (const auto *vdev : getVdevs()) {
    tsk_fprintf(hFile, "|\n");
    tsk_fprintf(hFile, "+-> Top-level vdev #%d: %s (ID %" PRIu64 ") -- %s\n", idx++, vdev->getType().c_str(),
                vdev->getID(), vdev->isUsable() ? "USABLE" : "UNUSABLE");
    tsk_fprintf(hFile, "|   ===========================================\n");

    for (uint64_t c = 0; c < vdev->getNoChildren(); c++) {
      try {
        ZFSDevice child = vdev->getChild(c);
        tsk_fprintf(hFile, "|   [%" PRIu64 "] %s -- %s", c, child.path.c_str(),
                    child.available ? "AVAILABLE" : "UNAVAILABLE");
        if (child.available) {
          tsk_fprintf(hFile, " (accessed via %s, offset 0x%llx)", firstImageName(child.img).c_str(),
                      (unsigned long long) child.offset);
        }
        tsk_fprintf(hFile, "\n");
      } catch (const std::exception &) {
        // getChild() throws if this vdev's topology has no child at index c
        // (should not happen -- c only ranges over getNoChildren()); skip
        // rather than aborting the whole poolstat dump over a display-only
        // hiccup.
        continue;
      }
    }
  }

  tsk_fprintf(hFile, "|\n");
  const Uberblock *ub = getMostrecentUberblock();
  if (ub != nullptr) {
    tsk_fprintf(hFile, "Most recent uberblock TXG: %" PRIu64 "\n", ub->getTXG());
  }

  return 0;
} catch (const std::exception &e) {
  tsk_error_reset();
  tsk_error_set_errno(TSK_ERR_POOL_GENPOOL);
  tsk_error_set_errstr("%s", e.what());
  return 1;
}

TSK_IMG_INFO *ZFSPoolCompat::getImageInfo(const TSK_POOL_INFO * /*pool_info*/, TSK_DADDR_T /*pvol_block*/) noexcept {
  // This port is pool-layer-only: no TSK_FS_INFO-conformant ZFS filesystem
  // class exists here, so there is no per-dataset TSK_IMG_INFO this method
  // could hand back to a filesystem-layer caller (fls/icat/fsstat and
  // friends are all explicitly out of scope -- see zfs_pool.hpp). Set a
  // clear error rather than silently returning null with no explanation.
  tsk_error_reset();
  tsk_error_set_errno(TSK_ERR_POOL_UNSUPTYPE);
  tsk_error_set_errstr(
      "ZFSPoolCompat::getImageInfo: this ZFS pool port is pool-layer-only "
      "(no filesystem-layer support); per-dataset image access is not "
      "implemented");
  return nullptr;
}
