/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * A Source as a TSK image (tsk_img_open_external), and a TSK file system over it.
 *
 * Metadata is strict, data is partial — the StrictPartialView rule of the evaluation harness's file readers:
 *   - every read TSK's file-system code makes through the image goes through
 *     Source::read_partial; if any byte of it is a Gap, the read FAILS (returns -1, tsk_error
 *     set) and (vol_off, len, first reason) is appended to metadata_failures. TSK never sees
 *     placeholder zeros as metadata;
 *   - file DATA is never read through the image: read_file_runs() walks the file's
 *     non-resident attribute runs (TSK_FS_ATTR_RUN) and reads each run with read_partial
 *     directly, so its gaps are carried to file offsets (sparse runs / holes are zeros that
 *     are NOT gaps; a run TSK flags as filler is a gap).
 *
 * FROZEN (a reader-contract header).
 */
#ifndef TSK_RAID_FSREAD_HPP
#define TSK_RAID_FSREAD_HPP

#include "backend.hpp"
#include "partial.hpp"

#include "tsk/libtsk.h"

namespace tsk_raid {

/* TSK_IMG_INFO over a Source (sector size 512). Owned by the returned handle; close with
 * tsk_img_close(). metadata_failures is appended to for every failed read. */
TSK_IMG_INFO *source_as_img(SourcePtr src, Json *metadata_failures);

/* Open the file system at fs_offset of `vol` (fs type autodetect unless given), find
 * `path`, and read min(window, inode size) bytes of its default data attribute through
 * read_partial. Fills r.pr (file offsets), r.metadata_failures, r.evidence_file_size,
 * r.length_source ("<fs> inode size parsed from the evidence"). Throws std::runtime_error with
 * the TSK error text if the file system or the path cannot be opened. */
void read_file_runs(SourcePtr vol, const std::string &path, uint64_t window, FileResult &r,
                    TSK_FS_TYPE_ENUM fstype = TSK_FS_TYPE_DETECT, uint64_t fs_offset = 0,
                    const std::string &fs_label = "ext4");

} // namespace tsk_raid

#endif
