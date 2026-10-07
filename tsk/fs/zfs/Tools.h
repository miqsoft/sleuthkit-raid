/*
 * Tools.h
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported (pool-layer-only ZFS port) from sleuthkit-pool-verify's
 * tsk/utils/Tools.h. Not part of the DMU parser itself, but pulled in
 * because Blkptr::checkChecksum() (ported as-is) calls
 * fletcher_4_native()/fletcher_2_native() directly, and
 * ZFSPoolCompat::poolstat()'s uberblock summary uses
 * timestampToDateString(). Kept self-contained (Tools.h previously broke
 * on a newer compiler for relying on transitive <cstdint>/<string>
 * visibility instead of including them directly -- fixed here up front
 * rather than rediscovered).
 */

/**
 * \file Tools.h
 * Includes some tools for ZFS
 */

#ifndef TSK_TOOLS_H
#define TSK_TOOLS_H

#include <cstdint>
#include <iostream>
#include <string>

const std::string timestampToDateString(uint64_t timestamp);
void fletcher_4_native(const uint8_t* buf, uint64_t size, uint64_t* output);
void fletcher_2_native(const uint8_t* buf, uint64_t size, uint64_t* output);

#endif
