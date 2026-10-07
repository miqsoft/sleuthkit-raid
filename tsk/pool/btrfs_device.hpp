/*
 * The Sleuth Kit
 *
 * Btrfs pool support -- ported from a fork's BTRFS_DEVICE class onto the
 * mainline TSKPool framework.
 *
 * This software is distributed under the Common Public License 1.0
 */
/** \@file A single member device of a BtrfsPool. */
#pragma once

#include <cstdint>
#include <string>

#include "tsk/base/tsk_base.h"
#include "tsk/img/tsk_img.h"

//! A single (available) member device of a Btrfs pool: the underlying
//! TSK_IMG_INFO, the byte offset of the start of this device's own btrfs
//! data within that image (nonzero when the image is e.g. GPT-wrapped --
//! this is the offset-awareness this port adds relative to the source
//! fork's BTRFS_DEVICE, which had this field but never populated or used
//! it), and the on-disk dev_item fields (device id / device UUID) used to
//! resolve chunk stripe device ids to an actual image to read from.
class BtrfsDevice {
private:
    uint64_t id;
    std::string guid;
    TSK_IMG_INFO *image;
    uint64_t offset;
    bool available;

public:
    BtrfsDevice(uint64_t id, std::string guid, TSK_IMG_INFO *img, uint64_t offset, bool available);
    ~BtrfsDevice();

    uint64_t getID() const { return id; }
    uint64_t getOffset() const { return offset; }
    std::string getGUID() const { return guid; }
    TSK_IMG_INFO* getImg() const { return image; }
    bool getAvailable() const { return available; }
    void setAvailable(bool);
    void setImage(TSK_IMG_INFO*);
};
