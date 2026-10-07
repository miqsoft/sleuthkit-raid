//! \file
//! \author RAID/BTRFS forensics work
//!
//! Header file of class ChecksumItem.

#ifndef CHECKSUM_ITEM_H
#define CHECKSUM_ITEM_H

#include <iostream>
#include <string>
#include <vector>
#include <cstdint>
#include <tsk/libtsk.h>
#include "BtrfsItem.h"

namespace btrForensics{
    //! An EXTENT_CSUM item from the CSUM_TREE: a flat array of per-block
    //! checksums (crc32c by default -- see SuperBlock::getCsumType()) that
    //! together cover a contiguous run of logical blocks starting at
    //! itemHead->key.offset. Btrfs itself always uses a fixed 4KiB block
    //! size for these entries regardless of sectorsize/nodesize, so a range
    //! of N stored checksums covers logical bytes
    //! [key.offset, key.offset + N*4096).
    //!
    //! Before this class, EXTENT_CSUM items fell into LeafNode.cpp's
    //! `default:` case and were parsed only as an opaque UnknownItem --
    //! i.e. no CSUM_TREE support of any kind existed in this code base.
    class ChecksumItem : public BtrfsItem {
    public:
        static const uint32_t BLOCK_SIZE = 4096; //!< Fixed btrfs csum granularity.

        std::vector<uint32_t> checksums; //!< One raw checksum value per BLOCK_SIZE block, in logical order.

        ChecksumItem(ItemHead* head, TSK_ENDIAN_ENUM endian, uint8_t arr[], uint32_t dataSize);
        ~ChecksumItem() = default; //!< Destructor

        std::string dataInfo() const override;
    };
}

#endif
