//! \file
//! \author RAID/BTRFS forensics work
//!
//! Implementation of class ChecksumItem.

#include <sstream>
#include "ChecksumItem.h"
#include "../../../utils/ReadInt.h"

namespace btrForensics{

    //! Constructor of ChecksumItem.
    //!
    //! \param head Item head pointing to this data (key.offset is the first
    //!        logical byte address covered by this checksum run).
    //! \param endian The endianess of the array.
    //! \param arr Byte array storing the raw checksum item data.
    //! \param dataSize Size in bytes of `arr`; interpreted as
    //!        dataSize/4 little/big-endian uint32_t crc32c values
    //!        (this class -- and the rest of the CSUM_TREE support built on
    //!        top of it -- only interprets BTRFS_CSUM_TYPE_CRC32C entries;
    //!        callers must check SuperBlock::getCsumType() before trusting
    //!        these values as crc32c).
    //!
    ChecksumItem::ChecksumItem(ItemHead* head, TSK_ENDIAN_ENUM endian, uint8_t arr[], uint32_t dataSize)
        :BtrfsItem(head)
    {
        uint32_t numChecksums = dataSize / 4;
        checksums.reserve(numChecksums);
        for(uint32_t i = 0; i < numChecksums; i++){
            checksums.push_back(read32Bit(endian, arr + i*4));
        }
    }

    //! Return infomation about the item data as string.
    std::string ChecksumItem::dataInfo() const
    {
        std::ostringstream oss;
        oss << "Checksum item: " << checksums.size() << " block checksum(s), "
            << "covering logical range [0x" << std::hex << itemHead->key.offset
            << ", 0x" << (itemHead->key.offset + (uint64_t)checksums.size() * BLOCK_SIZE)
            << std::dec << ")";
        return oss.str();
    }

}
