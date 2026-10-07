//!
//! \file
//! \author Shujian Yang
//!
//! Header file of SuperBlock.

#ifndef SUP_BLK_H
#define SUP_BLK_H

#include <iostream>
#include <string>
#include <vector>
#include "../../../utils/Uuid.h"
#include "../../../utils/ReadInt.h"
#include "../Basics/Basics.h"

namespace btrForensics{
    //! Store super block info.
    class SuperBlock{
    private:
        static constexpr int DEV_ITEM_SIZE = 0x62;
        static constexpr int LABEL_SIZE = 0x100;

        uint8_t checksum[0x20]; //0x0
        
        const UUID fsUUID; //0x20

        uint64_t address; //0x30
        uint8_t flags[0x8];

        char magic[0x8]; //0x40
        uint64_t generation;

        uint64_t rootTrRootAddr; //0x50
        uint64_t chunkTrRootAddr;

        uint64_t logTrRootAddr; //0x60
        uint64_t logRootTransid;

        uint64_t totalBytes; //0x70
        uint64_t bytesUsed;
        
        uint64_t rootDirObjectid; //0x80
        uint64_t numDevices;

        uint32_t sectorSize; //0x90
        uint32_t nodeSize;
        uint32_t leafSize;
        uint32_t stripeSize;

        uint32_t n; //0xa0
        uint64_t chunkRootGeneration;
        uint64_t compatFlags;
        uint64_t compatRoFlags;
        uint64_t imcompatFlags;

        uint16_t csumType;
        uint8_t rootLevel;
        uint8_t chunkRootLevel;
        uint8_t logRootLevel;

        const DevData devItemData; //0xc9
        uint8_t label[LABEL_SIZE];

        std::vector<BtrfsKey> chunkKey;
        std::vector<ChunkData> chunkData;
        btrfs_root_backup backupRoots[BTRFS_NUM_BACKUP_ROOTS];

    public:
        SuperBlock(TSK_ENDIAN_ENUM endian, uint8_t arr[]);
        ~SuperBlock() = default; //!< Destructor

        std::vector<BTRFSPhyAddr> getChunkPhyAddr() const;
        uint64_t getRootLogAddr() const;
        uint64_t getNumDevices(){ return this->numDevices;};
        uint64_t getChunkLogAddr() const { return chunkTrRootAddr;};
        uint32_t getStripeSize() { return this->stripeSize;};
        uint32_t getSysChunkSize() { return this->chunkData.size();};
        //! Additive (pool-layer port only): sector size, needed to populate
        //! TSKPool::_block_size/_dev_block_size for the mainline pool base.
        uint32_t getSectorSize() const { return this->sectorSize;};
        //! Additive (pool-layer port only): total pool size in bytes, needed
        //! to populate TSKPool::_num_blocks for the mainline pool base.
        uint64_t getTotalBytes() const { return this->totalBytes;};
        //! Checksum algorithm used throughout this filesystem (BTRFS_CSUM_TYPE_*,
        //! e.g. 0 == CRC32C). Needed to know whether CsumTreeExaminer's
        //! crc32c-only verification is even applicable to this image.
        uint16_t getCsumType() { return this->csumType;};

        ChunkData getChunkData() { return this->chunkData.at(0);};
        BtrfsKey getChunkKey() { return this->chunkKey.at(0);};
        ChunkData getChunkData(int i) { return this->chunkData.at(i);};
        BtrfsKey getChunkKey(int i) { return this->chunkKey.at(i);};

        DevData getDevData() { return this->devItemData;};
        UUID getUUID(){ return this->fsUUID;};

        std::string printMagic() const;
        std::string printSpace() const;
        std::string printLabel() const;
        void printRootBackups(std::ostream &os) const;

        static const int ADDR_OF_SPR_BLK = 0x10000;  //!< Address of superblock on disk.
        static const int SIZE_OF_SPR_BLK = 0xdcb;  //!< Size of superblock on disk.

        friend std::ostream &operator<<(std::ostream &os, SuperBlock &supb);
    };
}

#endif
