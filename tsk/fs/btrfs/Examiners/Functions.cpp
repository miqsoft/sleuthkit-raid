//! \file
//! \author Shujian Yang
//!
//! Implementations of functions declared in Functions.h.

#include <algorithm>
#include <cmath>
#include <cstring>
#include "Functions.h"

namespace btrForensics{
    //! Prints names of files stored in a leaf node.
    //!
    //! \param leaf Pointer to the leaf node.
    //! \param os Output stream where the infomation is printed.
    //!
    void printLeafDir(const LeafNode* leaf, std::ostream &os)
    {
        for(auto item : leaf->itemList){
            if(item->getItemType() == ItemType::DIR_INDEX){
                const DirItem *dir = static_cast<const DirItem*>(item);
                if(dir->type == DirItemType::REGULAR_FILE)
                    os << dir->getDirName() << '\n';
            }
        }
    }


    //! Search for first item with given id and type in a leaf node.
    //!
    //! \param leaf Pointer to the leaf node.
    //! \param inodeNum The inode number to search for.
    //! \param type The type of the item to search for.
    //! \param item Found ItemHead pointer.
    //!
    //! \return True if the item is found.
    //!
    bool searchForItem(const LeafNode* leaf, uint64_t inodeNum,
           ItemType type, const BtrfsItem* &foundItem)
    {
        for(auto item : leaf->itemList) {
            if(item->getId() > inodeNum) //Items are sorted in leaf nodes by ids.
                return false;
            if(item->getId() == inodeNum &&
                    item->getItemType() == type) {
                foundItem = item;
                return true;
            }
        }
        return false;
    }


    //! Find all items with given id and type in a leaf node.
    //!
    //! \param leaf Pointer to the leaf node.
    //! \param inodeNum The inode number to search for.
    //! \param type The type of the item to search for.
    //! \param vec Vector storing found items.
    //!
    //! \return True if all items with the inodeNum has been found.
    //!
    bool filterItems(const LeafNode* leaf, uint64_t inodeNum, ItemType type,
           vector<const BtrfsItem*> &vec)
    {
        for(auto item : leaf->itemList) {
            if(item->getId() > inodeNum) //Items are sorted in leaf nodes by ids.
                return true;
            if(item->getId() == inodeNum &&
                    item->getItemType() == type) {
                // Is it possible to find duplicate items?
                //auto result = find(vec.cbegin(), vec.cend(), item);
                //if(result == vec.cend())
                    vec.push_back(item);
            }
        }
        return false;
    }


    //! Find all items with given type in a leaf node.
    //!
    //! \param leaf Pointer to the leaf node.
    //! \param type The type of the item to search for.
    //! \param vec Vector storing found items.
    //!
    void filterItems(const LeafNode* leaf, ItemType type, vector<const BtrfsItem*> &vec)
    {
        for(auto item : leaf->itemList) {
            if(item->getItemType() == type)
                vec.push_back(item);
        }
    }


    //! Get the physical address by comparing givel logical address with chunk items in a leaf node.
    //!
    //! \param leaf Pointer to the leaf node.
    //! \param targetLogAddr Logical address to convert.
    //! \param targetPhyAddr Converted physical address.
    //!
    //! \return Return true when the address is acquired.
    //!
    bool getPhyAddr(const LeafNode* leaf, uint64_t targetLogAddr,
           vector<BTRFSPhyAddr>& physAddr)
    {
        bool found = false;
        const BtrfsItem* target(nullptr);
        const ChunkItem* chunk(nullptr);
        for(auto item : leaf->itemList) {
            //The item must be a chunk item.
            if(item->getItemType() != ItemType::CHUNK_ITEM)
                continue;
            //Chunk logical address should be just smaller than or equal to
            //target logical address.
            //In other words, find the chunk with logical address that is the
            //largest one but smaller or equal to target logical address.
            //cout << *item << endl;
            chunk = static_cast<const ChunkItem*>(item);
            if(item->itemHead->key.offset <= targetLogAddr &&
               (targetLogAddr < item->itemHead->key.offset + chunk->data.getChunkSize())) {
                target = item;
                found = true;
                //cout << "TARGET FOUND: " << targetLogAddr << " in " << item->itemHead->key.offset << " - "
                //     << item->itemHead->key.offset + chunk->data.getChunkSize() << "!" << endl;
                break;
            }

        }

        //TODO: Fallback for multi-device and nullptr
        //Matched chunk may not be found.
        //Then physical address equals to logical address?(Not 100% sure.)
        /*if(target == nullptr)
            targetPhyAddr = targetLogAddr;*/

        //Read the chunk to calculate actual physical address.
        if(found){
            physAddr =
                    getChunkAddr(targetLogAddr, &chunk->itemHead->key, &chunk->data);
            return true;
        } else {
            return false;
        }

    }


    //! Caculate the physical address by comparing givel logical address
    //! with (logical, physical) address pair stored in a chunk item.
    //!
    //! \param logicalAddr Logical address to convert.
    //! \param key Key storing logical address.
    //! \param chunkData Chunk item data storing corresponding physical address.
    //!
    //! \return Mapped physical address. 0 if not valid.
    //!
    vector<BTRFSPhyAddr> getChunkAddr(uint64_t logicalAddr,
            const BtrfsKey* key, const ChunkData* chunkData)
    {
        vector<BTRFSPhyAddr> addresses;
        uint64_t physicalAddr;
        uint64_t chunkLogical = key->offset; //Key offset stores logical address.
        uint64_t chunkPhysical = chunkData->getOffset(); //Data offset stores physical address.
        uint16_t numStripes = chunkData->getNumStripe();
        uint64_t stripeLength = chunkData->getStripeLength();
        uint64_t type = chunkData->getType();
        uint64_t offset = 0;

        //printf("input_log %d | chunk_log %d | chunk_phys %d | str_len %d | no_str %d | type %d\n", logicalAddr, chunkLogical,
        //       chunkPhysical, stripeLength, numStripes, type);

        //type contains information about RAID0, RAID1 or RAID10 configuration
        uint64_t relative_offset = (logicalAddr - chunkLogical) % stripeLength;
        uint16_t device;
        if(type & BLOCK_FLAG_RAID0) {
            uint64_t relative_position = (uint64_t) floor((logicalAddr - chunkLogical) / stripeLength);
            device = relative_position % numStripes;
            offset = chunkData->getOffset(device) + ((uint64_t) floor((logicalAddr - chunkLogical) / stripeLength / numStripes)) * stripeLength + relative_offset;
            BTRFSPhyAddr temp;
            temp.offset = offset;
            temp.device = chunkData->getID(device);
            addresses.push_back(temp);
        } else if(type & (BLOCK_FLAG_RAID1 | BLOCK_FLAG_RAID1C3 | BLOCK_FLAG_RAID1C4 | BLOCK_FLAG_DUPLICATE)){
            // Every copy, in stripe order: RAID1C3/RAID1C4 and DUP keep
            // full copies exactly like RAID1 (DUP: both stripes on the same
            // device), so a reader can fall back to the next copy. (Before:
            // RAID1C3/RAID1C4/DUP took the single-profile branch below and
            // returned stripe 0 only.)
            for(int i=0; i<numStripes; i++){
                BTRFSPhyAddr temp;
                temp.offset = chunkData->getOffset(i) + (logicalAddr - chunkLogical);
                temp.device = chunkData->getID(i);
                addresses.push_back(temp);
            }
        } else if (type & BLOCK_FLAG_RAID10){
            numStripes = (uint64_t) floor(numStripes/2);
            //TODO: CHECK IMPLEMENTATION
            for(int i=0; i<2; i++) {
                uint64_t relative_position = (uint64_t) floor((logicalAddr - chunkLogical) / stripeLength);
                device = (relative_position % numStripes) * 2 + i; //add +1 to use second RAID1
                offset = chunkData->getOffset(device) +
                         ((uint64_t) floor((logicalAddr - chunkLogical) / stripeLength / numStripes)) * stripeLength +
                         relative_offset;

                BTRFSPhyAddr temp;
                temp.offset = offset;
                temp.device = chunkData->getID(device);
                addresses.push_back(temp);
            }
        } else if (type & (BLOCK_FLAG_RAID5 | BLOCK_FLAG_RAID6)) {
            // RAID5/RAID6: stripe_len-sized data stripes are interleaved
            // with 1 (RAID5) or 2 (RAID6) parity stripes per row, and the
            // physical device holding each logical slot of a row rotates by
            // one position per row (the same forward, "P/Q follow the data"
            // rotation the btrfs kernel itself uses). This layout/rotation
            // was verified empirically against real mkfs.btrfs-produced
            // RAID5 and RAID6 images (see BtrfsPool.cpp's
            // reconstructRaid56Stripe() verification notes) before being
            // implemented here.
            uint16_t nparity = (type & BLOCK_FLAG_RAID6) ? 2 : 1;
            uint16_t ndata = (uint16_t) (numStripes - nparity);
            uint64_t rel = logicalAddr - chunkLogical;
            uint64_t rowSize = stripeLength * ndata;
            uint64_t row = rel / rowSize;
            uint64_t offsetInRow = rel % rowSize;
            uint16_t targetSlot = (uint16_t) (offsetInRow / stripeLength);
            uint64_t offsetWithinStripe = offsetInRow % stripeLength;

            // Maps a logical row slot (0..ndata-1 for data, ndata for P,
            // ndata+1 for Q) to the physical stripe index for this row.
            auto physIndexForSlot = [&](uint16_t slot) -> uint16_t {
                return (uint16_t) ((slot + row) % numStripes);
            };
            auto makeAddr = [&](uint16_t slot) -> BTRFSPhyAddr {
                uint16_t physIdx = physIndexForSlot(slot);
                BTRFSPhyAddr temp;
                temp.offset = chunkData->getOffset(physIdx) + row * stripeLength + offsetWithinStripe;
                temp.device = chunkData->getID(physIdx);
                temp.type = type;
                temp.role = slot;
                return temp;
            };

            // Entry 0 is always the actual stripe holding the requested
            // logical data (mirrors the convention the other branches use:
            // the primary/first address is the one to read from directly).
            addresses.push_back(makeAddr(targetSlot));

            // The rest of the row (other data slots, then P, then Q) is
            // appended so a missing target device can be reconstructed by
            // BtrfsPool::reconstructRaid56Stripe() without a second
            // logical-to-physical lookup.
            for (uint16_t slot = 0; slot < ndata; slot++) {
                if (slot == targetSlot)
                    continue;
                addresses.push_back(makeAddr(slot));
            }
            addresses.push_back(makeAddr(ndata)); // P
            if (type & BLOCK_FLAG_RAID6)
                addresses.push_back(makeAddr((uint16_t) (ndata + 1))); // Q
        } else {
            device = 0;
            offset = chunkData->getOffset(device) + (logicalAddr - chunkLogical);
            BTRFSPhyAddr temp;
            temp.offset = offset;
            temp.device = chunkData->getID(device);
            addresses.push_back(temp);
        }

        for (auto &a : addresses) {
            a.stripeLength = stripeLength;
            a.chunkLogical = chunkLogical;
        }

        //Input logical address should be larger than chunk logical address.
        if(logicalAddr < chunkLogical)
            throw FsDamagedException("Superblock chunk item error. Unable to map logical address to physical address.");

        //physicalAddr = logicalAddr - chunkLogical + chunkPhysical;

        return addresses;
    }

    //TODO: shorten function
    uint64_t getChunkLog(const LeafNode* leaf, uint64_t logicalAddr, uint64_t& chunkLogical){
        bool found = false;
        const BtrfsItem* target(nullptr);
        const ChunkItem* chunk(nullptr);

        for(auto item : leaf->itemList) {
            //The item must be a chunk item.
            if(item->getItemType() != ItemType::CHUNK_ITEM)
                continue;
            //Chunk logical address should be just smaller than or equal to
            //target logical address.
            //In other words, find the chunk with logical address that is the
            //largest one but smaller or equal to target logical address.
            //cout << *item << endl;
            chunk = static_cast<const ChunkItem*>(item);
            if(item->itemHead->key.offset <= logicalAddr &&
               (logicalAddr < (item->itemHead->key.offset + chunk->data.getChunkSize()))) {
                target = item;
                found = true;
                break;
            }

        }

        //TODO: Fallback for multi-device and nullptr
        //Matched chunk may not be found.
        //Then physical address equals to logical address?(Not 100% sure.)
        /*if(target == nullptr)
            targetPhyAddr = targetLogAddr;*/

        //Read the chunk to calculate actual physical address.
        if(found){
            chunkLogical = chunk->itemHead->key.offset;
            return true;
        } else {
            return false;
        }
    }

    //TODO: Does not belong into Examiners/Functions...
     char const* getRAIDFromFlag(uint64_t type){
        char * result = new char[30];

        if(type & BLOCK_FLAG_RAID0){
            strcpy(result, "RAID0");
        } else if(type & BLOCK_FLAG_RAID1C3){
            strcpy(result, "RAID1C3");
        } else if(type & BLOCK_FLAG_RAID1C4){
            strcpy(result, "RAID1C4");
        } else if(type & BLOCK_FLAG_RAID1){
            strcpy(result, "RAID1");
        } else if(type & BLOCK_FLAG_RAID10){
            strcpy(result, "RAID10");
        } else if(type & BLOCK_FLAG_RAID5) {
            strcpy(result, "RAID5");
        } else if(type & BLOCK_FLAG_RAID6){
            strcpy(result, "RAID6");
        } else{
            strcpy(result, "Single");
        }

        if(type & BLOCK_FLAG_DUPLICATE){
            strcat(result, " (Duplicated)");
        }

        return result;

    }

    //! Overloaded stream operator.
    std::ostream &operator<<(std::ostream& os, const DirItemType& type)
    {
        switch(type) {
            case DirItemType::UNKNOWN:
                os << "~";
                break;
            case DirItemType::REGULAR_FILE:
                os << "r";
                break;
            case DirItemType::DIRECTORY:
                os << "d";
                break;
            case DirItemType::CHAR_DEVICE:
                os << "c";
                break;
            case DirItemType::BLK_DEVICE:
                os << "b";
                break;
            case DirItemType::FIFO:
                os << "p";
                break;
            case DirItemType::SOCKET:
                os << "h";
                break;
            case DirItemType::SYMB_LINK:
                os << "l";
                break;
            case DirItemType::EXT_ATTR:
                os << "e";
                break;
        };

        return os;
    }
}

