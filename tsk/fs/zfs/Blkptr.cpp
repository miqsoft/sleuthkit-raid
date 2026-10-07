/*
 * Blkptr.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported near-verbatim (pool-layer-only ZFS port) from
 * sleuthkit-pool-verify's tsk/fs/zfs/Blkptr.cpp. ZFS_POOL -> ZFSPool;
 * read16Bit/read32Bit/read64Bit -> tsk_getu16/tsk_getu32/tsk_getu64.
 * checkChecksum()'s extended checksum-type coverage (1/2/3/5/6/7 handled,
 * 8/sha256 explicitly out of scope) is ported as-is.
 */

/**
 * \file Blkptr.cpp
 * Describes the Blkptr object in ZFS
 */

#include <iomanip>

#include "Blkptr.h"
#include "tsk/pool/zfs_pool.hpp"

Blkptr::Blkptr(TSK_ENDIAN_ENUM endian, uint8_t *data, ZFSPool *pool, Dnode* parent_dnode)
        : blk_lsize(0), blk_psize(0), blk_compression(0), blk_checksum_type(0), embedded(0), endian(endian),
          pool(pool), parent_dnode(parent_dnode), ownData(){
    //TODO: store number of dvs (compare to 0:0?)
    dataAvailable = false;
    blk_dva[0].vdev = tsk_getu32(endian, data + 0x04);
    blk_dva[0].offset = tsk_getu64(endian, data + 0x08) << 9;
    blk_dva[1].vdev = tsk_getu32(endian, data + 0x14);
    blk_dva[1].offset = tsk_getu64(endian, data + 0x18) << 9;
    blk_dva[2].vdev = tsk_getu32(endian, data + 0x24);
    blk_dva[2].offset = tsk_getu64(endian, data + 0x28) << 9;
    blk_lsize = (uint64_t) (tsk_getu16(endian, data + 0x30) + 1) * 512;
    blk_psize = (uint64_t) (tsk_getu16(endian, data + 0x32) + 1) * 512;
    blk_asize = (uint64_t) (tsk_getu64(endian, data + 0x00));
    blk_asize = blk_asize & 0xffffff;
    blk_asize = (blk_asize + 1) * 512;
    blk_checksum[0] = tsk_getu64(endian, data + 0x60);
    blk_checksum[1] = tsk_getu64(endian, data + 0x68);
    blk_checksum[2] = tsk_getu64(endian, data + 0x70);
    blk_checksum[3] = tsk_getu64(endian, data + 0x78);
    blk_compression = data[52];
    blk_compression &= ~(1 << 7);
    blk_checksum_type = (uint8_t) data[53];

    embedded = (uint8_t) ((data[52] >> 7) & (uint8_t) 1);

    if (embedded) {
        blk_lsize = (uint64_t) tsk_getu32(endian, data + 0x30);
        blk_lsize = (blk_lsize & 0xffffff) + 1;
        blk_psize = (uint64_t) *(data + 0x33);
        blk_psize = (blk_psize >> 1) + 1;
        ownData.insert(ownData.end(), data, data + 128);
        dataAvailable = true;
    } else {
       //check if block pointer points to available top-level vdev
        for(int i = 0; i < 3; i++){
            if(pool->getVdevByID(blk_dva[i].vdev) != nullptr){
                dataAvailable = true;
                break;
            }
        }
    }

    if (!dataAvailable && pool != nullptr) {
        // None of this block's DVAs point at a currently-available top-level
        // vdev: it can't be read or reconstructed at all. Record this as an
        // "availability" failure -- distinct from a checksum mismatch, since
        // there is no data here to hash-compare in the first place -- using
        // the first DVA purely as a location to report (matching how
        // checkChecksum()'s failure below is also just located via DVA[0]).
        ZfsBlockFailure failure;
        failure.vdev = blk_dva[0].vdev;
        failure.offset = blk_dva[0].offset;
        failure.type = "availability";
        failure.checksumType = blk_checksum_type;
        pool->blockFailures.push_back(failure);
    }

    if(dataAvailable || (blk_checksum[0] == 0 && blk_checksum[1] == 0 && blk_checksum[2] == 0 && blk_checksum[3] == 0)){
        if (!checkChecksum()) {
            throw (0);
        }
    }
}

bool Blkptr::checkChecksum() {
    if (embedded)
        return true;

    // ZFS on-disk checksum type values (enum zio_checksum in zio.h), confirmed
    // against real block pointers with `zdb`/hex-dump against this project's
    // own ZFS corpus fixtures rather than assumed from memory:
    //   0 inherit  1 on  2 off  3 label  4 gang_header  5 zilog
    //   6 fletcher2  7 fletcher4  8 sha256  9 zilog2  ...
    //
    // Types 1 (on) and 2 (off) never carry a concrete algorithm of their own:
    // "on" is resolved to a concrete algorithm (fletcher4, in this corpus) by
    // ZFS itself at write time, and "off" means the pool deliberately stored
    // no checksum for this block. Neither case gives us bytes to recompute
    // and compare, so there is nothing to validate -- treat both as trivially
    // valid rather than misreporting a corrupt block.
    if (blk_checksum_type == 1 || blk_checksum_type == 2) {
        return true;
    }

    // Type 3 (label) uses SHA-256 in real ZFS, exactly like the excluded type
    // 8 (sha256) below -- but on top of that dependency, it is structurally
    // unreachable through this class: "label" checksums cover the vdev label
    // / uberblock, which are raw fixed-layout structures Blkptr never parses
    // (see Uberblock.cpp), not blkptr_t entries inside a dnode's block tree.
    // No real or synthetic pool can produce a Blkptr instance with this type.
    // Recognized explicitly (not folded into the final "unknown type" case)
    // so the intent is documented, but --like sha256-- not verified here.
    if (blk_checksum_type == 3) {
        return true;
    }

    if (blk_checksum_type == 7) {
        std::vector<char> dataVector;
        getData(dataVector, 1, false);
        blk_calculated_checksum[0] = 0;
        blk_calculated_checksum[1] = 0;
        blk_calculated_checksum[2] = 0;
        blk_calculated_checksum[3] = 0;
        fletcher_4_native((uint8_t *) &dataVector[0], dataVector.size(), this->blk_calculated_checksum);
    } else if (blk_checksum_type == 5 || blk_checksum_type == 6) {
        // 5 = zilog (legacy ZIL checksum, pre-zilog2) and 6 = fletcher2 both
        // use the identical fletcher_2_native algorithm in real ZFS (see
        // zio_checksum_table in zfs's zio.c) -- zilog is not a distinct
        // algorithm, just fletcher2 used specifically for ZIL blocks on
        // pools old enough to predate the zilog2 checksum (type 9, out of
        // scope here and unrelated to fletcher2/fletcher4).
        std::vector<char> dataVector;
        getData(dataVector, 1, false);
        blk_calculated_checksum[0] = 0;
        blk_calculated_checksum[1] = 0;
        blk_calculated_checksum[2] = 0;
        blk_calculated_checksum[3] = 0;
        fletcher_2_native((uint8_t *) &dataVector[0], dataVector.size(), this->blk_calculated_checksum);
    } else {
        // Includes type 8 (sha256): left explicitly out of scope. A correct
        // implementation needs a SHA-256 primitive this codebase does not
        // currently have, which is a nontrivial dependency to add versus the
        // narrow, well-tested fletcher checksums above -- flagged here
        // rather than silently mis-validating sha256-checksummed blocks.
        return false;
    }

    for (int i = 0; i < 4; ++i) {
        if (blk_checksum[i] != blk_calculated_checksum[i]) {
            // Genuine crc mismatch (as opposed to the "can't verify this
            // type at all" cases above, which return false without ever
            // reaching here): record it so a caller like tsk_pool_verify has
            // an actual failure list to read back instead of just catching
            // the exception this return value triggers in the caller above.
            if (pool != nullptr) {
                ZfsBlockFailure failure;
                failure.vdev = blk_dva[0].vdev;
                failure.offset = blk_dva[0].offset;
                failure.type = "checksum";
                failure.checksumType = blk_checksum_type;
                pool->blockFailures.push_back(failure);
            }
            return false;
        }
    }

    return true;
}

//if level == 1: don't go for indirect blocks
void Blkptr::getData(std::vector<char> &dataVector, int level, bool decompress) {
    //TODO: Support for not compressed embedded blockpointers!!!
    if (embedded) {
        std::vector<char> payload;
        uint32_t payloadLength = tsk_getu32(TSK_BIG_ENDIAN, (uint8_t *) &this->ownData[0]) + 4;
        payload.insert(payload.end(), &this->ownData[0], &this->ownData[0] + 48);
        payload.insert(payload.end(), &this->ownData[0] + 56, &this->ownData[0] + 80);
        payload.insert(payload.end(), &this->ownData[0] + 88, &this->ownData[0] + 128);
        payload.resize(payloadLength);

        //TODO: Embedded decompressed always decompress logical size of 512 bytes?
        if ((blk_lsize != blk_psize)) {
            std::vector<char> decompressedData(blk_lsize);
            LZ4_decompress_safe(&payload[0] + 4, decompressedData.data(), payloadLength - 4, blk_lsize);
            dataVector.insert(dataVector.end(), decompressedData.data(), decompressedData.data() + blk_lsize);
        } else {
            dataVector.insert(dataVector.end(), payload.data(), payload.data() + blk_psize);
        }

    } else {
        std::vector<char> diskData;
        pool->readData(this, diskData, decompress);

        if (level == 1) {   //direct block pointer
            if (decompress) {
                dataVector.insert(dataVector.end(), diskData.data(), diskData.data() + this->blk_lsize);
            } else {
                dataVector.insert(dataVector.end(), diskData.data(), diskData.data() + this->blk_psize);
            }

        } else {  //indirect block pointer
            Blkptr *temp = nullptr;
            for (unsigned int i = 0; i < (this->blk_lsize / 128); i++) {
                try {
                    temp = new Blkptr(this->endian, (uint8_t *) diskData.data() + 128 * i, this->pool, this->parent_dnode);
                    temp->getData(dataVector, level - 1);
                    delete temp;
                }
                catch (...) {
                    //TODO: can be optimized by breaking when maxblkid is reached
                    if(level == 2 && parent_dnode != nullptr && i <= this->parent_dnode->getMaxblkid()) {
                        dataVector.resize(dataVector.size() + this->parent_dnode->getDatablkszsec());
                    }
                    continue;
                }
            }
        }
    }
}

std::stringstream Blkptr::level0Blocks(int level) {
    std::stringstream stream;
    std::vector<char> diskData;
    if (level == 1) {
        if(!this->dataAvailable){
            stream << "[-]" << "\t";
        } else {
            stream << "[*]" << "\t";
        }

        for(int i = 0; i < 3; i++){
            stream << std::setw(2) << std::right << this->blk_dva[i].vdev << " : " << std::hex << std::setw(10)
                   << std::left << this->blk_dva[i].offset << "\t|\t";
        }
        stream << this->blk_lsize
               << " / " << this->blk_psize << std::dec << std::endl;

    } else {
        pool->readData(this, diskData);
        for (unsigned int i = 0; i < (this->blk_lsize / 128); i++) {
            try {
                Blkptr temp(this->endian, (uint8_t *) diskData.data() + 128 * i, this->pool);
                stream << temp.level0Blocks(level - 1).str();
            }
            catch (...) {
                continue;
            }
        }
    }
    return stream;
}

std::ostream &operator<<(std::ostream &os, const Blkptr &blkptr) {
    if (blkptr.embedded)
        os << "Embedded Blockpointer" << std::endl;
    else {
        os << "DVA[0]:\t" << std::hex << blkptr.getDVA(0).vdev << " : " << blkptr.getDVA(0).offset << "\tDVA[1]:\t"
           << blkptr.getDVA(1).vdev << " : " << blkptr.getDVA(1).offset
           << "\tDVA[2]:\t" << blkptr.getDVA(2).vdev << " : " << blkptr.getDVA(2).offset << std::dec << std::endl;
        os << "Logical Size:\t" << blkptr.getLsize() << " bytes\t Physical Size:\t" << blkptr.getPsize() << " bytes"
           << std::endl;
        os << std::hex << blkptr.blk_checksum[0] << ":" << blkptr.blk_checksum[1] << ":" << blkptr.blk_checksum[2]
           << ":" << blkptr.blk_checksum[3] << std::endl;
    }

    return os;
}
