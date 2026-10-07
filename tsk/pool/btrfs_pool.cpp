/*
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 */
#include "tsk/base/tsk_base_i.h"

#include "btrfs_pool.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <memory>
#include <stdexcept>

#include "tsk/auto/guid.h"
#include "tsk/fs/btrfs/Trees/SuperBlock.h"
#include "tsk/fs/btrfs/Trees/Trees.h"
#include "tsk/fs/btrfs/Examiners/Examiners.h"
#include "tsk/raid/btrfs_chunk.hpp"

using namespace btrForensics;
using namespace std;

namespace {
    //! One pool member (TSK_IMG_INFO + the offset of its btrfs data) as a
    //! tsk_raid::Source: a failed tsk_img_read is localized per sector and
    //! becomes a Gap, never a placeholder; bytes past the image are a Gap
    //! ("read past end of member image"), i.e. a short read.
    class PoolMemberSource : public tsk_raid::Source {
      public:
        PoolMemberSource(TSK_IMG_INFO *img, uint64_t offset) : m_img(img), m_off(offset) {
            m_size = (img->size > (TSK_OFF_T) offset) ? (uint64_t) img->size - offset : 0;
        }
        uint64_t size() const override { return m_size; }
        std::string describe() const override {
            return (m_img->num_img > 0 && m_img->images) ? std::string("pool member image") : std::string("pool member");
        }
        tsk_raid::PartialRead read_partial(uint64_t off, size_t len) override {
            tsk_raid::PartialRead pr;
            pr.data.assign(len, 0);
            const uint64_t n = off >= m_size ? 0 : std::min<uint64_t>(len, m_size - off);
            if (n) {
                ssize_t r = tsk_img_read(m_img, (TSK_OFF_T) (m_off + off), (char *) pr.data.data(), (size_t) n);
                if (r != (ssize_t) n) {
                    const uint64_t sec = m_img->sector_size ? m_img->sector_size : 512;
                    for (uint64_t p = 0; p < n; p += sec) {
                        const size_t k = (size_t) std::min<uint64_t>(sec, n - p);
                        ssize_t q = tsk_img_read(m_img, (TSK_OFF_T) (m_off + off + p), (char *) pr.data.data() + p, k);
                        if (q != (ssize_t) k) {
                            std::fill(pr.data.begin() + p, pr.data.begin() + p + k, 0);
                            if (!pr.failures.empty() && pr.failures.back().off + pr.failures.back().len == off + p)
                                pr.failures.back().len += k;
                            else
                                pr.failures.push_back(tsk_raid::Gap{off + p, k, "I/O error: tsk_img_read failed"});
                        }
                    }
                    tsk_error_reset();
                }
            }
            if (n < len)
                pr.failures.push_back(tsk_raid::Gap{off + n, len - n, "read past end of member image"});
            return pr;
        }

      private:
        TSK_IMG_INFO *m_img;
        uint64_t m_off;
        uint64_t m_size;
    };

    //! The pool's logical address space as a Source (goes through the pool,
    //! so the pool's lock is respected).
    class PoolLogicalSource : public tsk_raid::Source {
      public:
        explicit PoolLogicalSource(const BtrfsPool *p) : m_pool(p) {}
        uint64_t size() const override { return m_pool->logicalSize(); }
        tsk_raid::PartialRead read_partial(uint64_t off, size_t len) override { return m_pool->read_partial(off, len); }
        std::string describe() const override { return "btrfs pool logical address space"; }

      private:
        const BtrfsPool *m_pool;
    };

    //! True if `raw` (4096 bytes) is a btrfs superblock.
    bool isBtrfsSuperblock(const std::vector<char> &raw) {
        return raw.size() >= 0x48 && memcmp(raw.data() + 0x40, "_BHRfS_M", 8) == 0;
    }
}

namespace {
    //! GF(2^8) arithmetic tables for RAID6 Q-syndrome recovery, built with
    //! generator polynomial 0x11d and primitive element 2 -- the standard
    //! construction shared by OpenZFS, mdadm and the Linux kernel's raid6
    //! code. See H. Peter Anvin, "The mathematics of RAID-6", which is the
    //! canonical reference for this construction and for the two-missing-
    //! stripe recovery formula used below.
    struct GF256Tables {
        uint8_t exp[512];
        uint8_t log[256];

        GF256Tables() {
            unsigned x = 1;
            for (int i = 0; i < 255; i++) {
                exp[i] = (uint8_t) x;
                log[(uint8_t) x] = (uint8_t) i;
                x <<= 1;
                if (x & 0x100)
                    x ^= 0x11d;
            }
            for (int i = 255; i < 512; i++)
                exp[i] = exp[i - 255];
            log[0] = 0; // never looked up: callers guard a == 0 themselves
        }
    };

    const GF256Tables gf256;

    inline uint8_t gfMul(uint8_t a, uint8_t b) {
        if (a == 0 || b == 0)
            return 0;
        return gf256.exp[gf256.log[a] + gf256.log[b]];
    }

    //! Returns 2^power (the RAID6 column coefficient for data slot `power`).
    inline uint8_t gfPow2(unsigned power) {
        return gf256.exp[power % 255];
    }

    inline uint8_t gfInv(uint8_t a) {
        // Caller guarantees a != 0.
        return gf256.exp[255 - gf256.log[a]];
    }
}

BtrfsPool::BtrfsPool(std::vector<img_t>&& imgs)
        : TSKPool(std::forward<std::vector<img_t>>(imgs)),
          examiner(nullptr), no_all_devices(0), no_available_devices(0),
          _superblock(nullptr), _csumExaminer(nullptr) {

    std::vector<char> diskData(SuperBlock::SIZE_OF_SPR_BLK);
    bool initialized = false;

    // A raw split image (several files opened as one TSK_IMG_INFO) whose
    // every segment carries its own btrfs superblock, all of one FSUUID, is
    // a set of member devices handed over through a tool's one-image
    // interface (`fls -P btrfs -B 1 dev0.img dev1.img`): expand it into one
    // member per segment (each opened read-only here, closed in the
    // destructor). A genuine split image of ONE device never qualifies
    // (its later segments do not start with a btrfs superblock).
    for (auto &m : _members) {
        TSK_IMG_INFO *img = m.first;
        bool expanded = false;
        if (img->itype == TSK_IMG_TYPE_RAW && img->num_img > 1 && img->images != nullptr) {
            std::vector<TSK_IMG_INFO *> segs;
            std::string fsid;
            bool ok = true;
            for (int i = 0; i < img->num_img && ok; i++) {
                TSK_IMG_INFO *seg = tsk_img_open_sing(img->images[i], TSK_IMG_TYPE_RAW, img->sector_size);
                if (seg == nullptr) {
                    ok = false;
                    break;
                }
                segs.push_back(seg);
                std::vector<char> raw(SuperBlock::SIZE_OF_SPR_BLK);
                ssize_t n = tsk_img_read(seg, m.second + SuperBlock::ADDR_OF_SPR_BLK, raw.data(), raw.size());
                if (n != (ssize_t) raw.size() || !isBtrfsSuperblock(raw)) {
                    ok = false;
                    break;
                }
                std::string f(raw.data() + 0x20, 16);
                if (i == 0)
                    fsid = f;
                else if (f != fsid)
                    ok = false;
            }
            if (ok) {
                for (auto seg : segs) {
                    _ownedImages.push_back(seg);
                    _expandedMembers.emplace_back(seg, m.second);
                }
                expanded = true;
            } else {
                for (auto seg : segs)
                    tsk_img_close(seg);
                tsk_error_reset();
            }
        }
        if (!expanded)
            _expandedMembers.emplace_back(m.first, m.second);
    }

    for (auto &m : _expandedMembers) {
        TSK_IMG_INFO *img = m.first;
        TSK_OFF_T offset = m.second;

        ssize_t n = tsk_img_read(img, offset + SuperBlock::ADDR_OF_SPR_BLK,
                                  diskData.data(), SuperBlock::SIZE_OF_SPR_BLK);
        if (n != (ssize_t) SuperBlock::SIZE_OF_SPR_BLK) {
            // Couldn't even read this member's superblock region: treat it
            // exactly like a missing device.
            continue;
        }

        std::unique_ptr<SuperBlock> supblk;
        try {
            supblk.reset(new SuperBlock(TSK_LIT_ENDIAN, (uint8_t *) diskData.data()));
        } catch (...) {
            // This member's own superblock couldn't be parsed (e.g. the
            // device is dead/zeroed/corrupt): treat it exactly like a
            // missing device rather than letting one bad disk abort
            // construction of a pool the RAID5/RAID6 tolerant-read path
            // (isChunkDataAvailable()/reconstructRaid56Stripe()) could
            // otherwise have recovered fine from the remaining members.
            continue;
        }

        if (!initialized) {
            no_all_devices = (uint16_t) supblk->getNumDevices();
            pool_guid = supblk->getDevData().getFSUUID().encode();

            const auto rawBytes = supblk->getDevData().getFSUUID().rawBytes();
            _uuid = TSKGuid(rawBytes.data());

            _superblock = new SuperBlock(TSK_LIT_ENDIAN, (uint8_t *) diskData.data());
            initialized = true;
        }

        // Closes the source fork's own "TODO: check if device is part of
        // pool" gap: compare this member's own FSUUID against the pool's
        // established FSUUID (from the first successfully-parsed member)
        // and reject -- rather than blindly accept, as the source fork did
        // -- any image whose FSUUID doesn't match. A genuine pool member's
        // dev_item FSUUID always agrees with every other member's.
        const std::string memberFsUuid = supblk->getDevData().getFSUUID().encode();
        if (memberFsUuid != pool_guid) {
            if (tsk_verbose)
                tsk_fprintf(stderr,
                    "BtrfsPool: skipping image with mismatched FSUUID (%s != pool %s); "
                    "not a member of this pool.\n",
                    memberFsUuid.c_str(), pool_guid.c_str());
            continue;
        }

        BtrfsDevice *dev = new BtrfsDevice(supblk->getDevData().getID(),
                                           supblk->getDevData().getUUID().encode(),
                                           img, (uint64_t) offset, true);
        _devices.push_back(dev);
        no_available_devices++;
    }

    if (!initialized) {
        // Not a single member device offered a parseable, FSUUID-matching
        // superblock: this pool is genuinely unassemblable (wrong image
        // set, or every device is dead/corrupt). Fail cleanly via an
        // exception rather than continuing on with a null _superblock.
        throw std::runtime_error(
            "BtrfsPool: no member device provided a valid, matching superblock; pool cannot be assembled.");
    }

    _block_size = _superblock->getSectorSize();
    _dev_block_size = _members[0].first->sector_size;
    _num_blocks = _block_size ? (_superblock->getTotalBytes() / _block_size) : 0;
    // Pool-layer-only scope: no subvolume/FS-tree enumeration is exposed
    // publicly (see class comment), so there are no "volumes" to report.
    _num_vols = 0;

    // Initialize root/chunk tree examiner. Deliberately does NOT call
    // initializeFSTree() (dropped from this port's TreeExaminer entirely --
    // see TreeExaminer.h) since nothing pool-layer needs it: RAID
    // reconstruction only needs chunkTree (built by the constructor below)
    // and CsumTreeExaminer only needs rootTree (built by
    // initializeRootTree() right after).
    examiner = new TreeExaminer(this, TSK_LIT_ENDIAN, _superblock);
    examiner->initializeRootTree(_superblock);

    // Built last: needs rootTree (for locating the CSUM_TREE's ROOT_ITEM)
    // already in place. Any readData() calls up to this point (all
    // metadata/tree-node reads made while bootstrapping the examiner above)
    // are safely skipped by verifyBlockChecksum() since _csumExaminer is
    // still nullptr.
    _csumExaminer = new CsumTreeExaminer(this, examiner);
}

BtrfsPool::~BtrfsPool() {
    _raidFs.reset();
    for (auto d : _devices)
        delete d;
    for (auto img : _ownedImages)
        tsk_img_close(img);
    if (_csumExaminer != nullptr)
        delete _csumExaminer;
    if (examiner != nullptr)
        delete examiner;
    if (_superblock != nullptr)
        delete _superblock;
}

ssize_t BtrfsPool::read(uint64_t address, char *buf, size_t buf_size) const noexcept try {
    std::vector<char> buffer;
    readData(address, buf_size, buffer, true);
    size_t n = std::min(buffer.size(), buf_size);
    if (n > 0)
        std::memcpy(buf, buffer.data(), n);
    return (ssize_t) n;
} catch (...) {
    return -1;
}

void BtrfsPool::readData(uint64_t logical_addr, uint64_t size, vector<char> &buffer, bool fillWithZeros) const {
    vector<BTRFSPhyAddr> physicalAddr;
    uint64_t offset = logical_addr;
    vector<char> stripeData;
    buffer.resize(0);
    uint64_t size_left = size;
    uint64_t size_for_stripe = 0;

    bool read;
    while (size_left > 0) {
        read = false;
        physicalAddr = this->getPhysicalAddress(offset);
        // The stripe length and the chunk start come from the chunk item of
        // THIS offset (was: a 65536 constant, and the chunk of the first
        // byte of the request even after the request crossed into the next
        // chunk).
        uint64_t stripe_length = 65536;
        uint64_t chunk_logical;
        if (!physicalAddr.empty() && physicalAddr[0].stripeLength != 0) {
            stripe_length = physicalAddr[0].stripeLength;
            chunk_logical = physicalAddr[0].chunkLogical;
        } else {
            chunk_logical = this->getChunkLogicalAddr(offset);
        }
        size_for_stripe = stripe_length - ((offset - chunk_logical) % stripe_length);
        if (size_for_stripe > size_left) {
            size_for_stripe = size_left;
        }

        stripeData.resize(size_for_stripe);

        if (!physicalAddr.empty() && (physicalAddr[0].type & (BLOCK_FLAG_RAID5 | BLOCK_FLAG_RAID6))) {
            // RAID5/RAID6: physicalAddr[0] is the actual target stripe; the
            // rest are its row siblings (other data stripes, P, and Q),
            // present only to reconstruct the target if its own device is
            // gone. Unlike RAID0/1/10, those siblings are NOT interchangeable
            // copies of the same data, so we must not just read whichever
            // one happens to be on an available device.
            if (getDeviceByID(physicalAddr[0].device) != nullptr) {
                // A failed or short read of a PRESENT member falls back to
                // the redundancy (was: the exception escaped and the whole
                // read() returned -1).
                try {
                    readRawData(physicalAddr[0].device, physicalAddr[0].offset, size_for_stripe, stripeData);
                    read = true;
                } catch (const std::exception &) {
                    read = reconstructRaid56Stripe(physicalAddr, size_for_stripe, stripeData);
                }
            } else {
                read = reconstructRaid56Stripe(physicalAddr, size_for_stripe, stripeData);
            }
        } else {
            for (auto &it : physicalAddr) {
                if (getDeviceByID(it.device) != nullptr) {
                    // A failed or short read of a present copy falls back
                    // to the next copy (RAID1/1C3/1C4/DUP/RAID10).
                    try {
                        readRawData(it.device, it.offset, size_for_stripe, stripeData);
                        read = true;
                        break;
                    } catch (const std::exception &) {
                        continue;
                    }
                }
            }
        }

        if (read) {
            // Post-read step: verify whatever we just obtained -- whether a
            // direct device read or a RAID5/6 reconstruction -- against the
            // CSUM_TREE. Deliberately not run when !read: that data is a
            // zero-filled placeholder for missing devices, not real content,
            // and would just manufacture bogus "corruption" reports.
            verifyBlockChecksum(offset, stripeData.data(), size_for_stripe);
        } else if (fillWithZeros) {
            std::fill(stripeData.begin(), stripeData.end(), 0);
        }

        buffer.insert(buffer.end(), stripeData.data(), stripeData.data() + size_for_stripe);
        size_left -= size_for_stripe;
        offset += size_for_stripe;
    }
}

void BtrfsPool::readRawData(uint64_t dev_id, uint64_t offset, uint64_t size, vector<char> &buffer) const {
    BtrfsDevice *dev = getDeviceByID(dev_id);
    if (dev == nullptr) {
        throw std::runtime_error("BtrfsPool::readRawData: device with given ID not found in this pool");
    }
    buffer.resize(size);
    // Offset fix: this port's whole reason for existing. The source fork
    // hardcoded every device's offset to 0 and never added it into this
    // read; dev->getOffset() is the real per-image start-of-btrfs-data
    // offset (nonzero for e.g. GPT-wrapped images), derived from the img_t
    // TSKPool/tsk_pool_open_img() already gives us for each member.
    ssize_t n = tsk_img_read(dev->getImg(), (TSK_OFF_T) (dev->getOffset() + offset), buffer.data(), size);
    if (n < 0 || (uint64_t) n != size) {
        throw std::runtime_error("BtrfsPool::readRawData: tsk_img_read failed or returned a short read");
    }
}

uint64_t BtrfsPool::getChunkLogicalAddr(uint64_t logical_address) const {
    if (examiner == nullptr) {
        // Chunk tree is not yet ready (still bootstrapping): fall back to
        // the correct system chunk recorded in the superblock's own embedded
        // chunk array.
        uint64_t chunkLogical = 0;
        for (uint32_t i = 0; i < _superblock->getSysChunkSize(); i++) {
            if (_superblock->getChunkKey(i).offset <= logical_address) {
                chunkLogical = _superblock->getChunkKey(i).offset;
            } else {
                break;
            }
        }
        return chunkLogical;
    } else {
        return examiner->getChunkLogicalAddr(logical_address);
    }
}

vector<BTRFSPhyAddr> BtrfsPool::getPhysicalAddress(uint64_t logical_address) const {
    if (examiner == nullptr) {
        uint32_t found_index = 0;
        for (uint32_t i = 0; i < _superblock->getSysChunkSize(); i++) {
            if (_superblock->getChunkKey(i).offset <= logical_address) {
                found_index = i;
            } else {
                break;
            }
        }

        BtrfsKey key = _superblock->getChunkKey(found_index);
        ChunkData data = _superblock->getChunkData(found_index);
        return getChunkAddr(logical_address, &key, &data);
    } else {
        return examiner->getPhysicalAddr(logical_address);
    }
}

BtrfsDevice *BtrfsPool::getDeviceByID(uint64_t id) const {
    for (size_t i = 0; i < _devices.size(); i++) {
        if (_devices.at(i)->getID() == id)
            return _devices.at(i);
    }
    return nullptr;
}

void BtrfsPool::printChunkInformation(std::ostream &os) const {
    if (examiner != nullptr) {
        vector<const BtrfsItem *> foundChunks;
        examiner->treeTraverse(examiner->chunkTree->chunkRoot, [&foundChunks](const LeafNode *leaf) {
            filterItems(leaf, ItemType::CHUNK_ITEM, foundChunks);
        });

        uint64_t system_chunks = 0;
        uint64_t system_chunks_available = 0;
        uint64_t system_chunks_type = 0;
        uint64_t data_chunks = 0;
        uint64_t data_chunks_available = 0;
        uint64_t data_chunks_type = 0;
        uint64_t metadata_chunks = 0;
        uint64_t metadata_chunks_available = 0;
        uint64_t metadata_chunks_type = 0;

        for (auto chunk : foundChunks) {
            const ChunkItem *chunk_item = static_cast<const ChunkItem *>(chunk);
            if (chunk_item->getType() & BLOCK_FLAG_SYSTEM) {
                system_chunks++;
                if (isChunkDataAvailable(chunk_item))
                    system_chunks_available++;
                if (!system_chunks_type) {
                    system_chunks_type = chunk_item->getType();
                }
            } else if (chunk_item->getType() & BLOCK_FLAG_METADATA) {
                metadata_chunks++;
                if (isChunkDataAvailable(chunk_item))
                    metadata_chunks_available++;
                if (!metadata_chunks_type) {
                    metadata_chunks_type = chunk_item->getType();
                }
            } else if (chunk_item->getType() & BLOCK_FLAG_DATA) {
                data_chunks++;
                if (isChunkDataAvailable(chunk_item))
                    data_chunks_available++;
                if (!data_chunks_type) {
                    data_chunks_type = chunk_item->getType();
                }
            }
        }

        os << setw(20) << left << "System chunks:" << getRAIDFromFlag(system_chunks_type) << " (" << system_chunks_available << "/"
             << system_chunks << ")" << endl;
        os << setw(20) << left << "Metadata chunks:" << getRAIDFromFlag(metadata_chunks_type) << " (" << metadata_chunks_available << "/"
             << metadata_chunks << ")" << endl;
        os << setw(20) << left << "Data chunks:"  << getRAIDFromFlag(data_chunks_type) << " (" << data_chunks_available << "/"
             << data_chunks << ")" << endl;
    }
}

void BtrfsPool::verifyBlockChecksum(uint64_t logicalAddr, const char *data, uint64_t len) const {
    if (_csumExaminer == nullptr || !_csumExaminer->isCrc32cSupported())
        return;

    const uint64_t blockSize = CsumTreeExaminer::CSUM_BLOCK_SIZE;

    uint64_t firstBlock = logicalAddr;
    if (firstBlock % blockSize != 0)
        firstBlock += blockSize - (firstBlock % blockSize);

    for (uint64_t blockAddr = firstBlock; blockAddr + blockSize <= logicalAddr + len; blockAddr += blockSize) {
        uint32_t expected;
        if (!_csumExaminer->getExpectedChecksum(blockAddr, expected))
            continue; // Not covered by the CSUM_TREE: metadata, a hole, or a NODATACOW extent.

        const char *blockData = data + (blockAddr - logicalAddr);
        uint32_t actual = CsumTreeExaminer::crc32c(blockData, blockSize);
        if (actual != expected) {
            ChecksumFailure failure;
            failure.logicalAddr = blockAddr;
            failure.expected = expected;
            failure.actual = actual;
            checksumFailures.push_back(failure);
        }
    }
}

bool BtrfsPool::isChunkDataAvailable(const ChunkItem *item) const {
    bool available = true;

    if (item->getType() & BLOCK_FLAG_RAID0) {
        for (int i = 0; i < item->data.getNumStripe(); i++) {
            if ((getDeviceByID(item->data.getID(i)) == nullptr)) {
                available = false;
                break;
            }
        }
    } else if (item->getType() & (BLOCK_FLAG_RAID1 | BLOCK_FLAG_RAID1C3 | BLOCK_FLAG_RAID1C4)) {
        // Any one surviving copy is enough (RAID1C3/RAID1C4 were not checked
        // at all before and always reported "available").
        available = false;
        for (int i = 0; i < item->data.getNumStripe(); i++) {
            if ((getDeviceByID(item->data.getID(i)) != nullptr)) {
                available = true;
                break;
            }
        }
    } else if (item->getType() & BLOCK_FLAG_RAID10) {
        // Stripes 2i and 2i+1 are the two copies of data column i (as
        // getChunkAddr() maps them): the chunk is readable iff every column
        // keeps a copy. (Before: the first copy was looked up at stripe i
        // instead of 2i, and "all first copies" OR "all second copies" was
        // required instead of one copy per column.)
        available = true;
        for (int i = 0; i + 1 < item->data.getNumStripe(); i += 2) {
            if (getDeviceByID(item->data.getID(i)) == nullptr &&
                getDeviceByID(item->data.getID(i + 1)) == nullptr) {
                available = false;
                break;
            }
        }

    } else if (item->getType() & BLOCK_FLAG_RAID5) {
        // Tolerates exactly 1 missing device (1 parity stripe per row).
        int missing = 0;
        for (int i = 0; i < item->data.getNumStripe(); i++) {
            if (getDeviceByID(item->data.getID(i)) == nullptr) {
                missing++;
            }
        }
        available = missing <= 1;
    } else if (item->getType() & BLOCK_FLAG_RAID6) {
        // Tolerates up to 2 missing devices (P+Q parity per row).
        int missing = 0;
        for (int i = 0; i < item->data.getNumStripe(); i++) {
            if (getDeviceByID(item->data.getID(i)) == nullptr) {
                missing++;
            }
        }
        available = missing <= 2;
    }

    return available;
}

//! Reconstruct a single missing RAID5/RAID6 data stripe from the other
//! stripes in the same row (see btrfs_pool.hpp for the exact contract).
//!
//! `addresses[0]` is always the (unavailable) target data stripe; the rest
//! are its row siblings, tagged via BTRFSPhyAddr::role as either another
//! data slot (0..ndata-1), the P parity stripe (role == ndata), or the Q
//! parity stripe (role == ndata+1, RAID6 only).
//!
//! RAID5 has exactly 1 parity stripe per row, so recovering any single
//! missing member -- data or parity -- is just the XOR of everything else in
//! the row; which physical stripe happens to hold parity doesn't matter.
//!
//! RAID6 additionally tolerates a *second* missing device in the same row
//! (P, Q, or one more data stripe) using the standard GF(2^8) Q-syndrome
//! construction (generator 2, polynomial 0x11d):
//!   P = XOR_i D_i
//!   Q = XOR_i (2^i * D_i)
//! With one other stripe also missing:
//!   - if that other stripe is Q (or nothing else is missing): recover the
//!     target purely from P, exactly like RAID5.
//!   - if that other stripe is P: recover the target directly from Q.
//!   - if that other stripe is another data slot y: solve the 2x2 GF(2^8)
//!     system formed by the partial P/Q sums for the two unknowns.
bool BtrfsPool::reconstructRaid56Stripe(const vector<BTRFSPhyAddr> &addresses, uint64_t size, vector<char> &out) const {
    if (addresses.empty())
        return false;

    bool isRaid6 = (addresses[0].type & BLOCK_FLAG_RAID6) != 0;
    uint16_t nparity = isRaid6 ? 2 : 1;
    if (addresses.size() < (size_t) nparity + 1)
        return false; // malformed input: not a full row (need >=1 data + parity)
    uint16_t ndata = (uint16_t) (addresses.size() - nparity);
    uint16_t targetSlot = addresses[0].role;

    // Read every sibling stripe whose device is still around.
    vector<vector<char>> sibling(addresses.size());
    vector<bool> have(addresses.size(), false);
    int pIdx = -1, qIdx = -1;
    vector<size_t> otherDataIdx;

    for (size_t i = 1; i < addresses.size(); i++) {
        if (addresses[i].role == ndata) {
            pIdx = (int) i;
        } else if (isRaid6 && addresses[i].role == (uint16_t) (ndata + 1)) {
            qIdx = (int) i;
        } else {
            otherDataIdx.push_back(i);
        }

        if (getDeviceByID(addresses[i].device) != nullptr) {
            // A sibling whose read fails or is short is unavailable for
            // this row, like a missing device (was: the exception escaped).
            try {
                readRawData(addresses[i].device, addresses[i].offset, size, sibling[i]);
                have[i] = true;
            } catch (const std::exception &) {
                have[i] = false;
            }
        }
    }

    bool otherDataComplete = true;
    for (size_t i : otherDataIdx) {
        if (!have[i]) {
            otherDataComplete = false;
            break;
        }
    }
    bool pAvail = pIdx >= 0 && have[pIdx];
    bool qAvail = isRaid6 && qIdx >= 0 && have[qIdx];

    out.assign(size, 0);

    if (pAvail && otherDataComplete) {
        // Straightforward XOR recovery via P (covers RAID5's only case, and
        // RAID6 when the target is the sole missing stripe or Q is the
        // other missing one).
        for (uint64_t b = 0; b < size; b++)
            out[b] = (char) sibling[pIdx][b];
        for (size_t i : otherDataIdx)
            for (uint64_t b = 0; b < size; b++)
                out[b] = (char) ((uint8_t) out[b] ^ (uint8_t) sibling[i][b]);
        return true;
    }

    if (!isRaid6)
        return false; // RAID5 with P missing exceeds its 1-device tolerance

    if (qAvail && otherDataComplete && !pAvail) {
        // Target + P missing, Q available: solve the single unknown from Q.
        uint8_t coeff = gfPow2(targetSlot);
        uint8_t inv = gfInv(coeff);
        for (uint64_t b = 0; b < size; b++) {
            uint8_t acc = (uint8_t) sibling[qIdx][b];
            for (size_t i : otherDataIdx)
                acc ^= gfMul(gfPow2(addresses[i].role), (uint8_t) sibling[i][b]);
            out[b] = (char) gfMul(inv, acc);
        }
        return true;
    }

    if (pAvail && qAvail) {
        // Target + exactly one other data slot missing: solve the 2x2
        // GF(2^8) system formed by the partial P/Q sums.
        size_t missingOtherIdx = addresses.size(); // sentinel
        int missingCount = 0;
        for (size_t i : otherDataIdx) {
            if (!have[i]) {
                missingOtherIdx = i;
                missingCount++;
            }
        }
        if (missingCount != 1)
            return false; // more missing than RAID6 can tolerate

        uint8_t A = gfPow2(targetSlot);
        uint8_t B = gfPow2(addresses[missingOtherIdx].role);
        uint8_t AxorB = A ^ B;
        if (AxorB == 0)
            return false; // degenerate (shouldn't happen: distinct slots)
        uint8_t invAxorB = gfInv(AxorB);

        for (uint64_t b = 0; b < size; b++) {
            uint8_t pxy = (uint8_t) sibling[pIdx][b];
            uint8_t qxy = (uint8_t) sibling[qIdx][b];
            for (size_t i : otherDataIdx) {
                if (i == missingOtherIdx)
                    continue;
                uint8_t d = (uint8_t) sibling[i][b];
                pxy ^= d;
                qxy ^= gfMul(gfPow2(addresses[i].role), d);
            }
            out[b] = (char) gfMul(invAxorB, (uint8_t) (qxy ^ gfMul(B, pxy)));
        }
        return true;
    }

    return false; // more devices missing than this RAID6 row can tolerate
}

void BtrfsPool::print(std::ostream &os) const {
    os << setw(20) << left << "FSID: " << pool_guid << endl;
    printChunkInformation(os);
    os << setw(20) << left << "Number of devices: " << no_all_devices << " (" << no_available_devices << " detected)" << endl;
    os << "-------------------------------------------------" << endl;
    for (auto &it : _devices) {
        os << setw(20) << left << "ID: \t" << it->getID() << endl;
        os << setw(20) << left << "GUID:\t" << it->getGUID() << endl;
        os << setw(20) << left << "Offset:\t" << it->getOffset() << endl;
        os << endl;
    }

    os << "Backup Roots:" << endl;
    _superblock->printRootBackups(os);
}

// ---------------------------------------------------------------------------
// The RAID reader contract over this pool (tsk/raid/btrfs_chunk.hpp)
// ---------------------------------------------------------------------------

tsk_raid::btrfs::Fs &BtrfsPool::raidFs() const {
    // caller holds _raidLock
    if (!_raidFs) {
        std::vector<tsk_raid::btrfs::DevicePtr> devs;
        for (auto &m : _expandedMembers) {
            // only the members the pool accepted (FSUUID-matching), in order
            bool accepted = false;
            for (auto d : _devices)
                if (d->getImg() == m.first && d->getOffset() == (uint64_t) m.second)
                    accepted = true;
            if (!accepted)
                continue;
            auto src = std::make_shared<PoolMemberSource>(m.first, (uint64_t) m.second);
            devs.push_back(std::make_shared<tsk_raid::btrfs::Device>(src, "pool member"));
        }
        if (devs.empty())
            throw std::runtime_error("BtrfsPool::read_partial: no member device");
        try {
            _raidFs.reset(new tsk_raid::btrfs::Fs(std::move(devs)));
        } catch (const std::exception &e) {
            throw std::runtime_error(std::string("BtrfsPool::read_partial: ") + e.what());
        }
    }
    return *_raidFs;
}

tsk_raid::PartialRead BtrfsPool::read_partial(uint64_t logical, size_t len) const {
    std::lock_guard<std::mutex> guard(_raidLock);
    return raidFs().stream()->read_partial(logical, len, true);
}

tsk_raid::SourcePtr BtrfsPool::logicalSource() const {
    return std::make_shared<PoolLogicalSource>(this);
}

uint64_t BtrfsPool::logicalSize() const {
    std::lock_guard<std::mutex> guard(_raidLock);
    return raidFs().stream()->size();
}

std::vector<uint8_t> BtrfsPool::logicalSuperblock() const {
    std::lock_guard<std::mutex> guard(_raidLock);
    return raidFs().sb().raw;
}

/* C entry points for tsk/fs/btrfs.cpp's logical mode (tsk/pool/btrfs_logical.h) */

#include "btrfs_pool_compat.hpp"
#include "btrfs_logical.h"

static const BtrfsPool *btrfs_pool_of(const TSK_POOL_INFO *pool_info) {
    if (pool_info == nullptr || pool_info->ctype != TSK_POOL_TYPE_BTRFS || pool_info->impl == nullptr)
        return nullptr;
    return static_cast<const BtrfsPoolCompat *>(pool_info->impl);
}

int tsk_btrfs_pool_logical_superblock(const TSK_POOL_INFO *pool_info, uint8_t *out, size_t out_len) {
    const BtrfsPool *p = btrfs_pool_of(pool_info);
    if (p == nullptr)
        return 0;
    try {
        std::vector<uint8_t> raw = p->logicalSuperblock();
        if (raw.size() > out_len)
            return 0;
        memcpy(out, raw.data(), raw.size());
        return 1;
    } catch (const std::exception &e) {
        tsk_error_reset();
        tsk_error_set_errno(TSK_ERR_POOL_GENPOOL);
        tsk_error_set_errstr("%s", e.what());
        return 0;
    }
}

ssize_t tsk_btrfs_pool_logical_read(const TSK_POOL_INFO *pool_info, TSK_OFF_T offset, char *buf, size_t len) {
    const BtrfsPool *p = btrfs_pool_of(pool_info);
    if (p == nullptr || offset < 0)
        return -1;
    try {
        tsk_raid::PartialRead pr = p->read_partial((uint64_t) offset, len);
        if (!pr.failures.empty()) {
            // strict: an unrecoverable byte fails the read (metadata is right
            // or absent; data through this image API likewise), never zeros
            const tsk_raid::Gap &g = pr.failures.front();
            tsk_error_reset();
            tsk_error_set_errno(TSK_ERR_IMG_READ);
            tsk_error_set_errstr("btrfs pool: logical [%" PRIu64 ", %" PRIu64 ") unrecoverable: %s", g.off,
                                 g.off + g.len, g.reason.c_str());
            return -1;
        }
        memcpy(buf, pr.data.data(), len);
        return (ssize_t) len;
    } catch (const std::exception &e) {
        tsk_error_reset();
        tsk_error_set_errno(TSK_ERR_IMG_READ);
        tsk_error_set_errstr("%s", e.what());
        return -1;
    }
}

int64_t tsk_btrfs_pool_logical_size(const TSK_POOL_INFO *pool_info) {
    const BtrfsPool *p = btrfs_pool_of(pool_info);
    if (p == nullptr)
        return -1;
    try {
        return (int64_t) p->logicalSize();
    } catch (const std::exception &e) {
        tsk_error_reset();
        tsk_error_set_errno(TSK_ERR_POOL_GENPOOL);
        tsk_error_set_errstr("%s", e.what());
        return -1;
    }
}
