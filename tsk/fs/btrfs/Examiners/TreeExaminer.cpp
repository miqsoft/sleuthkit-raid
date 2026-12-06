//! \file
//! \author Shujian Yang
//!
//! Implementation of class TreeExaminer.
//!
//! Pool-layer-only port: see TreeExaminer.h for why the FilesystemTree-based
//! constructor/methods (fsTree/fsTreeDefault, initializeFSTree(),
//! reInitializeFSTree(), navigateNodes(), switchFsTrees(), getDefaultFsId())
//! were intentionally dropped rather than ported.

#include <map>
#include <sstream>
#include <iomanip>
#include <stdexcept>
#include <functional>
#include "TreeExaminer.h"
#include "Functions.h"

using namespace std;

namespace btrForensics {
    //! Constructor of tree analyzer.
    //!
    //! \param pool The pool to read tree nodes through.
    //! \param end The endianess of the array.
    //! \param superBlk Pointer to btrfs super block.
    //!
    TreeExaminer::TreeExaminer(BtrfsPool* pool, TSK_ENDIAN_ENUM end,
            const SuperBlock* superBlk)
        :rootTree(nullptr), endian(end), pool(pool)
    {
        //Chunk tree is needed at the very beginning
        //to convert logical address to physical address.
        chunkTree = new ChunkTree(superBlk, this);
    }


    //! Destructor
    TreeExaminer::~TreeExaminer()
    {
        if(chunkTree != nullptr)
            delete chunkTree;
        if(rootTree != nullptr)
            delete rootTree;
    }


    //! Convert logical address to physical address.
    //!
    //! \param logicalAddr 64-bit logial address.
    //! \return 64-bit physical address.
    //!
    vector<BTRFSPhyAddr> TreeExaminer::getPhysicalAddr(uint64_t logicalAddr) const
    {
        return chunkTree->getPhysicalAddr(logicalAddr);
    }

    uint64_t TreeExaminer::getChunkLogicalAddr(uint64_t logicalAddr) const {

        return chunkTree->getChunkLogical(logicalAddr);
    }


    //! Initialize root of Root Tree.
    void TreeExaminer::initializeRootTree(const SuperBlock* superBlk)
    {
        uint64_t rootTreelogAddr = superBlk->getRootLogAddr();

        vector<char> diskArr;
        pool->readData(rootTreelogAddr, BtrfsHeader::SIZE_OF_HEADER, diskArr);
        BtrfsHeader* rootHeader = new BtrfsHeader(endian, (uint8_t*)diskArr.data());

        uint64_t itemListStart = rootTreelogAddr + BtrfsHeader::SIZE_OF_HEADER;
        if(rootHeader->isLeafNode())
            rootTree = new LeafNode(pool, rootHeader, endian, itemListStart);
        else
            rootTree = new InternalNode(pool, rootHeader, endian, itemListStart);
    }


    //! Recursively traverse child nodes and process it if it is a leaf node.
    //!
    //! \param node Node being processed.
    //! \param readOnlyFunc A function type which accepts a LeafNode*
    //!        and a vector<uint64_t>& parameters and returns void.
    //!
    void TreeExaminer::treeTraverse(const BtrfsNode *node,
            function<void(const LeafNode*)> readOnlyFunc) const
    {
        if(node->nodeHeader->isLeafNode()){
            const LeafNode* leaf = static_cast<const LeafNode*>(node);
            readOnlyFunc(leaf);
        }
        else {
            const InternalNode* internal = static_cast<const InternalNode*>(node);
            const BtrfsNode *newNode;

            for(auto ptr : internal->keyPointers) {
                if(ptr->childNode != nullptr) {
                    newNode = ptr->childNode;
                }
                else {
                    vector<char> headerArr;
                    pool->readData(ptr->getBlkNum(), BtrfsHeader::SIZE_OF_HEADER, headerArr);
                    BtrfsHeader *header = new BtrfsHeader(TSK_LIT_ENDIAN, (uint8_t*)headerArr.data());

                    uint64_t itemOffset = ptr->getBlkNum() + BtrfsHeader::SIZE_OF_HEADER;

                    if(header->isLeafNode()){
                        newNode = new LeafNode(pool, header, endian, itemOffset);
                    }
                    else {
                        newNode = new InternalNode(pool, header, endian, itemOffset);
                    }

                    ptr->childNode = newNode;
                }

                if(newNode != nullptr)
                    treeTraverse(newNode, readOnlyFunc);
            }
        }
    }


    //! Recursively traverse child nodes and search if it is a leaf node.
    //!
    //! \param node Node being processed.
    //! \param searchFunc A function type which accepts a LeafNode*
    //!        parameter and returns true if certain object is found.
    //! \return True if target is found in leaf node.
    //!
    bool TreeExaminer::treeSearch(const BtrfsNode *node,
            function<bool(const LeafNode*)> searchFunc) const
    {
        if(node->nodeHeader->isLeafNode()){
            const LeafNode *leaf = static_cast<const LeafNode*>(node);
            return searchFunc(leaf);
        }
        else {
            const InternalNode *internal = static_cast<const InternalNode*>(node);
            const BtrfsNode *newNode;

            for(auto ptr : internal->keyPointers) {
                if(ptr->childNode != nullptr) {
                    newNode = ptr->childNode;
                }
                else {
                    vector<char> headerArr;
                    pool->readData(ptr->getBlkNum(), BtrfsHeader::SIZE_OF_HEADER, headerArr);
                    BtrfsHeader *header = new BtrfsHeader(TSK_LIT_ENDIAN, (uint8_t*)headerArr.data());

                    uint64_t itemOffset = ptr->getBlkNum() + BtrfsHeader::SIZE_OF_HEADER;

                    if(header->isLeafNode()){
                        newNode = new LeafNode(pool, header, endian, itemOffset);
                    }
                    else {
                        newNode = new InternalNode(pool, header, endian, itemOffset);
                    }

                    ptr->childNode = newNode;
                }

                if(newNode != nullptr && treeSearch(newNode, searchFunc))
                    return true;
            }
            return false;
        }
    }


    //! Recursively traverse child nodes and search if it is a leaf node.
    //!
    //! \param node Node being processed.
    //! \param targetId Object id of target to search for.
    //! \param searchFunc A function type which accepts a LeafNode*
    //!        parameter and returns true if certain object is found.
    //! \return True if target is found in leaf node.
    //!
    bool TreeExaminer::treeSearchById(const BtrfsNode *node, uint64_t targetId,
            function<bool(const LeafNode*, uint64_t)> searchFunc) const
    {
        if(node->nodeHeader->isLeafNode()){
            const LeafNode *leaf = static_cast<const LeafNode*>(node);
            return searchFunc(leaf, targetId);
        }
        else {
            const InternalNode *internal = static_cast<const InternalNode*>(node);
            const BtrfsNode *newNode;

            const auto &vecPtr = internal->keyPointers;
            for(size_t i=0; i<vecPtr.size();++i) {
                auto ptr = vecPtr[i];
                if(ptr->key.objId > targetId)
                    return false;
                if(ptr->key.objId<targetId && i!=vecPtr.size()-1
                        && vecPtr[i+1]->key.objId<targetId)
                    continue;

                if(ptr->childNode != nullptr) {
                    newNode = ptr->childNode;
                }
                else {
                    vector<char> headerArr;
                    pool->readData(ptr->getBlkNum(), BtrfsHeader::SIZE_OF_HEADER, headerArr);
                    BtrfsHeader *header = new BtrfsHeader(TSK_LIT_ENDIAN, (uint8_t*)headerArr.data());

                    uint64_t itemOffset = ptr->getBlkNum() + BtrfsHeader::SIZE_OF_HEADER;

                    if(header->isLeafNode()){
                        newNode = new LeafNode(pool, header, endian, itemOffset);
                    }
                    else {
                        newNode = new InternalNode(pool, header, endian, itemOffset);
                    }

                    ptr->childNode = newNode;
                }

                if(newNode != nullptr && treeSearchById(newNode, targetId, searchFunc))
                    return true;
            }
            return false;
        }
    }
}
