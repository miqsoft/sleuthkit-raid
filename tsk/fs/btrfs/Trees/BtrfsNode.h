//! \file
//! \author Shujian Yang
//!
//! Header file of class BtrfsNode.

#ifndef NODE_H
#define NODE_H

#include <iostream>
#include <string>
#include <tsk/libtsk.h>
#include "../../../utils/Uuid.h"
#include "../../../utils/ReadInt.h"
#include "../Basics/Basics.h"

namespace btrForensics{
    //! Represent a node in B-tree structure.
    class BtrfsNode {
    public:
        const BtrfsHeader *nodeHeader; //!< Header of a node.

        BtrfsNode(const BtrfsHeader *header);
        // NOTE (pool-layer port fix): made virtual. The class is already
        // polymorphic (info() is pure virtual) so this costs nothing extra,
        // and several call sites (TreeExaminer's/ChunkTree's destructors,
        // and tsk_pool_verify's subvolume walk) delete LeafNode/InternalNode
        // instances through a `const BtrfsNode*` -- which was undefined
        // behavior without a virtual destructor in the source fork.
        virtual ~BtrfsNode() { if(nodeHeader!=nullptr) delete nodeHeader; } //! Destructor

        //! Return infomation about the node.
        //! Virtual function to be overridden by derived classes.
        virtual const std::string info() const = 0;
    };

}

#endif

