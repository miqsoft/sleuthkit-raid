//! \file
//! \author Shujian Yang
//!
//! Header file of UUID.

#ifndef UUID_H
#define UUID_H

#include <string>
#include <vector>
#include <cstdint>
#include <tsk/libtsk.h>

//! Universally Unique IDentifier (UUID).
class UUID{
public:
    //! Types of UUID
    enum Variant {
        NETWORK_COMPUTING_SYSTEM, //!< Network Computing System
        STANDARD, //!< RFC 4122 Standard
        MS_COM, //!< Microsoft COM
        RESERVED //!< Reserved
    };

    //! Different versions of UUID.
    enum Version {
        MAC_DATE = 1, //!< Time-based version
        DCE,  //!< DEC Security version
        MD5_NAMESPACE,  //!< Name-based version using MD5
        RANDOM,  //!< Randomly or pseudo-randomly generated version
        SHA_NAMESPACE,  //!< Name-based version using SHA-1
        UNKNOWN
    };

private:
    uint32_t data_1;
    uint16_t data_2;
    uint16_t data_3;
    uint8_t data_4[8];
    Variant uuidVar;
    Version uuidVer;
    
private:
    int getVersion() const;

public:
    UUID(TSK_ENDIAN_ENUM endian, uint8_t arr[]);
    // NOTE (pool-layer port): the gpt_entry-based constructor overload the
    // source fork had here was dropped -- mainline's tsk_gpt.h represents
    // gpt_entry::type_guid as a structured `gpt_guid` (data_1/2/3/4 fields),
    // not the raw uint8_t[16] the old fork's tsk_gpt.h used, and nothing in
    // this pool-layer port (DevData/BtrfsHeader/ChunkData all only ever use
    // the raw-byte-array constructor above) needs GPT-partition-type UUID
    // construction.
    ~UUID() = default; //!< Destructor

    bool isUnused() const;
    bool match(uint32_t, uint16_t, uint16_t, uint64_t) const;
    
    const std::string encode() const;
    const std::string guidType() const;
    const std::string variantInfo() const;
    const std::string versionInfo() const;

    //! Additive (pool-layer port only): reconstruct the original 16 raw
    //! bytes (in on-disk order) this UUID was parsed from. Used to build a
    //! TSKGuid (tsk/auto/guid.h) for TSKPool::_uuid -- TSKGuid just prints
    //! whatever bytes it's given in the same 4-2-2-2-6 grouping this class's
    //! own encode() uses, and since the constructor above always parses
    //! big-endian regardless of the `endian` argument, re-emitting data_1..4
    //! big-endian here reproduces the exact original byte sequence.
    const std::vector<uint8_t> rawBytes() const;

    static const int BYTES_OF_UUID = 16; //!< UUID byte length when stored in machine,
    static const int LENGTH_OF_UUID_STRING = 36; //!< String length used to represent a UUID.
};


#endif
