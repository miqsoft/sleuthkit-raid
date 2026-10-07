/*
 * Tools.cpp
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 *
 * Ported near-verbatim (pool-layer-only ZFS port) from
 * sleuthkit-pool-verify's tsk/utils/Tools.cpp.
 */

/**
 * \file Tools.cpp
 * Includes some tools for output and compression
 */

#include "Tools.h"
#include <ctime>

using namespace std;

const string timestampToDateString(uint64_t timestamp){
    time_t t = timestamp;
    string result = std::ctime(&t);
    result.erase(result.find('\n', 0), 1);

    return result;

}

void fletcher_4_native(const uint8_t *buf, uint64_t size, uint64_t* output)
{
    const uint32_t *ip = (uint32_t *) buf;
    const uint32_t *ipend = ip + (size / sizeof (uint32_t));
    uint64_t a, b, c, d;

    for (a = b = c = d = 0; ip < ipend; ip++) {
        a += ip[0];
        b += a;
        c += b;
        d += c;
    }

    *output = a;
    *(output + 0x01) = b;
    *(output + 0x02) = c;
    *(output + 0x03) = d;

}

void fletcher_2_native(const uint8_t *buf, uint64_t size, uint64_t* output)
{
    const uint64_t *ip = (uint64_t *) buf;
    const uint64_t *ipend = ip + (size / sizeof (uint64_t));
    uint64_t a0, a1, b0, b1;

    for (a0 = b0 = a1 = b1 = 0; ip < ipend; ip += 2) {
        a0 += ip[0];
        a1 += ip[1];
        b0 += a0;
        b1 += a1;
    }

    *output = a0;
    *(output + 0x01) = a1;
    *(output + 0x02) = b0;
    *(output + 0x03) = b1;
}
