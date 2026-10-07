/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * SnapRAID's per-block hash (SpookyHash V2, 128 bit, SnapRAID's variant) and the CRC32C the
 * content file's trailing 'N' tag certifies. A port of dissect/snapraid/hash.py and of the
 * CRC32C part of dissect/snapraid/stream.py (dissect.snapraid).
 *
 * SnapRAID's SpookyHash differs from Bob Jenkins' reference SpookyHash::Hash128 in one respect:
 * it has no "short" path. Every message, however short, runs through the long path (whole 96-byte
 * blocks through Mix, then the zero-padded tail block with its length in the last byte through
 * End). The Python module docstring records the check against the corpus's content files; the
 * Catch2 [snapraid] tests carry the same three vectors.
 *
 * The CRC is the ordinary CRC-32C/ISCSI (init and xor-out 0xFFFFFFFF, reflected polynomial
 * 0x82F63B78), as the Python found empirically against a real content file.
 */
#ifndef TSK_RAID_SNAPRAID_HASH_HPP
#define TSK_RAID_SNAPRAID_HASH_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace tsk_raid {
namespace snapraid {

namespace detail {

constexpr uint64_t SC_CONST = 0xDEADBEEFDEADBEEFULL;
constexpr size_t SC_BLOCKSIZE = 96; /* 8 * 12 */
constexpr int MIX_ROT[12] = {11, 32, 43, 31, 17, 28, 39, 57, 55, 54, 22, 46};
constexpr int END_ROT[12] = {44, 15, 34, 21, 38, 33, 10, 13, 38, 53, 42, 54};

inline uint64_t rot64(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

inline uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i)
        v = (v << 8) | p[i];
    return v;
}

/* SpookyHash::Mix, step i (indices mod 12), exactly as hash.py's _mix:
 *   a = s[i] + d[i]; s[i+2] ^= s[i+10]; s[i+11] ^= a; s[i] = rot(a, R[i]); s[i+11] += s[i+1] */
inline void mix(const uint64_t *d, uint64_t *s) {
    for (int i = 0; i < 12; ++i) {
        uint64_t a = s[i] + d[i];
        s[(i + 2) % 12] ^= s[(i + 10) % 12];
        int j = (i + 11) % 12;
        s[j] ^= a;
        s[i] = rot64(a, MIX_ROT[i]);
        s[j] = s[j] + s[(i + 1) % 12];
    }
}

/* SpookyHash::EndPartial, step i: h[i+11] += h[i+1]; h[i+2] ^= h[i+11]; h[i+1] = rot(h[i+1], E[i]) */
inline void end_partial(uint64_t *h) {
    for (int i = 0; i < 12; ++i) {
        int j = (i + 11) % 12, k = (i + 1) % 12;
        h[j] = h[j] + h[k];
        h[(i + 2) % 12] ^= h[j];
        h[k] = rot64(h[k], END_ROT[i]);
    }
}

inline const std::array<uint32_t, 256> &crc32c_table() {
    static const std::array<uint32_t, 256> table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t b = 0; b < 256; ++b) {
            uint32_t crc = b;
            for (int k = 0; k < 8; ++k)
                crc = (crc & 1) ? (crc >> 1) ^ 0x82F63B78u : crc >> 1;
            t[b] = crc;
        }
        return t;
    }();
    return table;
}

} // namespace detail

/* SnapRAID's SpookyHash V2 128-bit digest of data[0..len): the long path for every length,
 * seeded with the seed's two little-endian 64-bit words; digest = hash1 || hash2, little-endian. */
inline std::array<uint8_t, 16> spooky2_128(const uint8_t *data, size_t len, const uint8_t *seed16) {
    using namespace detail;
    uint64_t h1 = le64(seed16), h2 = le64(seed16 + 8);
    uint64_t s[12];
    for (int i = 0; i < 12; i += 3) {
        s[i] = h1;
        s[i + 1] = h2;
        s[i + 2] = SC_CONST;
    }
    size_t whole = (len / SC_BLOCKSIZE) * SC_BLOCKSIZE;
    uint64_t words[12];
    for (size_t off = 0; off < whole; off += SC_BLOCKSIZE) {
        for (int i = 0; i < 12; ++i)
            words[i] = le64(data + off + 8 * i);
        mix(words, s);
    }
    size_t remainder = len - whole;
    uint8_t buf[SC_BLOCKSIZE];
    std::memset(buf, 0, sizeof(buf));
    if (remainder)
        std::memcpy(buf, data + whole, remainder);
    buf[SC_BLOCKSIZE - 1] = static_cast<uint8_t>(remainder);
    for (int i = 0; i < 12; ++i)
        s[i] = s[i] + le64(buf + 8 * i);
    end_partial(s);
    end_partial(s);
    end_partial(s);
    std::array<uint8_t, 16> out{};
    for (int i = 0; i < 8; ++i) {
        out[i] = static_cast<uint8_t>(s[0] >> (8 * i));
        out[8 + i] = static_cast<uint8_t>(s[1] >> (8 * i));
    }
    return out;
}

inline std::array<uint8_t, 16> spooky2_128(const std::vector<uint8_t> &data, const std::vector<uint8_t> &seed) {
    return spooky2_128(data.data(), data.size(), seed.data());
}

/* hash.py block_hash: the hash SnapRAID stores for a block whose file bytes are `data` (NOT
 * zero-padded), first min(hash_size, 16) bytes; nullopt when it cannot be computed here (no 'c'
 * tag seen, or an algorithm other than spooky2). */
inline std::optional<std::vector<uint8_t>> block_hash(const std::optional<std::string> &algo,
                                                      const std::optional<std::vector<uint8_t>> &seed,
                                                      const uint8_t *data, size_t len, size_t hash_size = 16) {
    if (!algo || *algo != "spooky2" || !seed || seed->size() < 16)
        return std::nullopt;
    auto d = spooky2_128(data, len, seed->data());
    size_t n = hash_size < 16 ? hash_size : 16; /* Python: digest[:hash_size] */
    return std::vector<uint8_t>(d.begin(), d.begin() + n);
}

/* hash.py hash_unavailable_reason, word for word; py_algo_repr is repr(algo) ('metro' / None). */
inline std::string hash_unavailable_reason(const std::optional<std::string> &algo,
                                           const std::optional<std::vector<uint8_t>> &seed) {
    if (!seed || seed->size() < 16)
        return "the content file carries no hash seed ('c' tag)";
    if (!algo || *algo != "spooky2")
        return "hash algorithm " + (algo ? "'" + *algo + "'" : std::string("None")) +
               " is not implemented here (only spooky2)";
    return "";
}

/* stream.py crc32c_update: the plain (non-inverting) table update; callers seed with CRC_IV and
 * XOR the final value with CRC_IV. */
constexpr uint32_t CRC_IV = 0xFFFFFFFFu;

inline uint32_t crc32c_update(uint32_t crc, const uint8_t *data, size_t n) {
    const auto &t = detail::crc32c_table();
    for (size_t i = 0; i < n; ++i)
        crc = t[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc;
}

} // namespace snapraid
} // namespace tsk_raid

#endif
