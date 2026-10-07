/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * gf256.cpp: GF(2^8), polynomial 0x11d, generator {02}. Port of dissect.volume raid/stream.py
 * _init_gf_tables / _gf_mul / _gf_pow_g / _gf_inv / _gf_mul_bytes, and of dissect.zfs raidz.py
 * _gf_matrix_inverse (Gauss-Jordan, first nonzero pivot at or below the diagonal). The tables
 * are generated exactly as _init_gf_tables does (EXP extended to 512 entries), and are the same
 * field as ZFS's vdev_raidz_pow2/log2 tables.
 *
 * Difference: inv(0) / div(x, 0) throw std::domain_error (Dissect's _gf_inv(0) silently
 * returns 1 from the table; dissect.zfs gf_div raises). log(0) returns 0, the table's value.
 */
#include "gf256.hpp"

#include <cstring>
#include <stdexcept>

namespace tsk_raid {
namespace gf {

namespace {

struct Tables {
    uint8_t exp[512];
    uint8_t log[256];
    uint8_t mul[256][256];
    Tables() {
        std::memset(exp, 0, sizeof exp);
        std::memset(log, 0, sizeof log);
        unsigned x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if (x & 0x100)
                x ^= 0x11D;
        }
        for (int i = 255; i < 512; ++i)
            exp[i] = exp[i - 255];
        for (int a = 0; a < 256; ++a)
            for (int b = 0; b < 256; ++b)
                mul[a][b] = (a == 0 || b == 0) ? 0 : exp[log[a] + log[b]];
    }
};

const Tables &T() {
    static const Tables t;
    return t;
}

} // namespace

uint8_t mul(uint8_t a, uint8_t b) { return T().mul[a][b]; }

uint8_t inv(uint8_t a) {
    if (a == 0)
        throw std::domain_error("GF(2^8): inverse of 0");
    return T().exp[255 - T().log[a]];
}

uint8_t div(uint8_t a, uint8_t b) {
    if (b == 0)
        throw std::domain_error("GF(2^8): division by zero");
    if (a == 0)
        return 0;
    return T().exp[(255 + T().log[a] - T().log[b]) % 255];
}

uint8_t pow_g(int exponent) {
    int e = exponent % 255;
    if (e < 0)
        e += 255; /* Python's % is non-negative for a positive modulus */
    return T().exp[e];
}

uint8_t exp(int i) {
    if (i < 0 || i >= 512)
        throw std::out_of_range("GF(2^8): exp index out of range");
    return T().exp[i];
}

uint8_t log(uint8_t a) { return T().log[a]; }

void mul_acc(uint8_t *dst, const uint8_t *src, size_t n, uint8_t c) {
    if (c == 0)
        return;
    if (c == 1) {
        xor_acc(dst, src, n);
        return;
    }
    const uint8_t *row = T().mul[c];
    for (size_t i = 0; i < n; ++i)
        dst[i] ^= row[src[i]];
}

void mul_buf(uint8_t *dst, const uint8_t *src, size_t n, uint8_t c) {
    if (c == 0) {
        std::memset(dst, 0, n);
        return;
    }
    const uint8_t *row = T().mul[c];
    for (size_t i = 0; i < n; ++i)
        dst[i] = row[src[i]];
}

void xor_acc(uint8_t *dst, const uint8_t *src, size_t n) {
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t a, b;
        std::memcpy(&a, dst + i, 8);
        std::memcpy(&b, src + i, 8);
        a ^= b;
        std::memcpy(dst + i, &a, 8);
    }
    for (; i < n; ++i)
        dst[i] ^= src[i];
}

bool invert(std::vector<uint8_t> &m, size_t n) {
    if (m.size() != n * n)
        throw std::invalid_argument("GF(2^8) invert: matrix is not n x n");
    const size_t w = 2 * n;
    std::vector<uint8_t> aug(n * w, 0);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j)
            aug[i * w + j] = m[i * n + j];
        aug[i * w + n + i] = 1;
    }
    for (size_t col = 0; col < n; ++col) {
        size_t pivot = n;
        for (size_t r = col; r < n; ++r)
            if (aug[r * w + col] != 0) {
                pivot = r;
                break;
            }
        if (pivot == n)
            return false;
        if (pivot != col)
            for (size_t k = 0; k < w; ++k)
                std::swap(aug[col * w + k], aug[pivot * w + k]);
        uint8_t ip = div(1, aug[col * w + col]);
        for (size_t k = 0; k < w; ++k)
            aug[col * w + k] = mul(ip, aug[col * w + k]);
        for (size_t r = 0; r < n; ++r) {
            if (r == col || aug[r * w + col] == 0)
                continue;
            uint8_t f = aug[r * w + col];
            for (size_t k = 0; k < w; ++k)
                aug[r * w + k] ^= mul(f, aug[col * w + k]);
        }
    }
    for (size_t i = 0; i < n; ++i)
        for (size_t j = 0; j < n; ++j)
            m[i * n + j] = aug[i * w + n + j];
    return true;
}

} // namespace gf
} // namespace tsk_raid
