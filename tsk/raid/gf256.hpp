/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * GF(2^8) arithmetic, polynomial 0x11d, generator {02} (H. P. Anvin, "The mathematics of
 * RAID-6"; Linux lib/raid6; also ZFS vdev_raidz_math). Port of the _gf_* helpers in
 * dissect/volume/raid/stream.py, plus a small dense matrix inverse for the RAID-Z P/Q/R
 * solver (dissect/zfs/raidz.py).
 */
#ifndef TSK_RAID_GF256_HPP
#define TSK_RAID_GF256_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

namespace tsk_raid {
namespace gf {

uint8_t mul(uint8_t a, uint8_t b);
uint8_t inv(uint8_t a);              /* a != 0 */
uint8_t div(uint8_t a, uint8_t b);   /* b != 0 */
uint8_t pow_g(int exponent);         /* g**e, e taken mod 255 (negative allowed) */
uint8_t exp(int i);                  /* table lookup, i in [0, 510] */
uint8_t log(uint8_t a);              /* a != 0 */

/* dst[i] ^= c * src[i] */
void mul_acc(uint8_t *dst, const uint8_t *src, size_t n, uint8_t c);
/* dst[i] = c * src[i] */
void mul_buf(uint8_t *dst, const uint8_t *src, size_t n, uint8_t c);
/* dst[i] ^= src[i] */
void xor_acc(uint8_t *dst, const uint8_t *src, size_t n);

/* Row-major n x n matrix; returns false if singular. */
bool invert(std::vector<uint8_t> &m, size_t n);

} // namespace gf
} // namespace tsk_raid

#endif
