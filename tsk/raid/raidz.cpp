/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * zfs backend (RAID-Z).
 *
 * The RAID-Z row map, the P/Q/R solver, read_row_tolerant (with the block-pointer checksum
 * check, the parity cross-check when the checksum cannot decide, sub-ashift pieces,
 * rebuilt_out), the file mode that reads a RAID-Z file from a zdb block listing, and the
 * whole-disk label / uberblock selection.
 */
#include "raidz.hpp"
#include "zfs_walk.hpp"

#include "backend.hpp"
#include "json.hpp"
#include "member.hpp"
#include "mix_identity.hpp"
#include "raidstreams.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <climits>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <set>
#include <tuple>

/*
 * raidz.cpp, part 1: the row map, GF(2^8) with ZFS's tables, read_row (P/Q/R), the checksums and
 * the tolerant row solver.
 */

namespace tsk_raid {
namespace raidz {

using Bytes = std::vector<uint8_t>;

const char *const PARITY_INCONSISTENT = "parity_inconsistent";
const char *const REBUILD_CKSUM_MISMATCH = "rebuild_cksum_mismatch";

/* ---- RaidzMap -------------------------------------------------------------------------- */

std::vector<RaidzColumn> RaidzMap::data_columns() const {
    std::vector<RaidzColumn> v;
    for (const auto &c : columns)
        if (c.map_index >= nparity)
            v.push_back(c);
    return v;
}

std::vector<RaidzColumn> RaidzMap::parity_columns() const {
    std::vector<RaidzColumn> v;
    for (const auto &c : columns)
        if (c.map_index < nparity)
            v.push_back(c);
    return v;
}

RaidzMap compute_row_map(uint64_t offset, uint64_t size, int ashift, int dcols, int nparity) {
    if (nparity < 1 || nparity > 3)
        throw RAIDZError("Invalid nparity: " + std::to_string(nparity));
    if (dcols <= nparity)
        throw RAIDZError("dcols (" + std::to_string(dcols) + ") must be > nparity (" + std::to_string(nparity) + ")");
    const uint64_t sector = uint64_t(1) << ashift;
    if (offset % sector || size % sector)
        throw RAIDZError("offset (" + std::to_string(offset) + ") and size (" + std::to_string(size) +
                         ") must both be multiples of the sector size (" + std::to_string(sector) +
                         ") -- unaligned RAIDZ reads are not supported by this phase-1 implementation");
    const uint64_t b = offset >> ashift;
    const uint64_t s = size >> ashift;
    const uint64_t f = b % uint64_t(dcols);
    const uint64_t o = (b / uint64_t(dcols)) << ashift;
    const uint64_t ndata_cols = uint64_t(dcols - nparity);
    const uint64_t q = s / ndata_cols, r = s % ndata_cols;
    const uint64_t bc = r == 0 ? 0 : r + uint64_t(nparity);
    const uint64_t ncols = q > 0 ? uint64_t(dcols) : bc;
    if (ncols == 0)
        throw RAIDZError("Zero-length RAIDZ row (size must be > 0)");
    RaidzMap m;
    m.dcols = dcols;
    m.nparity = nparity;
    for (uint64_t c = 0; c < ncols; c++) {
        uint64_t col = f + c;
        uint64_t coff = o;
        if (col >= uint64_t(dcols)) {
            col -= uint64_t(dcols);
            coff += sector;
        }
        const uint64_t col_size = c < bc ? (q + 1) * sector : q * sector;
        m.columns.push_back(RaidzColumn{int(c), int(col), coff, col_size});
    }
    /* c4_zfs_raidz1: OpenZFS vdev_raidz_map_alloc() --
     *     if (rr->rr_firstdatacol == 1 && (zio->io_offset & (1ULL << 20))) {
     *         swap rr_col[0] and rr_col[1]'s rc_devidx and rc_offset; ... }
     * "we therefore switch the parity every 1MB" -- an on-disk format requirement for single-parity
     * RAID-Z only (nparity 2/3 never swap). io_offset is the RAID-Z vdev's own offset, i.e. the DVA
     * offset this function is given. The two columns have the same size (the kernel asserts it), so
     * only device and offset move: map_index 0 (P) sits where data column 1 would, and vice versa.
     * Without it every RAID-Z1 row at an odd 1 MiB offset read P as its first data column: the
     * block's fletcher-4 rejected it (sound, but unrecovered), e.g. 252 of the 516 L0 block
     * reads of the c4_zfs_raidz1/clean_bigfile walk with every member present. The skip-sector bookkeeping
     * (rm_skipstart) the kernel adjusts there only moves allocation padding, never data. */
    if (nparity == 1 && (offset & (uint64_t(1) << 20)) && m.columns.size() >= 2) {
        std::swap(m.columns[0].devidx, m.columns[1].devidx);
        std::swap(m.columns[0].offset, m.columns[1].offset);
    }
    return m;
}

uint64_t compute_row_asize(uint64_t row_size, int ashift, int dcols, int nparity) {
    if (nparity < 1 || nparity > 3)
        throw RAIDZError("Invalid nparity: " + std::to_string(nparity));
    if (dcols <= nparity)
        throw RAIDZError("dcols (" + std::to_string(dcols) + ") must be > nparity (" + std::to_string(nparity) + ")");
    const uint64_t sector = uint64_t(1) << ashift;
    if (row_size % sector)
        throw RAIDZError("row_size (" + std::to_string(row_size) + ") must be a multiple of the sector size (" +
                         std::to_string(sector) + ")");
    const uint64_t ndata_cols = uint64_t(dcols - nparity);
    uint64_t asize = row_size >> ashift;
    asize += uint64_t(nparity) * ((asize + ndata_cols - 1) / ndata_cols);
    const uint64_t np1 = uint64_t(nparity) + 1;
    asize = (asize + np1 - 1) / np1 * np1;
    return asize << ashift;
}

/* ---- children: file-like read handles --------------------------------------------------- */

namespace {

/* A child "file handle": read(off, n) -> bytes (possibly short at EOF), or throws
 * ReadError. */
class ChildIO {
  public:
    virtual ~ChildIO() = default;
    virtual Bytes read(uint64_t off, uint64_t n) = 0;
};

/* A child Source: any Gap in [off, off+n) makes the whole read fail with ReadError, as for any
 * read overlapping a bad range of the mapfile (and a read past the image end: every caller
 * treats a short read and a failed read alike -- see the module comment). */
class SourceIO : public ChildIO {
  public:
    explicit SourceIO(SourcePtr s) : m_s(std::move(s)) {}
    Bytes read(uint64_t off, uint64_t n) override {
        if (n == 0)
            return Bytes();
        PartialRead pr = m_s->read_partial(off, size_t(n));
        if (!pr.failures.empty())
            throw ReadError("read [" + std::to_string(off) + ":" + std::to_string(off + n) +
                            ") unreadable: " + pr.failures.front().reason);
        return std::move(pr.data);
    }

  private:
    SourcePtr m_s;
};

/* One already-known column's bytes, starting at base_offset. */
class StaticIO : public ChildIO {
  public:
    StaticIO(Bytes data, uint64_t base) : m_data(std::move(data)), m_base(base) {}
    Bytes read(uint64_t off, uint64_t n) override {
        /* n bytes from start, clamped to the column's bytes */
        if (off < m_base)
            return Bytes(); /* never happens: callers read inside the column */
        uint64_t start = off - m_base;
        if (start >= m_data.size())
            return Bytes();
        uint64_t end = std::min<uint64_t>(m_data.size(), start + n);
        return Bytes(m_data.begin() + long(start), m_data.begin() + long(end));
    }
    const Bytes &data() const { return m_data; }

  private:
    Bytes m_data;
    uint64_t m_base;
};

using IOPtr = std::shared_ptr<ChildIO>;
/* devidx -> handle; absent key or nullptr = unavailable */
using View = std::map<int, IOPtr>;

IOPtr get(const View &v, int devidx) {
    auto it = v.find(devidx);
    return it == v.end() ? nullptr : it->second;
}

View view_of(const Children &children) {
    View v;
    for (const auto &kv : children)
        v[kv.first] = kv.second ? std::make_shared<SourceIO>(kv.second) : nullptr;
    return v;
}

/* a sorted list of ints, written as "[0, 2, 3]" */
std::string list_repr(const std::vector<int> &v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); i++) {
        if (i)
            s += ", ";
        s += std::to_string(v[i]);
    }
    return s + "]";
}

std::string short_read(int devidx, uint64_t want, uint64_t got) {
    return "Short read on child vdev " + std::to_string(devidx) + ": wanted " + std::to_string(want) + ", got " +
           std::to_string(got);
}

} // namespace

/* ---- GF(2^8): vdev_raidz_pow2[] / vdev_raidz_log2[] (vdev_raidz_math_scalar.c) ---------- */

static const uint8_t POW2[256] = {
    1, 2, 4, 8, 16, 32, 64, 128, 29, 58, 116, 232, 205, 135, 19, 38,
    76, 152, 45, 90, 180, 117, 234, 201, 143, 3, 6, 12, 24, 48, 96, 192,
    157, 39, 78, 156, 37, 74, 148, 53, 106, 212, 181, 119, 238, 193, 159, 35,
    70, 140, 5, 10, 20, 40, 80, 160, 93, 186, 105, 210, 185, 111, 222, 161,
    95, 190, 97, 194, 153, 47, 94, 188, 101, 202, 137, 15, 30, 60, 120, 240,
    253, 231, 211, 187, 107, 214, 177, 127, 254, 225, 223, 163, 91, 182, 113, 226,
    217, 175, 67, 134, 17, 34, 68, 136, 13, 26, 52, 104, 208, 189, 103, 206,
    129, 31, 62, 124, 248, 237, 199, 147, 59, 118, 236, 197, 151, 51, 102, 204,
    133, 23, 46, 92, 184, 109, 218, 169, 79, 158, 33, 66, 132, 21, 42, 84,
    168, 77, 154, 41, 82, 164, 85, 170, 73, 146, 57, 114, 228, 213, 183, 115,
    230, 209, 191, 99, 198, 145, 63, 126, 252, 229, 215, 179, 123, 246, 241, 255,
    227, 219, 171, 75, 150, 49, 98, 196, 149, 55, 110, 220, 165, 87, 174, 65,
    130, 25, 50, 100, 200, 141, 7, 14, 28, 56, 112, 224, 221, 167, 83, 166,
    81, 162, 89, 178, 121, 242, 249, 239, 195, 155, 43, 86, 172, 69, 138, 9,
    18, 36, 72, 144, 61, 122, 244, 245, 247, 243, 251, 235, 203, 139, 11, 22,
    44, 88, 176, 125, 250, 233, 207, 131, 27, 54, 108, 216, 173, 71, 142, 1,
};

static const uint8_t LOG2[256] = {
    0, 0, 1, 25, 2, 50, 26, 198, 3, 223, 51, 238, 27, 104, 199, 75,
    4, 100, 224, 14, 52, 141, 239, 129, 28, 193, 105, 248, 200, 8, 76, 113,
    5, 138, 101, 47, 225, 36, 15, 33, 53, 147, 142, 218, 240, 18, 130, 69,
    29, 181, 194, 125, 106, 39, 249, 185, 201, 154, 9, 120, 77, 228, 114, 166,
    6, 191, 139, 98, 102, 221, 48, 253, 226, 152, 37, 179, 16, 145, 34, 136,
    54, 208, 148, 206, 143, 150, 219, 189, 241, 210, 19, 92, 131, 56, 70, 64,
    30, 66, 182, 163, 195, 72, 126, 110, 107, 58, 40, 84, 250, 133, 186, 61,
    202, 94, 155, 159, 10, 21, 121, 43, 78, 212, 229, 172, 115, 243, 167, 87,
    7, 112, 192, 247, 140, 128, 99, 13, 103, 74, 222, 237, 49, 197, 254, 24,
    227, 165, 153, 119, 38, 184, 180, 124, 17, 68, 146, 217, 35, 32, 137, 46,
    55, 63, 209, 91, 149, 188, 207, 205, 144, 135, 151, 178, 220, 252, 190, 97,
    242, 86, 211, 171, 20, 42, 93, 158, 132, 60, 57, 83, 71, 109, 65, 162,
    31, 45, 67, 216, 183, 123, 164, 118, 196, 23, 73, 236, 127, 12, 111, 246,
    108, 161, 59, 82, 41, 157, 85, 170, 251, 96, 134, 177, 187, 204, 62, 90,
    203, 89, 95, 176, 156, 169, 160, 81, 11, 245, 22, 235, 122, 117, 44, 215,
    79, 174, 213, 233, 230, 231, 173, 232, 116, 214, 244, 234, 168, 80, 88, 175,
};

uint8_t gf_mul(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0)
        return 0;
    return POW2[(LOG2[a] + LOG2[b]) % 255];
}

uint8_t gf_div(uint8_t a, uint8_t b) {
    if (b == 0)
        throw RAIDZError("GF(2**8) division by zero");
    if (a == 0)
        return 0;
    return POW2[(255 + LOG2[a] - LOG2[b]) % 255];
}

uint8_t gf_exp2(int64_t exp) {
    int64_t e = exp % 255;
    if (e < 0)
        e += 255; /* keep the exponent non-negative */
    return POW2[e];
}

namespace {

struct MulTable {
    uint8_t t[256];
    explicit MulTable(uint8_t c) {
        for (int i = 0; i < 256; i++)
            t[i] = gf_mul(c, uint8_t(i));
    }
};

const MulTable &mul_table(uint8_t c) {
    static std::vector<std::unique_ptr<MulTable>> tables(256);
    if (!tables[c])
        tables[c].reset(new MulTable(c));
    return *tables[c];
}

void translate(Bytes &b, const MulTable &t) {
    for (auto &x : b)
        x = t.t[x];
}

/* base with overlay XORed into its first overlay.size() bytes */
void xor_prefix(Bytes &base, const Bytes &overlay) {
    const size_t n = std::min(base.size(), overlay.size());
    for (size_t i = 0; i < n; i++)
        base[i] ^= overlay[i];
}

/* read_column: the column's bytes, or nullopt if its child is unavailable; short -> RAIDZError */
std::optional<Bytes> read_column(const View &children, const RaidzColumn &col) {
    IOPtr fh = get(children, col.devidx);
    if (!fh)
        return std::nullopt;
    Bytes chunk = fh->read(col.offset, col.size);
    if (chunk.size() != col.size)
        throw RAIDZError(short_read(col.devidx, col.size, chunk.size()));
    return chunk;
}

/* syndrome_present_power (P: power 0, Q: power 1 (MUL2 fold), R: power 2 (MUL4 fold)) */
Bytes syndrome_present_power(const RaidzMap &rmap, const View &children, uint64_t size, int power) {
    if (power < 0 || power > 2)
        throw RAIDZError("Invalid RAIDZ syndrome power: " + std::to_string(power) + " (must be 0=P, 1=Q, or 2=R)");
    Bytes acc(size, 0);
    const MulTable *t = power == 1 ? &mul_table(2) : power == 2 ? &mul_table(4) : nullptr;
    for (const auto &col : rmap.data_columns()) {
        if (t)
            translate(acc, *t);
        auto chunk = read_column(children, col);
        if (chunk)
            xor_prefix(acc, *chunk);
    }
    return acc;
}

/* column_abscissa: x_m = 2**(ncols-1-map_index) */
uint8_t column_abscissa(const RaidzMap &rmap, const RaidzColumn &col) {
    const int64_t ncols = int64_t(rmap.columns.size());
    return gf_exp2(ncols - 1 - col.map_index);
}

uint8_t gf_pow(uint8_t x, int p) {
    uint8_t r = 1;
    for (int i = 0; i < p; i++)
        r = gf_mul(r, x);
    return r;
}

std::string matrix_repr(const std::vector<std::vector<uint8_t>> &m) {
    std::string s = "[";
    for (size_t i = 0; i < m.size(); i++) {
        if (i)
            s += ", ";
        std::vector<int> row(m[i].begin(), m[i].end());
        s += list_repr(row);
    }
    return s + "]";
}

/* gf_matrix_inverse: Gauss-Jordan over GF(2^8) */
std::vector<std::vector<uint8_t>> gf_matrix_inverse(const std::vector<std::vector<uint8_t>> &matrix) {
    const size_t n = matrix.size();
    std::vector<std::vector<uint8_t>> aug(n);
    for (size_t i = 0; i < n; i++) {
        aug[i] = matrix[i];
        for (size_t j = 0; j < n; j++)
            aug[i].push_back(i == j ? 1 : 0);
    }
    for (size_t col = 0; col < n; col++) {
        size_t pivot_row = n;
        for (size_t r = col; r < n; r++)
            if (aug[r][col] != 0) {
                pivot_row = r;
                break;
            }
        if (pivot_row == n)
            throw RAIDZError("Singular GF(2**8) matrix " + matrix_repr(matrix) +
                             " -- this should be impossible for a Vandermonde matrix built from distinct column "
                             "abscissas; indicates a real bug, not bad input");
        std::swap(aug[col], aug[pivot_row]);
        const uint8_t inv_pivot = gf_div(1, aug[col][col]);
        for (auto &v : aug[col])
            v = gf_mul(inv_pivot, v);
        for (size_t r = 0; r < n; r++) {
            if (r != col && aug[r][col] != 0) {
                const uint8_t factor = aug[r][col];
                for (size_t k = 0; k < 2 * n; k++)
                    aug[r][k] = aug[r][k] ^ gf_mul(factor, aug[col][k]);
            }
        }
    }
    std::vector<std::vector<uint8_t>> inv(n);
    for (size_t i = 0; i < n; i++)
        inv[i].assign(aug[i].begin() + long(n), aug[i].end());
    return inv;
}

/* solve_missing_data_columns -> {devidx: bytes} */
std::map<int, Bytes> solve_missing_data_columns(const RaidzMap &rmap, const View &children,
                                                const std::vector<RaidzColumn> &missing_cols,
                                                const std::vector<int> &powers) {
    const size_t n = missing_cols.size();
    if (powers.size() != n)
        throw RAIDZError(std::to_string(n) + " missing columns but " + std::to_string(powers.size()) +
                         " available syndromes given");
    uint64_t size = 0;
    for (const auto &c : rmap.parity_columns())
        size = std::max(size, c.size);
    std::vector<uint8_t> abscissas;
    for (const auto &c : missing_cols)
        abscissas.push_back(column_abscissa(rmap, c));
    std::vector<std::vector<uint8_t>> matrix;
    for (int p : powers) {
        std::vector<uint8_t> row;
        for (uint8_t x : abscissas)
            row.push_back(gf_pow(x, p));
        matrix.push_back(row);
    }
    const auto inverse = gf_matrix_inverse(matrix);
    std::map<int, RaidzColumn> parity_col_by_power;
    parity_col_by_power.emplace(0, rmap.columns[0]);
    if (rmap.nparity >= 2)
        parity_col_by_power.emplace(1, rmap.columns[1]);
    if (rmap.nparity >= 3)
        parity_col_by_power.emplace(2, rmap.columns[2]);
    std::map<int, Bytes> contribution;
    for (int p : powers) {
        auto it = parity_col_by_power.find(p);
        if (it == parity_col_by_power.end())
            throw RAIDZError("no parity column for power " + std::to_string(p));
        auto stored = read_column(children, it->second);
        if (!stored)
            throw RAIDZError("parity column unavailable"); /* callers never reach it */
        Bytes syn = syndrome_present_power(rmap, children, size, p);
        Bytes c = *stored;
        if (c.size() != syn.size())
            throw RAIDZError("syndrome size mismatch"); /* never reached */
        for (size_t i = 0; i < c.size(); i++)
            c[i] ^= syn[i];
        contribution[p] = std::move(c);
    }
    std::map<int, Bytes> recovered;
    for (size_t j = 0; j < n; j++) {
        Bytes acc(size, 0);
        for (size_t i = 0; i < n; i++) {
            const uint8_t coeff = inverse[j][i];
            if (coeff != 0) {
                const MulTable &t = mul_table(coeff);
                const Bytes &src = contribution[powers[i]];
                for (size_t b = 0; b < size; b++)
                    acc[b] ^= t.t[src[b]];
            }
        }
        acc.resize(std::min<uint64_t>(acc.size(), missing_cols[j].size));
        recovered[missing_cols[j].devidx] = std::move(acc);
    }
    return recovered;
}

Bytes read_row_literal_v(const RaidzMap &rmap, const View &children) {
    Bytes out;
    for (const auto &col : rmap.data_columns()) {
        IOPtr fh = get(children, col.devidx);
        if (!fh)
            throw RAIDZError("Child vdev " + std::to_string(col.devidx) +
                             " not available (needed for literal read, no reconstruction)");
        Bytes chunk = fh->read(col.offset, col.size);
        if (chunk.size() != col.size)
            throw RAIDZError(short_read(col.devidx, col.size, chunk.size()));
        out.insert(out.end(), chunk.begin(), chunk.end());
    }
    return out;
}

/* read_literal_with_substitutes */
Bytes read_literal_with_substitutes(const RaidzMap &rmap, const View &children,
                                    const std::map<int, std::pair<Bytes, uint64_t>> &recovered) {
    View v = children;
    for (const auto &kv : recovered)
        v[kv.first] = std::make_shared<StaticIO>(kv.second.first, kv.second.second);
    return read_row_literal_v(rmap, v);
}

/* xor_recover_data_column */
Bytes xor_recover_data_column(const RaidzMap &rmap, const View &children, const RaidzColumn &missing_col,
                              const RaidzColumn &p_col) {
    std::vector<RaidzColumn> cols{p_col};
    for (const auto &c : rmap.data_columns())
        if (c.devidx != missing_col.devidx)
            cols.push_back(c);
    Bytes acc(missing_col.size, 0);
    for (const auto &col : cols) {
        IOPtr fh = get(children, col.devidx);
        if (!fh)
            throw RAIDZError("Child vdev " + std::to_string(col.devidx) + " not available");
        Bytes chunk = fh->read(col.offset, col.size);
        if (chunk.size() != col.size)
            throw RAIDZError(short_read(col.devidx, col.size, chunk.size()));
        xor_prefix(acc, chunk);
    }
    return read_literal_with_substitutes(rmap, children, {{missing_col.devidx, {acc, missing_col.offset}}});
}

Bytes read_row_v(const RaidzMap &rmap, const View &children) {
    std::vector<RaidzColumn> missing_data, missing_parity;
    for (const auto &c : rmap.data_columns())
        if (!get(children, c.devidx))
            missing_data.push_back(c);
    for (const auto &c : rmap.parity_columns())
        if (!get(children, c.devidx))
            missing_parity.push_back(c);
    if (missing_data.empty())
        return read_row_literal_v(rmap, children);

    const size_t n_missing = missing_data.size() + missing_parity.size();
    if (n_missing > size_t(rmap.nparity)) {
        std::vector<int> idx;
        for (const auto &c : missing_data)
            idx.push_back(c.devidx);
        for (const auto &c : missing_parity)
            idx.push_back(c.devidx);
        std::sort(idx.begin(), idx.end());
        throw RAIDZError(std::to_string(n_missing) + " columns unavailable in this row (devidx " + list_repr(idx) +
                         ") exceeds this vdev's nparity (" + std::to_string(rmap.nparity) + ") -- unrecoverable");
    }
    const RaidzColumn &p_col = rmap.columns[0];
    const bool p_available = bool(get(children, p_col.devidx));
    /* power -> available (0/1/2 = P/Q/R) */
    std::map<int, bool> parity_by_power{{0, p_available}};
    if (rmap.nparity >= 2)
        parity_by_power[1] = bool(get(children, rmap.columns[1].devidx));
    if (rmap.nparity >= 3)
        parity_by_power[2] = bool(get(children, rmap.columns[2].devidx));
    auto avail = [&](int p) {
        auto it = parity_by_power.find(p);
        return it != parity_by_power.end() && it->second;
    };

    if (missing_data.size() == 1) {
        const RaidzColumn &target = missing_data[0];
        if (p_available)
            return xor_recover_data_column(rmap, children, target, p_col);
        for (int power : {1, 2}) {
            if (avail(power)) {
                auto rec = solve_missing_data_columns(rmap, children, {target}, {power});
                return read_literal_with_substitutes(rmap, children,
                                                     {{target.devidx, {rec[target.devidx], target.offset}}});
            }
        }
        throw RAIDZError("Data column (devidx " + std::to_string(target.devidx) +
                         ") unavailable and no usable parity column survived to recover it (P, Q and R -- "
                         "whichever this vdev has -- are all unavailable in this row)");
    }
    if (missing_data.size() == 2 || missing_data.size() == 3) {
        const size_t n = missing_data.size();
        std::vector<std::vector<int>> sets =
            n == 2 ? std::vector<std::vector<int>>{{0, 1}, {0, 2}, {1, 2}} : std::vector<std::vector<int>>{{0, 1, 2}};
        for (const auto &powers : sets) {
            bool all = true;
            for (int p : powers)
                all = all && avail(p);
            if (all) {
                auto rec = solve_missing_data_columns(rmap, children, missing_data, powers);
                std::map<int, std::pair<Bytes, uint64_t>> subs;
                for (const auto &c : missing_data)
                    subs[c.devidx] = {rec[c.devidx], c.offset};
                return read_literal_with_substitutes(rmap, children, subs);
            }
        }
        std::vector<int> available_powers;
        for (const auto &kv : parity_by_power)
            if (kv.second)
                available_powers.push_back(kv.first);
        std::vector<int> devs;
        for (const auto &c : missing_data)
            devs.push_back(c.devidx);
        std::sort(devs.begin(), devs.end());
        auto has = [&](int p) { return std::find(available_powers.begin(), available_powers.end(), p) != available_powers.end(); };
        const std::string ns = std::to_string(n);
        throw RAIDZError(ns + " data columns unavailable (devidx " + list_repr(devs) +
                         ") but no " + ns + " of this row's parity columns survived together (available power-sum "
                         "syndromes: " + list_repr(available_powers) + ", i.e. " + (has(0) ? "P" : "") +
                         (has(1) ? "Q" : "") + (has(2) ? "R" : "") + " -- " + ns +
                         "-column Reed-Solomon recovery needs " + ns + " independent syndromes");
    }
    throw RAIDZError(std::to_string(missing_data.size()) + " data columns unavailable in this row -- exceeds this "
                     "vdev's own nparity (" + std::to_string(rmap.nparity) + "); this should already have been "
                     "caught by the n_missing check above and reaching here indicates a real bug, not an expected "
                     "unrecoverable case");
}

} // namespace

Bytes read_row_literal(const RaidzMap &rmap, const Children &children) {
    return read_row_literal_v(rmap, view_of(children));
}

Bytes read_row(const RaidzMap &rmap, const Children &children) { return read_row_v(rmap, view_of(children)); }

std::pair<std::map<int, Bytes>, std::vector<RaidzColumn>> read_row_partial(const RaidzMap &rmap,
                                                                           const Children &children) {
    View v = view_of(children);
    std::map<int, Bytes> present;
    std::vector<RaidzColumn> missing;
    for (const auto &col : rmap.data_columns()) {
        IOPtr fh = get(v, col.devidx);
        if (!fh) {
            missing.push_back(col);
            continue;
        }
        Bytes chunk;
        try {
            chunk = fh->read(col.offset, col.size);
        } catch (const ReadError &) {
            missing.push_back(col);
            continue;
        }
        if (chunk.size() != col.size) {
            missing.push_back(col);
            continue;
        }
        present[col.devidx] = std::move(chunk);
    }
    return {present, missing};
}

/* ---- checksums ------------------------------------------------------------------------- */

CksumWords fletcher4(const uint8_t *data, size_t len) {
    if (len % 4)
        throw std::invalid_argument("fletcher4 needs a multiple of 4 bytes");
    uint64_t a = 0, b = 0, c = 0, d = 0;
    for (size_t i = 0; i < len; i += 4) {
        const uint64_t w = uint64_t(data[i]) | uint64_t(data[i + 1]) << 8 | uint64_t(data[i + 2]) << 16 |
                           uint64_t(data[i + 3]) << 24;
        a += w;
        b += a;
        c += b;
        d += c;
    }
    return {a, b, c, d};
}

namespace {
const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = uint32_t(p[4 * i]) << 24 | uint32_t(p[4 * i + 1]) << 16 | uint32_t(p[4 * i + 2]) << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + mj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}
} // namespace

std::array<uint8_t, 32> sha256(const uint8_t *data, size_t len) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    size_t i = 0;
    for (; i + 64 <= len; i += 64)
        sha256_block(h, data + i);
    uint8_t tail[128] = {0};
    const size_t rem = len - i;
    if (rem)
        std::memcpy(tail, data + i, rem);
    tail[rem] = 0x80;
    const size_t tl = rem + 1 + 8 <= 64 ? 64 : 128;
    const uint64_t bits = uint64_t(len) * 8;
    for (int b = 0; b < 8; b++)
        tail[tl - 1 - b] = uint8_t(bits >> (8 * b));
    sha256_block(h, tail);
    if (tl == 128)
        sha256_block(h, tail + 64);
    std::array<uint8_t, 32> out;
    for (int k = 0; k < 8; k++) {
        out[4 * k] = uint8_t(h[k] >> 24);
        out[4 * k + 1] = uint8_t(h[k] >> 16);
        out[4 * k + 2] = uint8_t(h[k] >> 8);
        out[4 * k + 3] = uint8_t(h[k]);
    }
    return out;
}

CksumWords sha256_words(const uint8_t *data, size_t len) {
    const auto d = sha256(data, len);
    CksumWords w{};
    for (int k = 0; k < 4; k++) {
        uint64_t v = 0;
        for (int b = 0; b < 8; b++)
            v = v << 8 | d[8 * k + b];
        w[k] = v;
    }
    return w;
}

const std::vector<std::string> &supported_checksums() {
    static const std::vector<std::string> s{"fletcher4", "sha256"};
    return s;
}

std::optional<std::string> zio_checksum_matches(const uint8_t *data, size_t len, const CksumWords &cksum,
                                                const std::vector<std::string> &algorithms) {
    auto in = [&](const char *a) { return std::find(algorithms.begin(), algorithms.end(), a) != algorithms.end(); };
    if (in("fletcher4") && len % 4 == 0 && fletcher4(data, len) == cksum)
        return std::string("fletcher4");
    if (in("sha256") && sha256_words(data, len) == cksum)
        return std::string("sha256");
    return std::nullopt;
}

std::vector<std::string>
calibrate_checksum_algorithms(const std::vector<std::pair<std::vector<uint8_t>, CksumWords>> &samples) {
    std::vector<std::string> found;
    for (const auto &s : samples) {
        auto alg = zio_checksum_matches(s.first.data(), s.first.size(), s.second);
        if (alg && std::find(found.begin(), found.end(), *alg) == found.end())
            found.push_back(*alg);
    }
    std::vector<std::string> out;
    for (const auto &a : supported_checksums())
        if (std::find(found.begin(), found.end(), a) != found.end())
            out.push_back(a);
    return out;
}

BlkptrVerifier::BlkptrVerifier(const CksumWords &cksum, std::optional<std::vector<std::string>> algorithms)
    : m_words(cksum), m_algs(algorithms ? *algorithms : supported_checksums()) {}

std::optional<bool> BlkptrVerifier::verify(const uint8_t *data, size_t len) {
    if (m_algs.empty()) {
        matched.reset();
        return std::nullopt;
    }
    matched = zio_checksum_matches(data, len, m_words, m_algs);
    return matched.has_value();
}

std::unique_ptr<BlkptrVerifier> make_blkptr_verifier(const CksumWords &cksum,
                                                     std::optional<std::vector<std::string>> algorithms) {
    return std::unique_ptr<BlkptrVerifier>(new BlkptrVerifier(cksum, std::move(algorithms)));
}

KnownZeroVerifier::KnownZeroVerifier(const CksumWords &cksum) : m_inner(cksum, std::nullopt) {}

std::optional<bool> KnownZeroVerifier::verify(const uint8_t *data, size_t len) {
    const std::optional<bool> ok = m_inner.verify(data, len);
    matched = m_inner.matched;
    return ok && *ok ? std::optional<bool>(true) : std::nullopt;
}

std::unique_ptr<KnownZeroVerifier> make_known_zero_verifier(const CksumWords &cksum) {
    return std::unique_ptr<KnownZeroVerifier>(new KnownZeroVerifier(cksum));
}

/* ---- read_row_tolerant ----------------------------------------------------------------- */

bool RowFailure::operator<(const RowFailure &o) const {
    if (off != o.off)
        return off < o.off;
    if (len != o.len)
        return len < o.len;
    return reason < o.reason;
}

namespace {

std::string reason_kind(const std::string &reason) {
    for (const char *prefix : {PARITY_INCONSISTENT, REBUILD_CKSUM_MISMATCH})
        if (reason.compare(0, std::strlen(prefix), prefix) == 0)
            return prefix;
    return "";
}

using Holes = std::vector<std::pair<uint64_t, uint64_t>>;          /* [(lo, hi)] */
using Pieces = std::vector<std::pair<uint64_t, Bytes>>;            /* [(lo, bytes)] */

/* One rebuilt sector position: (k, sub data columns, indices of the rebuilt data columns,
 * [(label, sector row bytes)], {i: holes}, {i: pieces}) */
struct Entry {
    uint64_t k;
    std::vector<RaidzColumn> sub_data_cols;
    std::vector<int> missing;
    std::vector<std::pair<std::string, Bytes>> cands;
    std::map<int, Holes> holes;
    std::map<int, Pieces> pieces;
    uint64_t base; /* column-relative byte offset of the sub-row (k * sector, or + lo of a piece) */
};

/* sector_candidates */
std::vector<std::pair<std::string, Bytes>> sector_candidates(const RaidzMap &sub, const View &sub_children,
                                                             size_t n_missing) {
    std::vector<int> avail;
    for (int p = 0; p < sub.nparity; p++)
        if (get(sub_children, sub.columns[size_t(p)].devidx))
            avail.push_back(p);
    std::vector<std::pair<std::string, Bytes>> out;
    if (n_missing > avail.size())
        return out;
    /* every n_missing-element combination of avail, in lexicographic order */
    std::vector<size_t> idx(n_missing);
    for (size_t i = 0; i < n_missing; i++)
        idx[i] = i;
    while (true) {
        std::vector<int> powers;
        for (size_t i : idx)
            powers.push_back(avail[i]);
        View view = sub_children;
        for (int p = 0; p < sub.nparity; p++)
            if (std::find(powers.begin(), powers.end(), p) == powers.end())
                view[sub.columns[size_t(p)].devidx] = nullptr;
        try {
            std::string label;
            for (int p : powers)
                label += "PQR"[p];
            out.emplace_back(label, read_row_v(sub, view));
        } catch (const RAIDZError &) {
        } catch (const ReadError &) {
        }
        /* next combination */
        if (n_missing == 0)
            break;
        size_t i = n_missing;
        while (i > 0 && idx[i - 1] == i - 1 + avail.size() - n_missing)
            i--;
        if (i == 0)
            break;
        idx[i - 1]++;
        for (size_t j = i; j < n_missing; j++)
            idx[j] = idx[j - 1] + 1;
    }
    return out;
}

} // namespace

RowResult read_row_tolerant(const RaidzMap &rmap, const Children &children_in, uint64_t sector, Verifier *verify,
                            std::vector<std::pair<uint64_t, uint64_t>> *rebuilt_out, uint64_t min_sector) {
    const View children = view_of(children_in);
    const std::vector<RaidzColumn> data_cols = rmap.data_columns();
    RowResult res;

    bool all_present = true;
    for (const auto &c : data_cols)
        all_present = all_present && bool(get(children, c.devidx));
    if (all_present) {
        try {
            res.data = read_row_literal_v(rmap, children);
            return res;
        } catch (const RAIDZError &) {
        } catch (const ReadError &) {
        }
    }

    std::vector<uint64_t> positions;
    uint64_t pos = 0;
    for (const auto &c : data_cols) {
        positions.push_back(pos);
        pos += c.size;
    }
    Bytes out(pos, 0);
    std::map<int, std::vector<RowFailure>> failures_by_col;
    std::vector<Entry> rebuilt;
    size_t n_unsolved = 0;
    /* an unsolvable sector position is re-solved in min_sector
     * pieces; the stale-parity probe of a failed data sector uses the same unit */
    size_t n_refined = 0, n_pieces_solved = 0;
    const bool refine = 0 < min_sector && min_sector < sector && sector % min_sector == 0;
    const uint64_t probe = refine ? std::min<uint64_t>(SUBSECTOR_PROBE, min_sector) : 0;
    uint64_t maxsize = 0;
    for (const auto &c : rmap.columns)
        maxsize = std::max(maxsize, c.size);
    const uint64_t nsec = maxsize / sector;

    /* one I/O per present column */
    std::map<int, Bytes> whole;
    for (const auto &c : rmap.columns) {
        IOPtr fh = get(children, c.devidx);
        if (!fh || c.size == 0)
            continue;
        try {
            Bytes got = fh->read(c.offset, c.size);
            if (got.size() == c.size)
                whole[c.map_index] = std::move(got);
        } catch (const ReadError &) {
        }
    }

    auto read_exact = [](ChildIO &fh, uint64_t off, uint64_t n) -> std::optional<Bytes> {
        try {
            Bytes got = fh.read(off, n);
            if (got.size() != n)
                return std::nullopt;
            return got;
        } catch (const ReadError &) {
            return std::nullopt;
        }
    };

    auto col_slice = [](const std::vector<RaidzColumn> &sub_data_cols, const Bytes &sub_bytes, int i) -> Bytes {
        uint64_t cursor = 0;
        for (int j = 0; j < int(sub_data_cols.size()); j++) {
            const auto &c = sub_data_cols[size_t(j)];
            if (j == i) {
                const uint64_t s = std::min<uint64_t>(cursor, sub_bytes.size());
                const uint64_t e = std::min<uint64_t>(cursor + c.size, sub_bytes.size());
                return Bytes(sub_bytes.begin() + long(s), sub_bytes.begin() + long(e));
            }
            cursor += c.size;
        }
        throw std::out_of_range("col_slice");
    };

    auto is_missing = [](const Entry &e, int i) {
        return std::find(e.missing.begin(), e.missing.end(), i) != e.missing.end();
    };

    auto serve = [&](const Entry &e, const Bytes &sub_bytes) {
        for (int i = 0; i < int(e.sub_data_cols.size()); i++) {
            const auto &c = e.sub_data_cols[size_t(i)];
            if (!c.size)
                continue;
            const uint64_t rel = positions[size_t(i)] + e.base;
            const Bytes src = col_slice(e.sub_data_cols, sub_bytes, i);
            if (is_missing(e, i)) {
                for (const auto &h : e.holes.at(i))
                    std::copy(src.begin() + long(h.first), src.begin() + long(h.second), out.begin() + long(rel + h.first));
                auto pit = e.pieces.find(i);
                if (pit != e.pieces.end())
                    for (const auto &p : pit->second)
                        std::copy(p.second.begin(), p.second.end(), out.begin() + long(rel + p.first));
            } else {
                std::copy(src.begin(), src.end(), out.begin() + long(rel));
            }
        }
    };

    auto fail = [&](int i, uint64_t rel, uint64_t length, const std::string &reason) {
        auto &runs = failures_by_col[i];
        if (!runs.empty() && runs.back().off + runs.back().len == rel &&
            reason_kind(runs.back().reason) == reason_kind(reason))
            runs.back().len += length;
        else
            runs.push_back(RowFailure{rel, length, reason});
    };

    for (uint64_t k = 0; k < nsec; k++) {
        RaidzMap sub;
        sub.dcols = rmap.dcols;
        sub.nparity = rmap.nparity;
        for (const auto &c : rmap.columns)
            sub.columns.push_back(
                RaidzColumn{c.map_index, c.devidx, c.offset + k * sector, c.size > k * sector ? sector : 0});
        View sub_children;
        std::map<int, Pieces> pieces;
        std::map<int, Holes> holes;
        for (const auto &c : sub.columns) {
            IOPtr fh = get(children, c.devidx);
            if (c.size == 0) {
                /* Zero-length-column fix: a column shorter than this sector position holds no byte here,
                 * so it is available (empty) even when its child is absent -- neither a missing
                 * column nor read. Without this, an absent child here was unavailable, and a position whose only
                 * unavailable column was such a zero-length one went to read_row_literal, which
                 * raised RAIDZError out of read_row_tolerant (wide RAID-Z2, a member absent). */
                sub_children[c.devidx] = std::make_shared<StaticIO>(Bytes(), c.offset);
                continue;
            }
            if (!fh) {
                sub_children[c.devidx] = nullptr;
                continue;
            }
            std::optional<Bytes> got;
            auto wit = whole.find(c.map_index);
            if (wit != whole.end()) {
                const Bytes &w = wit->second;
                const uint64_t s = std::min<uint64_t>(k * sector, w.size());
                const uint64_t e = std::min<uint64_t>(k * sector + c.size, w.size());
                got = Bytes(w.begin() + long(s), w.begin() + long(e));
            } else {
                got = c.size ? read_exact(*fh, c.offset, c.size) : std::optional<Bytes>(Bytes());
            }
            sub_children[c.devidx] = got ? std::make_shared<StaticIO>(*got, c.offset) : nullptr;
            if (!got && probe && c.map_index >= rmap.nparity && c.size > probe) {
                const int i = c.map_index - rmap.nparity;
                Pieces good;
                Holes bad;
                for (uint64_t lo = 0; lo < c.size; lo += probe) {
                    const uint64_t n = std::min<uint64_t>(probe, c.size - lo);
                    auto piece = read_exact(*fh, c.offset + lo, n);
                    if (!piece) {
                        if (!bad.empty() && bad.back().second == lo)
                            bad.back().second = lo + n;
                        else
                            bad.emplace_back(lo, lo + n);
                    } else {
                        good.emplace_back(lo, std::move(*piece));
                    }
                }
                if (!good.empty() && bad.empty()) {
                    Bytes all;
                    for (const auto &p : good)
                        all.insert(all.end(), p.second.begin(), p.second.end());
                    sub_children[c.devidx] = std::make_shared<StaticIO>(std::move(all), c.offset);
                } else if (!good.empty()) {
                    pieces[i] = std::move(good);
                    holes[i] = std::move(bad);
                }
            }
        }
        std::vector<RaidzColumn> sub_data_cols;
        for (const auto &c : sub.columns)
            if (c.map_index >= rmap.nparity)
                sub_data_cols.push_back(c);
        std::vector<int> missing;
        for (int i = 0; i < int(sub_data_cols.size()); i++) {
            const auto &c = sub_data_cols[size_t(i)];
            if (c.size && !get(sub_children, c.devidx))
                missing.push_back(i);
        }
        for (int i : missing)
            if (!holes.count(i))
                holes[i] = Holes{{0, sub_data_cols[size_t(i)].size}};

        if (missing.empty()) {
            /* may throw RAIDZError (a zero-size data column on an absent child) */
            const Bytes cursor_bytes = read_row_literal_v(sub, sub_children);
            uint64_t cursor = 0;
            for (int i = 0; i < int(sub_data_cols.size()); i++) {
                const auto &c = sub_data_cols[size_t(i)];
                if (c.size) {
                    const uint64_t rel = positions[size_t(i)] + k * sector;
                    std::copy(cursor_bytes.begin() + long(cursor), cursor_bytes.begin() + long(cursor + c.size),
                              out.begin() + long(rel));
                    cursor += c.size;
                }
            }
            continue;
        }

        auto candidates = sector_candidates(sub, sub_children, missing.size());
        if (candidates.empty() && refine) {
            /* 512-byte re-solve: re-solve this sector position in min_sector pieces, each
             * from the columns (parity included) readable over that piece alone. Used only if some
             * piece is rebuilt; otherwise the whole-sector result below is kept unchanged. */
            struct Piece {
                uint64_t lo;
                RaidzMap sub;
                View ch;
                std::vector<int> missing;
                std::vector<std::pair<std::string, Bytes>> cands;
            };
            std::vector<Piece> pr;
            for (uint64_t lo = 0; lo < sector; lo += min_sector) {
                Piece P;
                P.lo = lo;
                P.sub.dcols = sub.dcols;
                P.sub.nparity = sub.nparity;
                for (const auto &c : sub.columns)
                    P.sub.columns.push_back(RaidzColumn{c.map_index, c.devidx, c.offset + lo,
                                                        c.size > lo ? std::min(min_sector, c.size - lo) : 0});
                for (const auto &c : P.sub.columns) {
                    IOPtr fh = get(children, c.devidx);
                    if (c.size == 0) { /* holds no byte here: never read */
                        P.ch[c.devidx] = std::make_shared<StaticIO>(Bytes(), c.offset);
                        continue;
                    }
                    if (!fh) {
                        P.ch[c.devidx] = nullptr;
                        continue;
                    }
                    IOPtr reader = get(sub_children, c.devidx);
                    std::optional<Bytes> got;
                    if (reader)
                        got = reader->read(c.offset, c.size);
                    else
                        got = read_exact(*fh, c.offset, c.size);
                    P.ch[c.devidx] = got ? std::make_shared<StaticIO>(*got, c.offset) : nullptr;
                }
                std::vector<RaidzColumn> pdc;
                for (const auto &c : P.sub.columns)
                    if (c.map_index >= sub.nparity)
                        pdc.push_back(c);
                for (int i = 0; i < int(pdc.size()); i++)
                    if (pdc[size_t(i)].size && !get(P.ch, pdc[size_t(i)].devidx))
                        P.missing.push_back(i);
                if (!P.missing.empty())
                    P.cands = sector_candidates(P.sub, P.ch, P.missing.size());
                pr.push_back(std::move(P));
            }
            bool any_rebuilt = false;
            for (const auto &P : pr)
                any_rebuilt = any_rebuilt || (!P.missing.empty() && !P.cands.empty());
            if (any_rebuilt) {
                n_refined++;
                bool position_unsolved = false;
                for (auto &P : pr) {
                    std::vector<RaidzColumn> pdc;
                    for (const auto &c : P.sub.columns)
                        if (c.map_index >= rmap.nparity)
                            pdc.push_back(c);
                    if (P.missing.empty() || !P.cands.empty())
                        n_pieces_solved++;
                    if (!P.missing.empty() && !P.cands.empty()) {
                        std::map<int, Holes> hp;
                        for (int i : P.missing)
                            hp[i] = Holes{{0, pdc[size_t(i)].size}};
                        Entry e{k, pdc, P.missing, std::move(P.cands), std::move(hp), {}, k * sector + P.lo};
                        rebuilt.push_back(std::move(e));
                        serve(rebuilt.back(), rebuilt.back().cands[0].second);
                        continue;
                    }
                    std::string exc_text;
                    if (!P.missing.empty()) {
                        position_unsolved = true;
                        try {
                            read_row_v(P.sub, P.ch);
                            exc_text = "no parity combination solves this piece";
                        } catch (const RAIDZError &e) {
                            exc_text = e.what();
                        } catch (const ReadError &e) {
                            exc_text = e.what();
                        }
                    }
                    for (int i = 0; i < int(pdc.size()); i++) {
                        const auto &c = pdc[size_t(i)];
                        if (c.size == 0)
                            continue;
                        const uint64_t rel = positions[size_t(i)] + k * sector + P.lo;
                        IOPtr reader = get(P.ch, c.devidx);
                        if (reader) {
                            const Bytes b = reader->read(c.offset, c.size);
                            std::copy(b.begin(), b.end(), out.begin() + long(rel));
                        } else {
                            fail(i, rel, c.size,
                                 "sector " + std::to_string(k) + " bytes +" + std::to_string(P.lo) + "+ (" +
                                     std::to_string(min_sector) + "-byte pieces) of data column devidx " +
                                     std::to_string(c.devidx) + ": " + exc_text);
                        }
                    }
                }
                if (position_unsolved)
                    n_unsolved++;
                continue;
            }
        }
        if (candidates.empty()) {
            std::string exc_text;
            try {
                read_row_v(sub, sub_children);
                exc_text = "no parity combination solves this sector";
            } catch (const RAIDZError &e) {
                exc_text = e.what();
            } catch (const ReadError &e) {
                exc_text = e.what();
            }
            n_unsolved++;
            for (int i = 0; i < int(sub_data_cols.size()); i++) {
                const auto &c = sub_data_cols[size_t(i)];
                if (c.size == 0)
                    continue;
                const uint64_t rel = positions[size_t(i)] + k * sector;
                IOPtr reader = get(sub_children, c.devidx);
                if (reader) {
                    const Bytes b = reader->read(c.offset, c.size);
                    std::copy(b.begin(), b.end(), out.begin() + long(rel));
                    continue;
                }
                auto pit = pieces.find(i);
                if (pit != pieces.end())
                    for (const auto &p : pit->second)
                        std::copy(p.second.begin(), p.second.end(), out.begin() + long(rel + p.first));
                for (const auto &h : holes[i])
                    fail(i, rel + h.first, h.second - h.first,
                         "sector " + std::to_string(k) + "+ of data column devidx " + std::to_string(c.devidx) +
                             ": " + exc_text);
            }
            continue;
        }

        Entry e{k, sub_data_cols, missing, std::move(candidates), std::move(holes), std::move(pieces), k * sector};
        rebuilt.push_back(std::move(e));
        serve(rebuilt.back(), rebuilt.back().cands[0].second);
    }

    std::set<size_t> rejected;
    auto reject = [&](const std::function<std::string(uint64_t, const RaidzColumn &)> &reason_for,
                      const std::vector<size_t> *which) {
        for (size_t n = 0; n < rebuilt.size(); n++) {
            if (which && std::find(which->begin(), which->end(), n) == which->end())
                continue;
            rejected.insert(n);
            const Entry &e = rebuilt[n];
            for (int i : e.missing) {
                const RaidzColumn &c = e.sub_data_cols[size_t(i)];
                const uint64_t rel = positions[size_t(i)] + e.base;
                for (const auto &h : e.holes.at(i)) {
                    std::fill(out.begin() + long(rel + h.first), out.begin() + long(rel + h.second), 0);
                    fail(i, rel + h.first, h.second - h.first, reason_for(e.k, c));
                }
            }
        }
    };

    auto disagreement = [&](const Entry &e) -> std::optional<std::string> {
        const Bytes &ref = e.cands[0].second;
        for (size_t ci = 1; ci < e.cands.size(); ci++) {
            const Bytes &other = e.cands[ci].second;
            for (int i : e.missing) {
                const Bytes a = col_slice(e.sub_data_cols, ref, i), b = col_slice(e.sub_data_cols, other, i);
                for (const auto &h : e.holes.at(i)) {
                    /* do a and b differ over [lo, hi), each range clamped to its own length */
                    auto sl = [&](const Bytes &x) {
                        const uint64_t s = std::min<uint64_t>(h.first, x.size()), t = std::min<uint64_t>(h.second, x.size());
                        return Bytes(x.begin() + long(s), x.begin() + long(std::max(s, t)));
                    };
                    if (sl(a) != sl(b))
                        return e.cands[0].first + " and " + e.cands[ci].first + " rebuilds disagree";
                }
            }
        }
        for (const auto &cand : e.cands) {
            for (int i : e.missing) {
                const Bytes src = col_slice(e.sub_data_cols, cand.second, i);
                auto pit = e.pieces.find(i);
                if (pit == e.pieces.end())
                    continue;
                for (const auto &p : pit->second) {
                    const uint64_t s = std::min<uint64_t>(p.first, src.size());
                    const uint64_t t = std::min<uint64_t>(p.first + p.second.size(), src.size());
                    if (Bytes(src.begin() + long(s), src.begin() + long(std::max(s, t))) != p.second)
                        return cand.first + " rebuild disagrees with the directly read bytes of the same sector";
                }
            }
        }
        return std::nullopt;
    };

    auto cross_checked = [](const Entry &e) {
        if (e.cands.size() > 1)
            return true;
        for (int i : e.missing) {
            auto pit = e.pieces.find(i);
            if (pit != e.pieces.end() && !pit->second.empty())
                return true;
        }
        return false;
    };

    auto parity_cross_check = [&]() -> std::string {
        for (const auto &e : rebuilt)
            serve(e, e.cands[0].second);
        std::vector<std::pair<size_t, std::string>> inconsistent;
        for (size_t n = 0; n < rebuilt.size(); n++) {
            auto why = disagreement(rebuilt[n]);
            if (why)
                inconsistent.emplace_back(n, *why);
        }
        for (const auto &nw : inconsistent) {
            const std::string why = nw.second;
            const std::vector<size_t> which{nw.first};
            reject(
                [&](uint64_t k, const RaidzColumn &c) {
                    return std::string(PARITY_INCONSISTENT) + ": sector " + std::to_string(k) +
                           "+ of data column devidx " + std::to_string(c.devidx) + ": " + why;
                },
                &which);
        }
        size_t n_crossed = 0;
        for (const auto &e : rebuilt)
            if (cross_checked(e))
                n_crossed++;
        if (!inconsistent.empty())
            return std::to_string(inconsistent.size()) + " of " + std::to_string(rebuilt.size()) +
                   " rebuilt sector positions have disagreeing parity rebuilds and are withheld";
        if (n_crossed == rebuilt.size())
            return "every rebuilt sector cross-checked between parities, all agree";
        return "unverified: " + std::to_string(rebuilt.size() - n_crossed) + " of " + std::to_string(rebuilt.size()) +
               " rebuilt sector positions had a single reconstruction and nothing to compare it with";
    };

    std::string check;
    if (!rebuilt.empty()) {
        std::optional<std::string> undecided;
        if (verify && n_unsolved == 0) {
            size_t n_choices = 0;
            for (const auto &e : rebuilt)
                n_choices = std::max(n_choices, e.cands.size());
            std::vector<std::string> tried;
            std::optional<std::string> chosen;
            for (size_t choice = 0; choice < n_choices; choice++) {
                std::set<std::string> labels; /* sorted bytewise (std::set order) */
                for (const auto &e : rebuilt) {
                    const auto &cand = e.cands[std::min(choice, e.cands.size() - 1)];
                    labels.insert(cand.first);
                    serve(e, cand.second);
                }
                std::string joined;
                for (const auto &l : labels)
                    joined += (joined.empty() ? "" : "/") + l;
                tried.push_back(joined);
                const std::optional<bool> ok = verify->verify(out.data(), out.size());
                if (!ok) {
                    undecided = "block checksum algorithm unknown";
                    break;
                }
                if (*ok) {
                    chosen = tried.back();
                    break;
                }
            }
            if (!undecided) {
                if (chosen) {
                    check = "block checksum verified (reconstruction from " + *chosen + ")";
                } else {
                    std::string tried_text;
                    for (size_t t = 0; t < tried.size(); t++)
                        tried_text += (t ? ", " : "") + tried[t];
                    reject(
                        [&](uint64_t k, const RaidzColumn &c) {
                            return std::string(REBUILD_CKSUM_MISMATCH) + ": sector " + std::to_string(k) +
                                   "+ of data column devidx " + std::to_string(c.devidx) +
                                   ": the block checksum matches no reconstruction (tried " + tried_text + ")";
                        },
                        nullptr);
                    check = "block checksum matches no reconstruction (tried " + tried_text +
                            "); rebuilt sectors withheld";
                }
            }
        } else if (verify) {
            undecided = "block checksum not computable (" + std::to_string(n_unsolved) + " sector positions unsolvable)";
        }
        if (!verify)
            check = "no block checksum given; " + parity_cross_check();
        else if (undecided)
            check = *undecided + "; " + parity_cross_check();
    }

    for (const auto &kv : failures_by_col)
        res.failures.insert(res.failures.end(), kv.second.begin(), kv.second.end());
    std::sort(res.failures.begin(), res.failures.end());

    /* served (not rejected) holes, entry order */
    for (size_t n = 0; n < rebuilt.size(); n++) {
        if (rejected.count(n))
            continue;
        const Entry &e = rebuilt[n];
        const bool crossed = cross_checked(e);
        for (int i : e.missing) {
            const uint64_t rel = positions[size_t(i)] + e.base;
            for (const auto &h : e.holes.at(i))
                res.served.push_back(ServedPosition{n, rel + h.first, h.second - h.first, crossed});
        }
    }
    if (rebuilt_out) {
        std::vector<std::pair<uint64_t, uint64_t>> served;
        for (const auto &s : res.served)
            served.emplace_back(s.off, s.len);
        std::sort(served.begin(), served.end());
        for (const auto &s : served) {
            if (!rebuilt_out->empty() && rebuilt_out->back().first + rebuilt_out->back().second == s.first)
                rebuilt_out->back().second += s.second;
            else
                rebuilt_out->push_back(s);
        }
    }
    res.data = std::move(out);
    res.n_rebuilt = rebuilt.size();
    res.n_unsolved = n_unsolved;
    if (rebuilt.empty())
        return res;
    std::set<uint64_t> positions_rebuilt;
    for (const auto &e : rebuilt)
        positions_rebuilt.insert(e.k);
    std::string refined;
    if (n_refined)
        refined = "; " + std::to_string(n_refined) + " unsolvable sector positions re-solved in " +
                  std::to_string(min_sector) + "-byte pieces (" + std::to_string(n_pieces_solved) + " of " +
                  std::to_string(n_refined * (sector / min_sector)) + " pieces solved)";
    res.detail = "sector-granular reconstruction (" + std::to_string(positions_rebuilt.size()) + " of " +
                 std::to_string(nsec) + " sector positions rebuilt, " + std::to_string(n_unsolved) + " unsolvable)" +
                 refined + "; " + check;
    return res;
}

std::vector<LabelledRange> rebuilt_labels(const RowResult &res,
                                          const std::vector<std::pair<uint64_t, uint64_t>> &own) {
    std::vector<LabelledRange> v;
    if (!res.detail)
        return v;
    if (res.detail->find("block checksum verified") != std::string::npos) {
        for (const auto &o : own)
            v.push_back(LabelledRange{o.first, o.second, Verdict::BlockChecksumVerified});
        return v;
    }
    for (const auto &s : res.served)
        v.push_back(LabelledRange{s.off, s.len,
                                  s.cross_checked ? Verdict::ParityCrossCheckAgrees : Verdict::UnverifiableRebuild});
    return v;
}

Verdict row_verdict(const RowResult &res) {
    if (res.detail && res.detail->find("block checksum verified") != std::string::npos)
        return Verdict::BlockChecksumVerified;
    if (res.served.empty())
        return Verdict::UnverifiableRebuild;
    for (const auto &s : res.served)
        if (!s.cross_checked)
            return Verdict::UnverifiableRebuild;
    return Verdict::ParityCrossCheckAgrees;
}

/* ---- known zero sectors past EOF (see raidz.hpp) ----------------------------------------- */

namespace {

/* A child whose known sectors read as zeros wherever they do not read. `known` holds child-relative
 * [lo, hi) ranges, sorted and disjoint; inner may be null (an absent child: every other byte is a
 * Gap). The request is split at the known ranges and each piece is read on its own, so a readable
 * byte is always the child's own byte, whatever the inner Source returns beside a Gap. */
class KnownZeroSource : public Source {
  public:
    KnownZeroSource(SourcePtr inner, std::vector<std::pair<uint64_t, uint64_t>> known, uint64_t size)
        : m_inner(std::move(inner)), m_known(std::move(known)), m_size(size) {}
    uint64_t size() const override { return m_size; }
    std::string describe() const override {
        return "known-zero overlay of " + (m_inner ? m_inner->describe() : std::string("an absent child"));
    }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead out;
        out.data.assign(len, 0);
        const uint64_t end = off + len;
        auto piece = [&](uint64_t a, uint64_t b, bool is_known) {
            if (b <= a)
                return;
            PartialRead pr;
            if (m_inner) {
                pr = m_inner->read_partial(a, size_t(b - a));
            } else {
                pr.data.assign(size_t(b - a), 0);
                pr.failures.push_back(Gap{a, b - a, "child vdev absent"});
            }
            if (is_known && !pr.failures.empty())
                return; /* a known sector that does not read: zeros, no Gap */
            std::copy(pr.data.begin(), pr.data.begin() + long(std::min<uint64_t>(pr.data.size(), b - a)),
                      out.data.begin() + long(a - off));
            out.failures.insert(out.failures.end(), pr.failures.begin(), pr.failures.end());
        };
        uint64_t cur = off;
        for (const auto &k : m_known) {
            if (k.second <= cur)
                continue;
            if (k.first >= end)
                break;
            const uint64_t ks = std::max(cur, k.first), ke = std::min(end, k.second);
            piece(cur, ks, false);
            piece(ks, ke, true);
            cur = ke;
        }
        piece(cur, end, false);
        return out;
    }

  private:
    SourcePtr m_inner;
    std::vector<std::pair<uint64_t, uint64_t>> m_known;
    uint64_t m_size;
};

/* devidx -> sorted, coalesced child-relative ranges of the known sectors */
std::map<int, std::vector<std::pair<uint64_t, uint64_t>>> known_ranges(const RaidzMap &rmap, const KnownSectors &known) {
    std::map<int, std::vector<std::pair<uint64_t, uint64_t>>> by;
    for (const auto &k : known) {
        if (k.first < 0 || size_t(k.first) >= rmap.columns.size())
            throw RAIDZError("known sector at map index " + std::to_string(k.first) + " outside the row");
        const RaidzColumn &c = rmap.columns[size_t(k.first)];
        if (rmap.is_parity_index(c.map_index))
            throw RAIDZError("known sector on parity column " + std::to_string(c.map_index));
        if (k.second + KNOWN_UNIT > c.size)
            throw RAIDZError("known sector at +" + std::to_string(k.second) + " past column " +
                             std::to_string(c.map_index) + " size " + std::to_string(c.size));
        by[c.devidx].emplace_back(c.offset + k.second, c.offset + k.second + KNOWN_UNIT);
    }
    for (auto &kv : by) {
        std::sort(kv.second.begin(), kv.second.end());
        std::vector<std::pair<uint64_t, uint64_t>> m;
        for (const auto &r : kv.second) {
            if (!m.empty() && m.back().second >= r.first)
                m.back().second = std::max(m.back().second, r.second);
            else
                m.push_back(r);
        }
        kv.second = std::move(m);
    }
    return by;
}

void append_coalesced(std::vector<std::pair<uint64_t, uint64_t>> *dst, const std::vector<std::pair<uint64_t, uint64_t>> &src) {
    if (!dst)
        return;
    for (const auto &s : src) {
        if (!dst->empty() && dst->back().first + dst->back().second == s.first)
            dst->back().second += s.second;
        else
            dst->push_back(s);
    }
}

} // namespace

KnownSectors eof_known_sectors(const RaidzMap &rmap, uint64_t row_file_off, uint64_t data_size, uint64_t file_size) {
    KnownSectors ks;
    uint64_t pos = 0;
    for (const auto &c : rmap.data_columns()) {
        for (uint64_t o = 0; o + KNOWN_UNIT <= c.size; o += KNOWN_UNIT) {
            const uint64_t d = pos + o;
            if (d + KNOWN_UNIT <= data_size && row_file_off + d >= file_size)
                ks.insert({c.map_index, o});
        }
        pos += c.size;
    }
    return ks;
}

Children known_zero_children(const RaidzMap &rmap, const Children &children, const KnownSectors &known) {
    Children out = children;
    for (auto &kv : known_ranges(rmap, known)) {
        auto it = children.find(kv.first);
        SourcePtr inner = it == children.end() ? nullptr : it->second;
        uint64_t size = inner ? inner->size() : 0;
        if (!inner)
            for (const auto &c : rmap.columns)
                if (c.devidx == kv.first)
                    size = std::max(size, c.offset + c.size);
        out[kv.first] = std::make_shared<KnownZeroSource>(inner, std::move(kv.second), size);
    }
    return out;
}

size_t known_unreadable(const RaidzMap &rmap, const Children &children, const KnownSectors &known) {
    size_t n = 0;
    for (const auto &k : known) {
        const RaidzColumn &c = rmap.columns.at(size_t(k.first));
        auto it = children.find(c.devidx);
        if (it == children.end() || !it->second) {
            n++;
            continue;
        }
        const PartialRead pr = it->second->read_partial(c.offset + k.second, size_t(KNOWN_UNIT));
        if (!pr.failures.empty() || pr.data.size() != KNOWN_UNIT)
            n++;
    }
    return n;
}

const char *const EOF_KNOWN_ZERO_NOT_SERVED = "eof_known_zero_not_served";

bool SERVE_UNVERIFIED_EOF_PADDING = true;

size_t readable_known_nonzero(const RaidzMap &rmap, const Children &children, const KnownSectors &known) {
    size_t n = 0;
    for (const auto &k : known) {
        const RaidzColumn &c = rmap.columns.at(size_t(k.first));
        auto it = children.find(c.devidx);
        if (it == children.end() || !it->second)
            continue;
        const PartialRead pr = it->second->read_partial(c.offset + k.second, size_t(KNOWN_UNIT));
        if (!pr.failures.empty() || pr.data.size() != KNOWN_UNIT)
            continue;
        for (uint8_t b : pr.data)
            if (b) {
                n++;
                break;
            }
    }
    return n;
}

std::string known_unverified_note(size_t n_unreadable, uint64_t n_lost) {
    return "EOF zero padding: " + std::to_string(n_unreadable) + " unreadable " + std::to_string(KNOWN_UNIT) +
           "-byte pieces wholly past the file's EOF taken as known zeros; " + std::to_string(n_lost) +
           " other bytes of the block stay gaps, so the block checksum cannot decide";
}

std::optional<std::string> known_add_unverified_note(const std::optional<std::string> &detail, size_t n_unreadable,
                                                     uint64_t n_lost) {
    return detail ? *detail + "; " + known_unverified_note(n_unreadable, n_lost)
                  : known_unverified_note(n_unreadable, n_lost);
}

std::string known_detail_note(size_t n_unreadable) {
    return "EOF zero padding: " + std::to_string(n_unreadable) + " unreadable " + std::to_string(KNOWN_UNIT) +
           "-byte pieces wholly past the file's EOF taken as known zeros; block checksum verified";
}

std::optional<std::string> known_add_note(const std::optional<std::string> &detail, size_t n_unreadable) {
    return detail ? *detail + "; " + known_detail_note(n_unreadable) : known_detail_note(n_unreadable);
}

std::vector<std::pair<uint64_t, uint64_t>> known_ranges_minus(const std::vector<std::pair<uint64_t, uint64_t>> &a,
                                                              const std::vector<std::pair<uint64_t, uint64_t>> &b) {
    std::vector<std::pair<uint64_t, uint64_t>> cut, as = a, out;
    for (const auto &x : b)
        cut.emplace_back(x.first, x.first + x.second);
    std::sort(cut.begin(), cut.end());
    std::sort(as.begin(), as.end());
    for (const auto &x : as) {
        uint64_t lo = x.first;
        const uint64_t hi = x.first + x.second;
        for (const auto &c : cut) {
            if (c.second <= lo || c.first >= hi)
                continue;
            if (c.first > lo)
                out.emplace_back(lo, c.first - lo);
            lo = std::max(lo, c.second);
            if (lo >= hi)
                break;
        }
        if (lo < hi)
            out.emplace_back(lo, hi - lo);
    }
    return out;
}

bool known_is_rejection(const std::string &reason) { return !reason_kind(reason).empty(); }

std::string known_rejected_kinds(const std::vector<std::string> &reasons) {
    std::set<std::string> kinds;
    for (const auto &r : reasons)
        if (!reason_kind(r).empty())
            kinds.insert(reason_kind(r));
    std::string out;
    for (const auto &k : kinds) {
        if (!out.empty())
            out += " and ";
        out += k == REBUILD_CKSUM_MISMATCH ? "the block checksum matches no reconstruction"
                                           : "its parity rebuilds disagree";
    }
    return out;
}

std::string known_why(uint64_t unsolved_bytes, const std::vector<std::string> &rejected_reasons, bool have_verify,
                      const std::optional<bool> &ok) {
    if (unsolved_bytes)
        return std::to_string(unsolved_bytes) +
               " bytes stay gaps even with the padding taken as zeros, so the block checksum cannot decide";
    if (!rejected_reasons.empty())
        return "the rebuild that takes the padding as zeros is rejected (" + known_rejected_kinds(rejected_reasons) + ")";
    if (!have_verify)
        return "no block checksum to verify the rebuild that takes the padding as zeros";
    return !ok ? "the block checksum cannot decide (algorithm unknown)"
               : "the block checksum rejects the rebuild that takes the padding as zeros";
}

std::string known_mark(const std::string &reason, const std::string &why) {
    return reason + " [" + EOF_KNOWN_ZERO_NOT_SERVED + ": " + why + "]";
}

bool known_overlaps(uint64_t off, uint64_t len, const std::vector<std::pair<uint64_t, uint64_t>> &ranges) {
    for (const auto &r : ranges)
        if (r.first < off + len && off < r.first + r.second)
            return true;
    return false;
}

RowResult read_row_tolerant_known(const RaidzMap &rmap, const Children &children, uint64_t sector, Verifier *verify,
                                  std::vector<std::pair<uint64_t, uint64_t>> *rebuilt_out, uint64_t min_sector,
                                  const KnownSectors &known, Verifier *known_verify, KnownOutcome *outcome,
                                  Verifier *known_decide, bool allow_unverified) {
    KnownOutcome oc;
    oc.n_known = known.size();
    std::vector<std::pair<uint64_t, uint64_t>> out0;
    RowResult res0 = read_row_tolerant(rmap, children, sector, verify, &out0, min_sector);
    auto done = [&](RowResult r, const std::vector<std::pair<uint64_t, uint64_t>> &served) {
        append_coalesced(rebuilt_out, served);
        if (outcome)
            *outcome = oc;
        return r;
    };
    if (res0.failures.empty() || known.empty())
        return done(std::move(res0), out0);
    oc.n_unreadable = known_unreadable(rmap, children, known);
    if (oc.n_unreadable == 0)
        return done(std::move(res0), out0);
    std::vector<std::pair<uint64_t, uint64_t>> out1;
    RowResult res1 =
        read_row_tolerant(rmap, known_zero_children(rmap, children, known), sector, known_verify, &out1, min_sector);
    std::vector<std::pair<uint64_t, uint64_t>> first, unsolved;
    std::vector<std::string> rejected;
    uint64_t unsolved_bytes = 0;
    for (const auto &f : res0.failures)
        first.emplace_back(f.off, f.len);
    for (const auto &f : res1.failures) {
        if (known_is_rejection(f.reason)) {
            rejected.push_back(f.reason);
        } else {
            unsolved.emplace_back(f.off, f.len);
            unsolved_bytes += f.len;
        }
    }
    oc.closable = known_ranges_minus(first, unsolved);
    if (oc.closable.empty())
        return done(std::move(res0), out0); /* the padding closes no gap: nothing to serve or mark */
    oc.attempted = true;
    std::optional<bool> ok;
    Verifier *decide = known_decide ? known_decide : known_verify; /* known_decide if given, else known_verify */
    if (!unsolved_bytes && rejected.empty() && decide) {
        ok = decide->verify(res1.data.data(), res1.data.size());
        if (ok && *ok) {
            res1.detail = known_add_note(res1.detail, oc.n_unreadable);
            oc.served = true;
            return done(std::move(res1), out1);
        }
    }
    oc.unsolved_bytes = unsolved_bytes;
    if (unsolved_bytes && rejected.empty() && allow_unverified && SERVE_UNVERIFIED_EOF_PADDING) {
        /* step 7: the block checksum cannot decide; serve with the row's parity verdicts if every
         * readable known sector is zero */
        const size_t nonzero = readable_known_nonzero(rmap, children, known);
        if (!nonzero) {
            res1.detail = known_add_unverified_note(res1.detail, oc.n_unreadable, unsolved_bytes);
            oc.served = true;
            oc.unverified = true;
            return done(std::move(res1), out1);
        }
        oc.why = std::to_string(nonzero) + " readable padding pieces of the block are not zero";
    } else {
        oc.why = known_why(unsolved_bytes, rejected, decide != nullptr, ok);
    }
    for (auto &f : res0.failures)
        if (known_overlaps(f.off, f.len, oc.closable))
            f.reason = known_mark(f.reason, oc.why);
    return done(std::move(res0), out0);
}

} // namespace raidz
} // namespace tsk_raid
/*
 * raidz.cpp, part 2: zfs_read_file, a RAID-Z file read from a zdb block listing
 * (calibrate the checksum algorithm on blocks
 * that read literally, verify each rebuilt block against its block pointer's checksum, and count
 * as recovered only the rebuilt-and-served bytes, read_row_tolerant's rebuilt_out).
 */

namespace tsk_raid {

namespace {

constexpr uint64_t VDEV_LABEL_START_SIZE = 4 * 1024 * 1024; /* 2 labels + boot block */

/* A JSON integer as the exact uint64 it denotes (offsets, sizes: all fit int64). */
uint64_t json_u64(const Json &j, const char *what) {
    if (j.type() != Json::Type::Int)
        throw std::runtime_error(std::string("zfs blocks: ") + what + " is not an integer");
    return j.as_uint();
}

/*
 * The cksum words, exactly. zdb's checksum words are 64-bit unsigned and often exceed 2^63, which
 * json.cpp keeps only as a Double (lossy). So the words are
 * taken from a second, minimal scan of the same file text that keeps every number as its literal
 * digits: RawJson mirrors the document's structure (objects/arrays/strings/literals) and the
 * reader looks up blocks[i]["cksum"][j] in it. Only exact non-negative decimal integers < 2^64 are
 * accepted as words; anything else is refused (never rounded).
 */
struct RawJson {
    enum Kind { Null, Lit, Num, Str, Arr, Obj } kind = Null;
    std::string text; /* Num: the literal digits; Str: the decoded-enough string (keys only) */
    std::vector<RawJson> items;
    std::vector<std::pair<std::string, RawJson>> members;

    const RawJson *get(const std::string &k) const {
        const RawJson *found = nullptr;
        for (const auto &m : members)
            if (m.first == k)
                found = &m.second; /* duplicate key: the last value wins */
        return found;
    }
};

struct RawParser {
    const std::string &s;
    size_t i = 0;
    explicit RawParser(const std::string &t) : s(t) {}
    [[noreturn]] void fail() { throw std::runtime_error("zfs blocks: JSON scan failed at byte " + std::to_string(i)); }
    void ws() {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
            i++;
    }
    std::string str() {
        if (s[i] != '"')
            fail();
        std::string out;
        for (i++; i < s.size(); i++) {
            if (s[i] == '\\') {
                if (++i >= s.size())
                    fail();
                out += s[i]; /* escapes kept literally: only plain ASCII keys are looked up */
            } else if (s[i] == '"') {
                i++;
                return out;
            } else {
                out += s[i];
            }
        }
        fail();
    }
    RawJson value() {
        ws();
        if (i >= s.size())
            fail();
        RawJson v;
        const char c = s[i];
        if (c == '{') {
            v.kind = RawJson::Obj;
            i++;
            ws();
            if (s[i] == '}') {
                i++;
                return v;
            }
            while (true) {
                ws();
                std::string k = str();
                ws();
                if (s[i] != ':')
                    fail();
                i++;
                v.members.emplace_back(std::move(k), value());
                ws();
                if (s[i] == ',') {
                    i++;
                    continue;
                }
                if (s[i] == '}') {
                    i++;
                    return v;
                }
                fail();
            }
        }
        if (c == '[') {
            v.kind = RawJson::Arr;
            i++;
            ws();
            if (s[i] == ']') {
                i++;
                return v;
            }
            while (true) {
                v.items.push_back(value());
                ws();
                if (s[i] == ',') {
                    i++;
                    continue;
                }
                if (s[i] == ']') {
                    i++;
                    return v;
                }
                fail();
            }
        }
        if (c == '"') {
            v.kind = RawJson::Str;
            v.text = str();
            return v;
        }
        const size_t st = i;
        while (i < s.size() && !strchr(",]} \t\r\n", s[i]))
            i++;
        v.text = s.substr(st, i - st);
        if (v.text == "null")
            v.kind = RawJson::Null;
        else if (v.text == "true" || v.text == "false" || v.text == "NaN" || v.text == "Infinity" ||
                 v.text == "-Infinity")
            v.kind = RawJson::Lit;
        else
            v.kind = RawJson::Num;
        return v;
    }
};

uint64_t exact_u64(const std::string &digits) {
    if (digits.empty() || digits.size() > 20)
        throw std::runtime_error("zfs blocks: cksum word '" + digits + "' is not an exact 64-bit integer");
    uint64_t v = 0;
    for (char ch : digits) {
        if (ch < '0' || ch > '9')
            throw std::runtime_error("zfs blocks: cksum word '" + digits + "' is not an exact 64-bit integer");
        const uint64_t d = uint64_t(ch - '0');
        if (v > (UINT64_MAX - d) / 10)
            throw std::runtime_error("zfs blocks: cksum word '" + digits + "' exceeds 64 bits");
        v = v * 10 + d;
    }
    return v;
}

/* each block's "cksum" as exact words (nullopt: absent, null or empty) */
std::vector<std::optional<raidz::CksumWords>> exact_cksums(const std::string &path, size_t nblocks) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        throw std::runtime_error("zfs blocks: cannot open " + path);
    const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    RawParser p(text);
    const RawJson root = p.value();
    const RawJson *blocks = root.get("blocks");
    if (!blocks || blocks->kind != RawJson::Arr || blocks->items.size() != nblocks)
        throw std::runtime_error("zfs blocks: blocks list differs between the two scans");
    std::vector<std::optional<raidz::CksumWords>> out;
    for (const auto &b : blocks->items) {
        const RawJson *c = b.get("cksum");
        if (!c || c->kind == RawJson::Null || (c->kind == RawJson::Arr && c->items.empty())) {
            out.emplace_back(std::nullopt);
            continue;
        }
        if (c->kind != RawJson::Arr || c->items.size() != 4)
            throw std::runtime_error("zfs blocks: cksum must be a list of 4 words");
        raidz::CksumWords w{};
        for (size_t k = 0; k < 4; k++) {
            if (c->items[k].kind != RawJson::Num)
                throw std::runtime_error("zfs blocks: cksum word is not a number");
            w[k] = exact_u64(c->items[k].text);
        }
        out.emplace_back(w);
    }
    return out;
}

std::string json_int_text(const Json &j) {
    if (j.type() == Json::Type::Int)
        return std::to_string(j.as_int());
    if (j.type() == Json::Type::String)
        return j.as_string();
    return j.dump();
}

/* the zfs_blkptr_cksum counters, each key created on first use */
struct CksumCounts {
    bool created = false;
    uint64_t blocks_with_cksum = 0, rebuilt_blocks = 0, verified = 0, mismatch = 0, unverified = 0,
             fallback_parity_check = 0;
    std::vector<std::pair<std::string, uint64_t>> matched; /* insertion order */

    void count(const std::optional<std::string> &detail, const raidz::BlkptrVerifier *verify) {
        created = true;
        if (verify)
            blocks_with_cksum++;
        if (!detail)
            return;
        rebuilt_blocks++;
        if (detail->find("block checksum verified") != std::string::npos) {
            verified++;
            const std::string alg = verify && verify->matched ? *verify->matched : "?";
            bool found = false;
            for (auto &m : matched)
                if (m.first == alg) {
                    m.second++;
                    found = true;
                }
            if (!found)
                matched.emplace_back(alg, 1);
        } else if (detail->find("matches no reconstruction") != std::string::npos) {
            mismatch++;
        } else {
            unverified++;
            if (detail->find("block checksum not computable") != std::string::npos ||
                detail->find("block checksum algorithm unknown") != std::string::npos)
                fallback_parity_check++;
        }
    }

    Json json() const {
        Json j = Json::object();
        j["blocks_with_cksum"] = Json(blocks_with_cksum);
        j["rebuilt_blocks"] = Json(rebuilt_blocks);
        j["verified"] = Json(verified);
        j["mismatch"] = Json(mismatch);
        j["unverified"] = Json(unverified);
        j["fallback_parity_check"] = Json(fallback_parity_check);
        Json m = Json::object();
        for (const auto &kv : matched)
            m[kv.first] = Json(kv.second);
        j["matched_algorithms"] = m;
        return j;
    }
};

} // namespace

std::vector<std::optional<raidz::CksumWords>> zfs_listing_cksums(const std::string &path, size_t nblocks) {
    return exact_cksums(path, nblocks);
}

bool listing_block_unencrypted(const Json &blk) {
    return blk.has("encrypted") && blk.at("encrypted").type() == Json::Type::Bool && !blk.at("encrypted").as_bool();
}

void EofKnownTally::add(const std::string &blkid, const raidz::KnownOutcome &oc) {
    if (oc.n_unreadable == 0)
        return; /* no plain-read gap in the block, or every known sector reads: nothing to do */
    blocks_known_unreadable++;
    known_sectors_unreadable += oc.n_unreadable;
    if (!oc.attempted)
        return; /* the known zeros close no gap */
    blocks_attempted++;
    if (oc.served) {
        blocks_served++;
        if (oc.unverified)
            blocks_served_unverified++;
    } else
        not_served.emplace_back(blkid, oc.why);
}

Json EofKnownTally::json() const {
    Json j = Json::object();
    j["rule"] = Json("known zeros past EOF: in an uncompressed block (lsize == psize) every 512-byte data sector wholly at or "
                     "past file_size (the zdb listing's object size) is a known zero; a block re-read with them is "
                     "served if it has no gap and its block checksum verifies, or, with gaps left (so the checksum "
                     "cannot decide), if nothing was rejected, every readable known sector is zero and the listing "
                     "says the block is unencrypted; else the plain read's result stays");
    j["blocks_not_uncompressed"] = Json(blocks_not_uncompressed);
    j["blocks_known_unreadable"] = Json(blocks_known_unreadable);
    j["known_sectors_unreadable"] = Json(known_sectors_unreadable);
    j["blocks_attempted"] = Json(blocks_attempted);
    j["blocks_served"] = Json(blocks_served);
    j["blocks_served_unverified"] = Json(blocks_served_unverified);
    Json ns = Json::array();
    for (const auto &n : not_served) {
        Json e = Json::object();
        e["block"] = Json(n.first);
        e["why"] = Json(n.second);
        ns.push_back(e);
    }
    j["not_served"] = ns;
    return j;
}

/* The RAID-Z children of a --zfs-blocks listing: devidx -> member window at the largest GPT
 * partition + 4 MiB (the allocatable space).
 * Shared with the dRAID backend (declared in raidz.hpp's additive section). */
raidz::Children zfs_children_from_blocks(const Json &zb, const std::vector<std::shared_ptr<MemberSource>> &members,
                                         const std::vector<std::string> &images) {
    raidz::Children children;
    for (const auto &c : zb.at("children").items()) {
        const size_t ii = size_t(c.at("image_index").as_int());
        if (ii >= members.size())
            throw std::runtime_error("zfs blocks: image_index " + std::to_string(ii) + " has no --images entry");
        const uint64_t part_off = gpt_largest_partition(images[ii]).first;
        const uint64_t base = part_off + VDEV_LABEL_START_SIZE;
        const uint64_t sz = members[ii]->size() > base ? members[ii]->size() - base : 0;
        children[int(c.at("devidx").as_int())] = std::make_shared<OffsetSource>(members[ii], base, sz);
    }
    return children;
}

/* ---- ZFS mirror top-level vdev, file mode (--zfs-blocks) ----------------------------------
 *
 * A mirror listing is read here, not through the RAID-Z row map, which would refuse it
 * "Invalid nparity: 0" (a mirror label has no nparity; the zdb listing carries 0 and
 * vdev_type "mirror").
 *
 * A mirror has no column map: every child holds the whole block at the DVA offset
 * (vdev_mirror_map_init). Per L0 block of the listing (DVA[0] only, as zdb's L0 line, compress
 * off: the file bytes are the psize bytes):
 *   read_block          copies child by child in devidx order; a copy that reads whole is served
 *                       if its fletcher-4 matches the listed cksum (or unverified when the
 *                       algorithm was not calibrated); a copy that reads whole and mismatches is
 *                       known wrong.
 *   read_block_tolerant when no copy served: only copies whose READ failed are candidates; each
 *                       1 << ashift sector from the first candidate that reads it, a sector no
 *                       candidate reads whole re-tried in 512-byte pieces; every byte covered ->
 *                       the pieced block is checked against the cksum (refused on a mismatch);
 *                       else the readable pieces are served and the others are failures.
 * The checksum algorithm is calibrated: fletcher-4 on blocks that
 * read literally off some child (up to 8 of 64 tried), else on blocks pieced from readable
 * sectors; any mismatch -> every block unverified.
 */
namespace raidz {

bool mirror_read_exact(const SourcePtr &fh, uint64_t off, uint64_t n, std::vector<uint8_t> &out, std::string &err,
                       bool &short_read) {
    short_read = false;
    PartialRead pr = fh->read_partial(off, size_t(n));
    if (!pr.failures.empty()) {
        err = pr.failures.front().reason;
        return false;
    }
    if (pr.data.size() < n) {
        short_read = true;
        err = "short read " + std::to_string(pr.data.size()) + " < " + std::to_string(n);
        out = std::move(pr.data);
        return false;
    }
    out = std::move(pr.data);
    return true;
}

std::string hex_lower(uint64_t v) {
    char b[32];
    std::snprintf(b, sizeof b, "%llx", static_cast<unsigned long long>(v));
    return b;
}

/* mirror_read_block: one DVA (dva index 0) */
MirrorRead mirror_read_block(uint64_t dva_off, uint64_t psize, int ashift, int nchildren,
                             const raidz::Children &children, const std::optional<raidz::CksumWords> &ck) {
    MirrorRead out;
    const uint64_t sector = uint64_t(1) << ashift;
    const uint64_t size = (psize + sector - 1) / sector * sector;
    bool readable_seen = false;
    for (int child = 0; child < nchildren; child++) {
        auto it = children.find(child);
        if (it == children.end() || !it->second)
            continue; /* missing: a later copy serves, if any */
        const std::string at = "dva0 child " + std::to_string(child) + " (0x" + hex_lower(dva_off) + ")";
        std::vector<uint8_t> raw;
        std::string err;
        bool sh = false;
        if (!mirror_read_exact(it->second, dva_off, size, raw, err, sh)) {
            if (!sh || raw.size() < psize) {
                out.rejected.push_back(sh ? at + ": short read " + std::to_string(raw.size()) + " < " + std::to_string(psize)
                                          : at + ": read failed: " + err);
                continue;
            }
        }
        raw.resize(size_t(psize));
        readable_seen = true;
        if (!ck || (psize % 4 == 0 && raidz::fletcher4(raw.data(), raw.size()) == *ck)) {
            out.has_data = true;
            out.data = std::move(raw);
            out.checksum_ok = ck ? std::optional<bool>(true) : std::nullopt;
            if (child != 0) /* not the first copy: the whole block came from another one */
                out.copy_ranges = {{0, psize}};
            return out;
        }
        out.rejected.push_back(at + ": fletcher4 does not match the blkptr");
    }
    if (readable_seen)
        out.checksum_ok = false;
    return out;
}

/* mirror_read_piece: bytes [off, off + n) from the first candidate that reads them (served: that child) */
bool mirror_read_piece(const raidz::Children &children, const std::vector<int> &cands, uint64_t dva_off, uint64_t off,
                       uint64_t n, std::vector<uint8_t> &got, std::vector<std::string> &errors, int &served) {
    for (int c : cands) {
        std::string err;
        bool sh = false;
        if (mirror_read_exact(children.at(c), dva_off + off, n, got, err, sh)) {
            served = c;
            return true;
        }
        errors.push_back("dva0 child " + std::to_string(c) + ": " + err);
    }
    return false;
}

std::string join_semi(const std::vector<std::string> &v) {
    std::string s;
    for (size_t k = 0; k < v.size(); k++)
        s += (k ? "; " : "") + v[k];
    return s;
}

/* mirror_read_block_tolerant: one DVA, sector pieces of 512 bytes */
MirrorRead mirror_read_block_tolerant(uint64_t dva_off, uint64_t psize, int ashift, int nchildren,
                                      const raidz::Children &children, const std::optional<raidz::CksumWords> &ck) {
    MirrorRead res = mirror_read_block(dva_off, psize, ashift, nchildren, children, ck);
    if (res.has_data)
        return res;
    /* only copies whose READ failed stay candidates */
    std::set<std::string> refused;
    for (const auto &r : res.rejected)
        if (r.find("read failed") == std::string::npos)
            refused.insert(r.substr(0, r.find(" (")));
    std::vector<int> cands;
    for (int child = 0; child < nchildren; child++) {
        auto it = children.find(child);
        if (it == children.end() || !it->second)
            continue;
        if (refused.count("dva0 child " + std::to_string(child)))
            continue;
        cands.push_back(child);
    }
    if (cands.empty())
        return res;
    const uint64_t sector = uint64_t(1) << ashift;
    const uint64_t size = (psize + sector - 1) / sector * sector;
    const uint64_t min_sector = raidz::SUBSECTOR_PROBE; /* MIN_READ_SECTOR = 512 */
    const bool refine = 0 < min_sector && min_sector < sector && sector % min_sector == 0;
    std::vector<uint8_t> buf(size_t(size), 0);
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> holes;
    auto hole = [&](uint64_t po, uint64_t pn, const std::string &why) {
        if (!holes.empty() && std::get<0>(holes.back()) + std::get<1>(holes.back()) == po)
            std::get<1>(holes.back()) += pn;
        else
            holes.emplace_back(po, pn, why);
    };
    /* pieces served by a copy other than the first one (child 0), adjacent ones coalesced */
    std::vector<std::pair<uint64_t, uint64_t>> served;
    auto took = [&](uint64_t po, uint64_t pn, int child) {
        if (child == 0)
            return;
        if (!served.empty() && served.back().first + served.back().second == po)
            served.back().second += pn;
        else
            served.emplace_back(po, pn);
    };
    for (uint64_t off = 0; off < size; off += sector) {
        const uint64_t n = std::min(sector, size - off);
        std::vector<std::string> errors;
        std::vector<uint8_t> got;
        int from = -1;
        if (mirror_read_piece(children, cands, dva_off, off, n, got, errors, from)) {
            std::copy(got.begin(), got.end(), buf.begin() + long(off));
            took(off, n, from);
            continue;
        }
        if (!refine) {
            hole(off, n, "no copy readable: " + join_semi(errors));
            continue;
        }
        for (uint64_t po = off; po < off + n; po += min_sector) {
            const uint64_t pn = std::min(min_sector, off + n - po);
            std::vector<std::string> perr;
            std::vector<uint8_t> pg;
            if (mirror_read_piece(children, cands, dva_off, po, pn, pg, perr, from)) {
                std::copy(pg.begin(), pg.end(), buf.begin() + long(po));
                took(po, pn, from);
            } else
                hole(po, pn, "no copy readable (" + std::to_string(min_sector) + "-byte pieces): " + join_semi(perr));
        }
    }
    MirrorRead out;
    out.rejected = res.rejected;
    out.pieced = true;
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> clipped;
    for (const auto &h : holes)
        if (std::get<0>(h) < psize)
            clipped.emplace_back(std::get<0>(h), std::min(std::get<1>(h), psize - std::get<0>(h)), std::get<2>(h));
    std::vector<std::pair<uint64_t, uint64_t>> served_clipped;
    for (const auto &s : served)
        if (s.first < psize)
            served_clipped.emplace_back(s.first, std::min(s.second, psize - s.first));
    buf.resize(size_t(psize));
    if (!clipped.empty()) {
        out.has_data = true;
        out.data = std::move(buf);
        out.checksum_ok = std::nullopt;
        out.failures = std::move(clipped);
        out.copy_ranges = std::move(served_clipped);
        return out;
    }
    if (!ck || (psize % 4 == 0 && raidz::fletcher4(buf.data(), buf.size()) == *ck)) {
        out.has_data = true;
        out.data = std::move(buf);
        out.checksum_ok = ck ? std::optional<bool>(true) : std::nullopt;
        out.copy_ranges = std::move(served_clipped);
        return out;
    }
    out.rejected.push_back("sector-pieced block from the readable copies: fletcher4 does not match the blkptr");
    out.checksum_ok = false;
    out.pieced = false;
    return out;
}

} // namespace raidz

FileResult zfs_mirror_read_file(const Request &req, const Json &zb) {
    const int ashift = int(zb.at("ashift").as_int());
    const int nch = int(zb.at("ndisks").as_int());
    auto members = open_members(req.images, req.mapfiles);
    const raidz::Children children = zfs_children_from_blocks(zb, members, req.images);
    FileResult r;
    r.reader_module = "tsk/raid/raidz.cpp (zfs_mirror_read_file)";
    const uint64_t total = apply_window(r, json_u64(zb.at("file_size"), "file_size"), req.read_window,
                                        "object size from zdb over the same ddrescued images");
    r.pr.data.assign(size_t(total), 0);
    const auto &blocks = zb.at("blocks").items();
    const auto cksums = exact_cksums(req.zfs_blocks, blocks.size());
    uint64_t n_recovered_ranges = 0, recovered_bytes = 0;

    /* checksum calibration (at most 8 samples in 64 tries), tolerant read available */
    uint64_t matched = 0, tried = 0, literal = 0, pieced = 0, pieced_match = 0;
    for (size_t bi = 0; bi < blocks.size(); bi++) {
        const Json &blk = blocks[bi];
        if (json_u64(blk.at("file_off"), "file_off") >= total || literal >= 8 || tried >= 64)
            break;
        if (!cksums[bi])
            continue;
        tried++;
        const uint64_t psize = json_u64(blk.at("psize"), "psize");
        const uint64_t sector = uint64_t(1) << ashift;
        const uint64_t size = (psize + sector - 1) / sector * sector;
        const uint64_t dva = json_u64(blk.at("dva_offset"), "dva_offset");
        for (const auto &c : children) {
            if (!c.second)
                continue;
            std::vector<uint8_t> raw;
            std::string err;
            bool sh = false;
            if (!raidz::mirror_read_exact(c.second, dva, size, raw, err, sh) && (!sh || raw.size() < psize))
                continue;
            if (raw.size() < psize)
                continue;
            literal++;
            matched += uint64_t(psize % 4 == 0 && raidz::fletcher4(raw.data(), size_t(psize)) == *cksums[bi]);
            break;
        }
    }
    if (literal == 0) {
        for (size_t bi = 0; bi < blocks.size(); bi++) {
            const Json &blk = blocks[bi];
            if (json_u64(blk.at("file_off"), "file_off") >= total || pieced >= 8)
                break;
            if (!cksums[bi])
                continue;
            const uint64_t psize = json_u64(blk.at("psize"), "psize");
            raidz::MirrorRead t = raidz::mirror_read_block_tolerant(json_u64(blk.at("dva_offset"), "dva_offset"), psize, ashift, nch,
                                                      children, std::nullopt);
            if (!t.has_data || !t.failures.empty())
                continue;
            pieced++;
            pieced_match += uint64_t(psize % 4 == 0 && raidz::fletcher4(t.data.data(), size_t(psize)) == *cksums[bi]);
        }
    }
    const bool fl4 = (literal > 0 && matched == literal) || (literal == 0 && pieced > 0 && pieced_match == pieced);
    {
        Json cal = Json::object();
        cal["blocks_tried"] = Json(tried);
        cal["literal_blocks"] = Json(literal);
        cal["fletcher4_matches"] = Json(matched);
        cal["pieced_blocks"] = Json(pieced);
        cal["pieced_fletcher4_matches"] = Json(pieced_match);
        cal["verdict"] = Json(fl4 ? "fletcher4"
                              : literal ? "unverified: fletcher4 does not match every literal block"
                              : pieced  ? "unverified: fletcher4 does not match every pieced block"
                                        : "unverified: no literal or pieced block to calibrate on");
        r.stats["zfs_cksum_calibration"] = cal;
    }
    r.stats["mirror_read"] = Json("read_block_tolerant (per-sector survivors)");
    uint64_t c_ver = 0, c_unv = 0, c_ref = 0, c_part = 0;
    for (size_t bi = 0; bi < blocks.size(); bi++) {
        const Json &blk = blocks[bi];
        const uint64_t fo = json_u64(blk.at("file_off"), "file_off");
        if (fo >= total)
            break;
        const uint64_t psize = json_u64(blk.at("psize"), "psize");
        const uint64_t n = std::min(psize, total - fo);
        std::optional<raidz::CksumWords> ck;
        if (fl4 && cksums[bi])
            ck = *cksums[bi];
        raidz::MirrorRead res = raidz::mirror_read_block_tolerant(json_u64(blk.at("dva_offset"), "dva_offset"), psize, ashift, nch,
                                                    children, ck);
        const std::string blkid = json_int_text(blk.at("blkid"));
        if (res.has_data)
            std::copy(res.data.begin(), res.data.begin() + long(std::min<uint64_t>(n, res.data.size())),
                      r.pr.data.begin() + long(fo));
        for (const auto &f : res.failures) {
            const uint64_t s = std::get<0>(f), e = std::min<uint64_t>(std::get<0>(f) + std::get<1>(f), n);
            if (e > s)
                r.pr.failures.push_back(Gap{fo + s, e - s, "block " + blkid + ": " + std::get<2>(f)});
        }
        if (!res.has_data && res.failures.empty()) {
            std::string why = raidz::join_semi(res.rejected);
            if (why.size() > 300)
                why.resize(300);
            r.pr.failures.push_back(Gap{fo, n, "block " + blkid + ": no copy served: " + why});
        }
        if (!res.failures.empty())
            c_part++;
        /* the bytes a copy other than child 0 served (child 0 missing, unreadable there, or refused by
         * its checksum), also around the holes of a partial pieced block; first-copy bytes get no tag */
        for (const auto &cr : res.copy_ranges) {
            if (!res.has_data)
                break;
            const uint64_t s = cr.first, e = std::min<uint64_t>(cr.first + cr.second, n);
            if (e <= s)
                continue;
            n_recovered_ranges++;
            recovered_bytes += e - s;
            r.pr.recovered.push_back(Rebuilt{fo + s, e - s,
                                             res.checksum_ok && *res.checksum_ok ? Verdict::BlockChecksumVerified
                                                                                 : Verdict::UnverifiedCopy,
                                             res.pieced ? "mirror: pieced per sector from the readable copies"
                                                        : "mirror: served by a later copy"});
        }
        if (!res.has_data)
            c_ref++;
        else if (res.checksum_ok && *res.checksum_ok)
            c_ver++;
        else
            c_unv++;
    }
    Json ckj = Json::object();
    ckj["verified"] = Json(c_ver);
    ckj["unverified"] = Json(c_unv);
    ckj["refused"] = Json(c_ref);
    ckj["partial"] = Json(c_part);
    r.stats["mirror_cksum"] = ckj;
    r.stats["n_recovered_ranges"] = Json(n_recovered_ranges);
    r.stats["recovered_bytes"] = Json(recovered_bytes);
    mix::write_not_run(r.stats); /* member set: the children come from the block listing, not the labels */
    return r;
}

FileResult zfs_read_file(const Request &req) {
    if (req.opts.count("walk")) /* additive: the evidence-only file-tree walk, zfs_walk.cpp */
        return zfs_walk_read_file(req);
    if (req.zfs_blocks.empty())
        throw Refusal("arguments", "zfs file mode needs --zfs-blocks (the zdb block listing)");
    if (req.images.size() != req.mapfiles.size())
        throw Refusal("arguments", "--images and --mapfiles must pair up (use '-' for no mapfile)");
    const Json zb = Json::parse_file(req.zfs_blocks);
    /* a mirror top-level vdev (zdb listing vdev_type "mirror", nparity 0) has no RAID-Z row map */
    if (zb.has("vdev_type") && zb.at("vdev_type").type() == Json::Type::String && zb.at("vdev_type").as_string() == "mirror")
        return zfs_mirror_read_file(req, zb);
    const int ashift = int(zb.at("ashift").as_int());
    const int dcols = int(zb.at("ndisks").as_int());
    const int nparity = int(zb.at("nparity").as_int());
    auto members = open_members(req.images, req.mapfiles);
    const raidz::Children children = zfs_children_from_blocks(zb, members, req.images);

    FileResult r;
    r.reader_module = "tsk/raid/raidz.cpp";
    const uint64_t total = apply_window(r, json_u64(zb.at("file_size"), "file_size"), req.read_window,
                                        "object size from zdb over the same ddrescued images");
    r.pr.data.assign(total, 0);
    const auto &blocks = zb.at("blocks").items();
    const auto cksums = exact_cksums(req.zfs_blocks, blocks.size());

    uint64_t n_recovered_ranges = 0, recovered_bytes = 0;
    r.stats["recovered_bytes_semantics"] = Json("rebuilt-and-served bytes only (read_row_tolerant rebuilt_out)");

    /* checksum calibration (at most 8 samples in 64 tries) */
    std::vector<std::pair<std::vector<uint8_t>, raidz::CksumWords>> samples;
    uint64_t tried = 0;
    for (size_t bi = 0; bi < blocks.size(); bi++) {
        const Json &blk = blocks[bi];
        if (json_u64(blk.at("file_off"), "file_off") >= total || samples.size() >= 8 || tried >= 64)
            break;
        if (!cksums[bi])
            continue;
        tried++;
        const auto rmap = raidz::compute_row_map(json_u64(blk.at("dva_offset"), "dva_offset"),
                                                 json_u64(blk.at("psize"), "psize"), ashift, dcols, nparity);
        try {
            samples.emplace_back(raidz::read_row_literal(rmap, children), *cksums[bi]);
        } catch (const raidz::RAIDZError &) {
        } catch (const raidz::ReadError &) {
        }
    }
    const std::vector<std::string> algorithms = raidz::calibrate_checksum_algorithms(samples);
    {
        Json cal = Json::object();
        cal["blocks_tried"] = Json(tried);
        cal["literal_blocks"] = Json(uint64_t(samples.size()));
        Json algs = Json::array();
        for (const auto &a : algorithms)
            algs.push_back(Json(a));
        cal["algorithms"] = algs;
        cal["verdict"] = Json(!algorithms.empty() ? "calibrated"
                              : !samples.empty()
                                  ? "unverified: checksum algorithm unknown (no literal block matched a supported algorithm)"
                                  : "unverified: no literal block to calibrate on");
        r.stats["zfs_cksum_calibration"] = cal;
    }

    CksumCounts counts;
    /* known zeros past EOF: --eof-known (opts["eof_known"]); without it nothing below differs from
     * the plain read */
    const bool eof_known = req.opts.count("eof_known") > 0;
    const uint64_t eof_size = json_u64(zb.at("file_size"), "file_size");
    EofKnownTally eof_tally;
    /* the rebuilt-label sources / self_checks for this reader (the CLI writes them to
     * RL_LABELS_OUT): computed from the same per-call results the labels come from */
    uint64_t rl_calls = 0, rl_split = 0;
    bool rl_served_eq = true, rl_single_eq = true, rl_any = false;
    Json rl_mismatches = Json::array();
    /* every detail of a call, in first-appearance order:
     * also the detail of a call that serves no rebuilt range (e.g. a checksum mismatch whose
     * rebuilt sectors are withheld), which the recovered list alone cannot carry */
    std::vector<std::string> rl_details;
    for (size_t bi = 0; bi < blocks.size(); bi++) {
        const Json &blk = blocks[bi];
        const uint64_t fo = json_u64(blk.at("file_off"), "file_off");
        if (fo >= total)
            break;
        const auto rmap = raidz::compute_row_map(json_u64(blk.at("dva_offset"), "dva_offset"),
                                                 json_u64(blk.at("psize"), "psize"), ashift, dcols, nparity);
        std::unique_ptr<raidz::BlkptrVerifier> verify;
        if (cksums[bi])
            verify = raidz::make_blkptr_verifier(*cksums[bi], algorithms);
        std::vector<std::pair<uint64_t, uint64_t>> served;
        raidz::RowResult res;
        if (eof_known) {
            /* the known zero sectors past EOF of an uncompressed block (lsize == psize),
             * from the listing's file_size; verified by this block's own checksum (as calibrated) */
            const uint64_t psize = json_u64(blk.at("psize"), "psize");
            raidz::KnownSectors known;
            bool not_uncompressed = false;
            if (fo + psize > eof_size) {
                if (blk.has("lsize") && json_u64(blk.at("lsize"), "lsize") == psize)
                    known = raidz::eof_known_sectors(rmap, fo, psize, eof_size);
                else
                    not_uncompressed = true;
            }
            /* no algorithm calibrated -> the known-zero decision is make_known_zero_verifier
             * (a match under any supported algorithm serves, no match cannot decide);
             * calibrated -> `verify` */
            std::unique_ptr<raidz::KnownZeroVerifier> kz;
            if (cksums[bi] && algorithms.empty())
                kz = raidz::make_known_zero_verifier(*cksums[bi]);
            raidz::KnownOutcome oc;
            res = raidz::read_row_tolerant_known(rmap, children, uint64_t(1) << ashift, verify.get(), &served, 512,
                                                 known, verify.get(), &oc, kz.get(), listing_block_unencrypted(blk));
            if (not_uncompressed && !res.failures.empty())
                eof_tally.blocks_not_uncompressed++;
            eof_tally.add(json_int_text(blk.at("blkid")), oc);
        } else {
            res = raidz::read_row_tolerant(rmap, children, uint64_t(1) << ashift, verify.get(), &served);
        }
        const uint64_t n = std::min<uint64_t>(res.data.size(), total - fo);
        counts.count(res.detail, verify.get());
        rl_calls++;
        if (n == 0 || !res.detail) {
            if (!served.empty() && n > 0) {
                Json mm = Json::array();
                mm.push_back(Json("rebuilt_out without detail"));
                mm.push_back(Json(fo));
                rl_mismatches.push_back(mm);
            }
        } else {
            rl_any = true;
            if (std::find(rl_details.begin(), rl_details.end(), *res.detail) == rl_details.end())
                rl_details.push_back(*res.detail);
            if (res.detail->find("block checksum verified") == std::string::npos) {
                rl_split++;
                std::vector<std::pair<uint64_t, uint64_t>> per;
                std::set<size_t> single;
                for (const auto &sp : res.served) {
                    per.emplace_back(sp.off, sp.len);
                    if (!sp.cross_checked)
                        single.insert(sp.entry);
                }
                auto mergep = [](std::vector<std::pair<uint64_t, uint64_t>> v) {
                    std::sort(v.begin(), v.end());
                    std::vector<std::pair<uint64_t, uint64_t>> o;
                    for (const auto &x : v) {
                        if (!o.empty() && o.back().first + o.back().second == x.first)
                            o.back().second += x.second;
                        else
                            o.push_back(x);
                    }
                    return o;
                };
                if (mergep(per) != mergep(served)) {
                    rl_served_eq = false;
                    Json mm = Json::array();
                    mm.push_back(Json("served"));
                    mm.push_back(Json(fo));
                    mm.push_back(Json(uint64_t(per.size())));
                    mm.push_back(Json(uint64_t(served.size())));
                    rl_mismatches.push_back(mm);
                }
                uint64_t want = 0;
                const std::string key = "unverified: ";
                const size_t at = res.detail->find(key);
                if (at != std::string::npos &&
                    res.detail->find(" rebuilt sector positions had a single reconstruction", at) != std::string::npos)
                    want = std::stoull(res.detail->substr(at + key.size()));
                if (res.detail->find("have disagreeing parity rebuilds") == std::string::npos && single.size() != want) {
                    rl_single_eq = false;
                    Json mm = Json::array();
                    mm.push_back(Json("single"));
                    mm.push_back(Json(fo));
                    mm.push_back(Json(uint64_t(single.size())));
                    mm.push_back(Json(want));
                    rl_mismatches.push_back(mm);
                }
            }
        }
        for (const auto &s : served) {
            const uint64_t s_ = s.first, e_ = std::min<uint64_t>(s.first + s.second, n);
            if (e_ > s_) {
                n_recovered_ranges++;
                recovered_bytes += e_ - s_;
            }
        }
        std::copy(res.data.begin(), res.data.begin() + long(n), r.pr.data.begin() + long(fo));
        const std::string blkid = json_int_text(blk.at("blkid"));
        for (const auto &f : res.failures) {
            const uint64_t s = f.off, e = std::min<uint64_t>(f.off + f.len, n);
            if (e > s)
                r.pr.failures.push_back(Gap{fo + s, e - s, "block " + blkid + ": " + f.reason});
        }
        /* the reader's own verdict per rebuilt range (rebuilt_labels) */
        for (const auto &l : raidz::rebuilt_labels(res, served)) {
            const uint64_t s = l.off, e = std::min<uint64_t>(l.off + l.len, n);
            if (e > s)
                r.pr.recovered.push_back(Rebuilt{fo + s, e - s, l.verdict, *res.detail});
        }
    }
    if (counts.created)
        r.stats["zfs_blkptr_cksum"] = counts.json();
    if (eof_known)
        r.stats["zfs_eof_known"] = eof_tally.json();
    r.stats["n_recovered_ranges"] = Json(n_recovered_ranges);
    r.stats["recovered_bytes"] = Json(recovered_bytes);
    Json src = Json::array();
    if (rl_any)
        src.push_back(Json("read_row_tolerant rebuilt_out: the reader's served-rebuilt ranges per block"));
    r.stats["_rl_sources"] = src;
    Json dl = Json::array();
    for (const auto &d : rl_details)
        dl.push_back(Json(d));
    r.stats["_rl_details"] = dl;
    Json chk = Json::object();
    chk["read_row_tolerant_calls"] = Json(rl_calls);
    chk["per_position_split_calls"] = Json(rl_split);
    chk["served_equals_rebuilt_out"] = Json(rl_served_eq);
    chk["single_count_equals_detail"] = Json(rl_single_eq);
    chk["mismatches"] = rl_mismatches;
    r.stats["_rl_self_checks"] = chk;
    mix::write_not_run(r.stats); /* member set: the children come from the block listing, not the labels */
    return r;
}

} // namespace tsk_raid

/*
 * raidz.cpp, part 3: whole-disk mode (zfs_open_volume).
 *
 * What whole-disk mode does:
 *   - member discovery (find_zfs_partition / tolerant_partition / the label roles): the largest
 *     GPT partition (a member with an unreadable GPT borrows a peer's), vdev labels L0..L3 tried
 *     in order (the first config nvlist that decodes wins), devidx = the index in
 *     vdev_tree.children whose guid equals the label's own guid (one unplaced member placed by
 *     elimination), geometry {ashift, nparity, dcols, type} from the first readable label, and
 *     the uberblock: every valid-magic slot of every ring of every placed member, highest txg,
 *     first seen on a tie;
 *   - the only vdev-level READ: RaidzStream.read_partial over the held members, row i at the DVA
 *     offset an all-members walk dumped (`addresses`, oracle-assisted). Row 0 is never found by
 *     a search for known content: that would be an oracle step.
 * NOT implemented (refused, not faked): file-tree walks (MOS, dnodes, ZAP, LZ4 / ZLE
 * decompression, ditto-copy union, L1-prefix recovery). Those produce files, not a volume; they
 * are a ZPL reader, which TSK's own ZFS code is, but tsk_raidread's volume mode is not.
 *
 * The volume: RaidzStream with fixed row_size rows. --opt keys:
 *   addresses=<vdev_addresses.json>  row i at blocks[i][1] (dva offset), row_size = datablksz,
 *                                    size = n_rows * row_size, every block must be an uncompressed
 *                                    full row (any other block is refused); oracle-assisted,
 *                                    and the meta says so.
 *   row_size=<bytes>                 without addresses: rows packed from DVA 0 at
 *                                    compute_row_asize() strides (RaidzStream's own assumption);
 *                                    default 131072.
 *   size=<bytes>                     the stream size; default: the rows that fit the smallest
 *                                    member's allocatable area (size_inferred = true).
 *   stream=958286c|03def6b           the RaidzStream.read_partial variant: 958286c (a row
 *                                    needing a rebuild goes through read_row_tolerant) or
 *                                    03def6b (read_row, else the column-granular
 *                                    read_row_partial fallback). Default 958286c.
 *
 * Member set (mix_identity.cpp): the members are grouped by zfs:<pool_guid>/<top_guid>; more than one
 * configuration without --opt configuration=<id> is refused; every member is checked against the
 * newest-txg anchor (pool_guid, top_guid, and its guid = the anchor's children[slot].guid; a
 * missing field is a mismatch) and excluded foreign_member(...) on a mismatch; a slot claimed
 * twice is refused, never overwritten; elimination fires only for exactly one member with NO
 * readable label and exactly one free slot, disclosed in placed_by_elimination, and every other
 * unlabeled member is excluded unlabeled_unplaced (without the check: refused). The geometry, the pool
 * name and pool_guid are the anchor's. (This replaces the earlier pool_guid safeguard, which
 * refused any member naming another pool than the first readable label.)
 */

namespace tsk_raid {

namespace {

namespace nv {

/* The on-disk XDR packed nvlist. */
struct Value;
using List = std::vector<std::pair<std::string, Value>>; /* insertion order; one entry per key */
struct Value {
    enum Kind { Bool, UInt, Int, Str, Bytes, StrArr, IntArr, ListV, ListArr } kind = Bool;
    uint64_t u = 0;
    int64_t i = 0;
    bool b = false;
    std::string s;
    std::vector<uint8_t> bytes;
    std::vector<std::string> sa;
    std::vector<int64_t> ia;
    std::shared_ptr<List> list;
    std::vector<std::shared_ptr<List>> lists;
};

class Error : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

struct Cursor {
    const std::vector<uint8_t> &buf;
    size_t pos;
    const uint8_t *take(size_t n) {
        if (pos + n > buf.size())
            throw Error("Unexpected end of nvlist data (wanted " + std::to_string(n) + " bytes at offset " +
                        std::to_string(pos) + ")");
        const uint8_t *p = buf.data() + pos;
        pos += n;
        return p;
    }
    uint32_t u32() {
        const uint8_t *p = take(4);
        return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
    }
    int32_t i32() { return int32_t(u32()); }
    uint64_t u64() {
        const uint64_t hi = u32();
        return hi << 32 | u32();
    }
    int64_t i64() { return int64_t(u64()); }
    std::string xdr_string() {
        const uint32_t n = u32();
        const uint8_t *p = take(n);
        const uint32_t pad = ((n + 3) & ~3u) - n;
        if (pad)
            take(pad);
        return std::string(reinterpret_cast<const char *>(p), n);
    }
    std::vector<uint8_t> xdr_bytes() {
        const uint32_t n = u32();
        const uint8_t *p = take(n);
        const uint32_t pad = ((n + 3) & ~3u) - n;
        if (pad)
            take(pad);
        return std::vector<uint8_t>(p, p + n);
    }
};

std::shared_ptr<List> decode_list_body(Cursor &c, int depth);

Value decode_value(Cursor &c, uint32_t type, uint32_t nelem, int depth) {
    Value v;
    switch (type) {
    case 1: /* BOOLEAN */
        v.kind = Value::Bool;
        v.b = true;
        return v;
    case 21: /* BOOLEAN_VALUE */
        v.kind = Value::Bool;
        v.b = c.u32() != 0;
        return v;
    case 2: case 4: case 6: case 23: /* BYTE UINT16 UINT32 UINT8 */
        v.kind = Value::UInt;
        v.u = c.u32();
        return v;
    case 3: case 5: case 22: /* INT16 INT32 INT8 */
        v.kind = Value::Int;
        v.i = c.i32();
        return v;
    case 8: case 18: /* UINT64 HRTIME */
        v.kind = Value::UInt;
        v.u = c.u64();
        return v;
    case 7: /* INT64 */
        v.kind = Value::Int;
        v.i = c.i64();
        return v;
    case 9:
        v.kind = Value::Str;
        v.s = c.xdr_string();
        return v;
    case 10:
        v.kind = Value::Bytes;
        v.bytes = c.xdr_bytes();
        return v;
    case 17:
        v.kind = Value::StrArr;
        for (uint32_t k = 0; k < nelem; k++)
            v.sa.push_back(c.xdr_string());
        return v;
    case 25: case 26: case 11: case 12: case 13: case 14: case 24: { /* 4-byte element arrays */
        v.kind = Value::IntArr;
        const bool sgn = type == 25 || type == 11; /* signed: INT8_ARRAY / INT16_ARRAY only */
        for (uint32_t k = 0; k < nelem; k++)
            v.ia.push_back(sgn ? int64_t(c.i32()) : int64_t(c.u32()));
        return v;
    }
    case 15: case 16:
        v.kind = Value::IntArr;
        for (uint32_t k = 0; k < nelem; k++)
            v.ia.push_back(type == 15 ? c.i64() : int64_t(c.u64()));
        return v;
    case 19:
        v.kind = Value::ListV;
        v.list = decode_list_body(c, depth + 1);
        return v;
    case 20:
        v.kind = Value::ListArr;
        for (uint32_t k = 0; k < nelem; k++)
            v.lists.push_back(decode_list_body(c, depth + 1));
        return v;
    default:
        throw Error("Unsupported/unknown nvlist data type: " + std::to_string(type));
    }
}

std::shared_ptr<List> decode_list_body(Cursor &c, int depth) {
    if (depth > 64)
        throw Error("nvlist nested too deep"); /* a recursion guard */
    auto out = std::make_shared<List>();
    c.i32(); /* nvl_version */
    c.u32(); /* nvl_nvflag */
    while (true) {
        const uint32_t encoded_size = c.u32();
        if (encoded_size == 0) {
            c.u32();
            break;
        }
        const size_t pair_start = c.pos - 4;
        c.u32(); /* decoded size */
        std::string name = c.xdr_string();
        const uint32_t type = c.u32();
        const uint32_t nelem = c.u32();
        Value v = decode_value(c, type, nelem, depth);
        bool replaced = false;
        for (auto &kv : *out)
            if (kv.first == name) {
                kv.second = v; /* a repeated name: the later value wins, the key keeps its place */
                replaced = true;
            }
        if (!replaced)
            out->emplace_back(name, v);
        if (c.pos - pair_start != encoded_size)
            throw Error("nvpair '" + name + "' (type " + std::to_string(type) + "): decoded " +
                        std::to_string(c.pos - pair_start) + " bytes but encoded_size says " +
                        std::to_string(encoded_size));
    }
    return out;
}

std::shared_ptr<List> loads(const std::vector<uint8_t> &buf) {
    if (buf.size() < 4)
        throw Error("Buffer too short to contain an nvlist header");
    if (buf[0] != 1)
        throw Error("Unsupported nvlist encoding " + std::to_string(buf[0]) + " (only NV_ENCODE_XDR is implemented)");
    if (buf[1] > 1)
        throw Error("Unexpected nvlist endian byte: " + std::to_string(buf[1]));
    Cursor c{buf, 4};
    return decode_list_body(c, 0);
}

const Value *get(const List &l, const std::string &k) {
    for (const auto &kv : l)
        if (kv.first == k)
            return &kv.second;
    return nullptr;
}

/* config[k] as an int; a KeyError text otherwise */
uint64_t uint_of(const List &l, const std::string &k) {
    const Value *v = get(l, k);
    if (!v)
        throw std::runtime_error("KeyError: '" + k + "'");
    if (v->kind == Value::UInt)
        return v->u;
    if (v->kind == Value::Int)
        return uint64_t(v->i);
    if (v->kind == Value::Bool)
        return v->b ? 1 : 0;
    throw std::runtime_error("nvlist key '" + k + "' is not an integer");
}

} // namespace nv

/* a bytes object written as b'...' with \x escapes (for the GPT error text) */
std::string py_bytes_repr(const uint8_t *p, size_t n) {
    bool sq = false, dq = false;
    for (size_t i = 0; i < n; i++) {
        sq = sq || p[i] == '\'';
        dq = dq || p[i] == '"';
    }
    const char q = (sq && !dq) ? '"' : '\'';
    std::string s = "b";
    s += q;
    char buf[8];
    for (size_t i = 0; i < n; i++) {
        const uint8_t c = p[i];
        if (c == uint8_t(q) || c == '\\') {
            s += '\\';
            s += char(c);
        } else if (c == '\t') {
            s += "\\t";
        } else if (c == '\n') {
            s += "\\n";
        } else if (c == '\r') {
            s += "\\r";
        } else if (c < 0x20 || c >= 0x7f) {
            std::snprintf(buf, sizeof buf, "\\x%02x", c);
            s += buf;
        } else {
            s += char(c);
        }
    }
    s += q;
    return s;
}

/* Bytes of [off, off+n) of a raw (no-mapfile) source up to the first gap: a plain file read,
 * short at the end of the image. */
std::vector<uint8_t> raw_read(Source &s, uint64_t off, uint64_t n) {
    if (off >= s.size())
        return {};
    n = std::min<uint64_t>(n, s.size() - off);
    PartialRead pr = s.read_partial(off, size_t(n));
    uint64_t good = n;
    for (const auto &g : pr.failures)
        good = std::min(good, g.off - off);
    pr.data.resize(size_t(good));
    return std::move(pr.data);
}

struct GptEntry {
    uint64_t first_lba, last_lba;
    uint64_t offset() const { return first_lba * 512; }
    uint64_t size() const { return (last_lba - first_lba + 1) * 512; }
};

/* find_zfs_partition (raw image, read-only); throws "ValueError: ..." texts */
GptEntry find_zfs_partition(const std::string &path) {
    MemberSource raw(path);
    const auto hdr = raw_read(raw, 512, 512);
    if (hdr.size() < 8 || std::memcmp(hdr.data(), "EFI PART", 8) != 0)
        throw std::runtime_error("ValueError: Not a GPT header at LBA1 of " + path + " (got " +
                                 py_bytes_repr(hdr.data(), std::min<size_t>(8, hdr.size())) + ")");
    if (hdr.size() < 88)
        throw std::runtime_error("error: unpack_from requires a buffer of at least 88 bytes"); /* buffer too short */
    auto le = [&](const std::vector<uint8_t> &b, size_t o, int w) {
        uint64_t v = 0;
        for (int k = w - 1; k >= 0; k--)
            v = v << 8 | b[o + size_t(k)];
        return v;
    };
    const uint64_t entry_lba = le(hdr, 72, 8), count = le(hdr, 80, 4), esize = le(hdr, 84, 4);
    const auto ents = raw_read(raw, entry_lba * 512, count * esize);
    std::vector<GptEntry> entries;
    for (uint64_t i = 0; i < count; i++) {
        if ((i + 1) * esize > ents.size() || esize < 48)
            break; /* entry past the array's end -- never on a real GPT */
        const size_t o = size_t(i * esize);
        bool zero = true;
        for (size_t k = 0; k < 16; k++)
            zero = zero && ents[o + k] == 0;
        if (zero)
            continue;
        entries.push_back(GptEntry{le(ents, o + 32, 8), le(ents, o + 40, 8)});
    }
    if (entries.empty())
        throw std::runtime_error("ValueError: No GPT partitions found on " + path);
    GptEntry best = entries[0];
    for (const auto &e : entries)
        if (e.size() > best.size())
            best = e;
    return best;
}

/* ---- partition fallback: the partition when NO member's primary GPT reads ----
 *
 * Without the fallback the reader refused ("no member of ... has a readable GPT") although the backup GPT and the vdev
 * labels may be intact (corpus cases zfs_gpt__within_copy: primary GPT zeroed on every member; zfs_gpt__past: both
 * GPT copies zeroed, every label intact). Two fallbacks, tried only then, each accepted only when a checksum
 * verifies it:
 *   1. the member's own backup GPT at the last LBA: MyLBA == the last LBA, header CRC32 (HeaderSize bytes,
 *      CRC field zeroed) and entry-array CRC32 both verify; the largest partition, as find_zfs_partition;
 *   2. a vdev-label probe: ZIO_CHECKSUM_LABEL (SHA-256, embedded zio_eck_t, verifier = the config region's own
 *      byte offset inside the vdev) binds a verified L0 / L1 to the partition start, and the adjacent verified
 *      L2 + L3 pair to the 256 KiB-aligned vdev size (one end region alone fits two sizes); both ends must verify. Starts: LBA 2048 first, then every 512-byte
 *      offset of the first 16 MiB; sizes from the image end down 64 MiB in 256 KiB steps.
 * The texts are fixed. Nothing here runs unless every member's primary GPT failed. */
constexpr uint64_t ZEC_MAGIC = 0x0210DA7AB10C7A11ULL, ZEC_SIZE = 40, ZL_LABEL = 256 * 1024,
                   ZL_PHYS_OFF = 16 * 1024, ZL_PHYS_SIZE = 112 * 1024, ZL_STD_START = 2048 * 512,
                   ZL_START_SCAN = 16ULL << 20, ZL_END_SCAN = 64ULL << 20, GPT_MAX_ARRAY = 1 << 20;

uint64_t zf_le(const uint8_t *p, int w) {
    uint64_t v = 0;
    for (int k = w - 1; k >= 0; k--)
        v = v << 8 | p[k];
    return v;
}

uint32_t zf_crc32(const uint8_t *p, size_t n) { /* zlib.crc32 (IEEE 802.3, reflected) */
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

GptEntry read_backup_gpt(const std::string &path) {
    MemberSource raw(path);
    const uint64_t size = raw.size();
    if (size < 1024)
        throw std::runtime_error("ValueError: image of " + std::to_string(size) + " bytes holds no backup GPT");
    const uint64_t last_lba = size / 512 - 1;
    const auto hdr = raw_read(raw, last_lba * 512, 512);
    if (hdr.size() < 512 || std::memcmp(hdr.data(), "EFI PART", 8) != 0)
        throw std::runtime_error("ValueError: no backup GPT header at the last LBA " + std::to_string(last_lba) +
                                 " (got " + py_bytes_repr(hdr.data(), std::min<size_t>(8, hdr.size())) + ")");
    const uint64_t hsize = zf_le(hdr.data() + 12, 4), hcrc = zf_le(hdr.data() + 16, 4);
    if (hsize < 92 || hsize > 512)
        throw std::runtime_error("ValueError: backup GPT header size " + std::to_string(hsize) + " out of range");
    std::vector<uint8_t> h(hdr.begin(), hdr.begin() + long(hsize));
    std::memset(h.data() + 16, 0, 4);
    if (zf_crc32(h.data(), h.size()) != hcrc)
        throw std::runtime_error("ValueError: backup GPT header CRC32 mismatch");
    const uint64_t my_lba = zf_le(hdr.data() + 24, 8);
    if (my_lba != last_lba)
        throw std::runtime_error("ValueError: backup GPT header names MyLBA " + std::to_string(my_lba) +
                                 ", not the last LBA " + std::to_string(last_lba));
    const uint64_t entry_lba = zf_le(hdr.data() + 72, 8), count = zf_le(hdr.data() + 80, 4),
                   esize = zf_le(hdr.data() + 84, 4), acrc = zf_le(hdr.data() + 88, 4);
    if (esize < 128 || count * esize > GPT_MAX_ARRAY || entry_lba >= last_lba)
        throw std::runtime_error("ValueError: backup GPT entry array out of range (lba " + std::to_string(entry_lba) +
                                 ", " + std::to_string(count) + " x " + std::to_string(esize) + ")");
    const auto ents = raw_read(raw, entry_lba * 512, count * esize);
    if (ents.size() != count * esize || zf_crc32(ents.data(), ents.size()) != acrc)
        throw std::runtime_error("ValueError: backup GPT partition-entry array CRC32 mismatch");
    std::vector<GptEntry> entries;
    for (uint64_t i = 0; i < count; i++) {
        const uint8_t *e = ents.data() + i * esize;
        bool zero = true;
        for (size_t k = 0; k < 16; k++)
            zero = zero && e[k] == 0;
        if (!zero)
            entries.push_back(GptEntry{zf_le(e + 32, 8), zf_le(e + 40, 8)});
    }
    if (entries.empty())
        throw std::runtime_error("ValueError: backup GPT names no partition");
    GptEntry best = entries[0];
    for (const auto &e : entries)
        if (e.size() > best.size())
            best = e;
    return best;
}

/* label_region_verifies: SHA-256 with zec_cksum := (vdev_offset, 0, 0, 0); stored = the digest's four
 * big-endian words, little-endian on disk (native only: a byte-swapped label is not accepted) */
bool label_region_verifies(std::vector<uint8_t> region, uint64_t vdev_offset) {
    if (region.size() != ZL_PHYS_SIZE || zf_le(region.data() + ZL_PHYS_SIZE - ZEC_SIZE, 8) != ZEC_MAGIC)
        return false;
    raidz::CksumWords stored;
    for (int k = 0; k < 4; k++)
        stored[size_t(k)] = zf_le(region.data() + ZL_PHYS_SIZE - 32 + 8 * k, 8);
    uint8_t *v = region.data() + ZL_PHYS_SIZE - 32;
    std::memset(v, 0, 32);
    for (int b = 0; b < 8; b++)
        v[b] = uint8_t(vdev_offset >> (8 * b));
    return raidz::sha256_words(region.data(), region.size()) == stored;
}

std::pair<GptEntry, std::string> probe_vdev_by_label(const std::string &path) {
    MemberSource raw(path);
    const uint64_t size = raw.size();
    auto magic_at = [](const std::vector<uint8_t> &buf, int64_t region_start) {
        const int64_t o = region_start + int64_t(ZL_PHYS_SIZE - ZEC_SIZE);
        return o >= 0 && uint64_t(o) + 8 <= buf.size() && zf_le(buf.data() + o, 8) == ZEC_MAGIC;
    };
    const auto head = raw_read(raw, 0, ZL_START_SCAN + 2 * ZL_LABEL);
    std::vector<uint64_t> starts{ZL_STD_START};
    for (uint64_t s = 0; s < ZL_START_SCAN; s += 512)
        if (s != ZL_STD_START)
            starts.push_back(s);
    bool found = false;
    uint64_t s = 0;
    int lab0 = 0;
    for (uint64_t c : starts) {
        for (int lab : {0, 1}) {
            const uint64_t v = uint64_t(lab) * ZL_LABEL + ZL_PHYS_OFF;
            if (magic_at(head, int64_t(c + v)) && label_region_verifies(raw_read(raw, c + v, ZL_PHYS_SIZE), v)) {
                found = true, s = c, lab0 = lab;
                break;
            }
        }
        if (found)
            break;
    }
    if (!found)
        throw std::runtime_error("ValueError: no L0/L1 vdev label verifies in the first " +
                                 std::to_string(ZL_START_SCAN >> 20) + " MiB");
    const uint64_t top = (size - s) - (size - s) % ZL_LABEL;
    const uint64_t lo = std::max<uint64_t>(4 * ZL_LABEL, top > ZL_END_SCAN ? top - ZL_END_SCAN : 0);
    if (top < lo)
        throw std::runtime_error("ValueError: L" + std::to_string(lab0) + " verifies at byte " + std::to_string(s) +
                                 ", but the image ends before a whole vdev");
    const uint64_t tail_base = s + lo - 2 * ZL_LABEL;
    const auto tail = raw_read(raw, tail_base, s + top - tail_base);
    /* The label checksum binds a region to its vdev offset v, not to which label it is: one end region at v fits
     * L2 of a vdev of size v + 496 KiB and L3 of one of size v + 240 KiB alike. Only the adjacent PAIR (L2 at v,
     * L3 at v + 256 KiB, both verified) fixes the size, so both must verify. */
    found = false;
    uint64_t psize = 0;
    for (uint64_t p = top; p >= lo && p >= 4 * ZL_LABEL; p -= ZL_LABEL) {
        const uint64_t v2 = p - 2 * ZL_LABEL + ZL_PHYS_OFF, v3 = p - ZL_LABEL + ZL_PHYS_OFF;
        if (magic_at(tail, int64_t(s + v3) - int64_t(tail_base)) && magic_at(tail, int64_t(s + v2) - int64_t(tail_base)) &&
            label_region_verifies(raw_read(raw, s + v3, ZL_PHYS_SIZE), v3) &&
            label_region_verifies(raw_read(raw, s + v2, ZL_PHYS_SIZE), v2)) {
            found = true, psize = p;
            break;
        }
    }
    if (!found)
        throw std::runtime_error("ValueError: L" + std::to_string(lab0) + " verifies at byte " + std::to_string(s) +
                                 ", but no adjacent L2+L3 vdev label pair verifies in the last " +
                                 std::to_string(ZL_END_SCAN >> 20) + " MiB");
    if (s % 512 || psize % 512)
        throw std::runtime_error("ValueError: label-probed window (" + std::to_string(s) + ", " +
                                 std::to_string(psize) + ") is not sector-aligned");
    return {GptEntry{s / 512, (s + psize) / 512 - 1},
            "start byte " + std::to_string(s) + " (L" + std::to_string(lab0) + " label checksum verified), size " +
                std::to_string(psize) + " (L2 and L3 label checksums verified)"};
}

/* tolerant_partition: the primary pass and peer borrowing, the two
 * fallbacks only when no member's primary GPT reads. located == false: nothing located (the caller refuses
 * with its original text). fallback: "" | "backup_gpt" | "label_probe". */
struct PartitionPlan {
    std::map<size_t, GptEntry> entries;
    std::map<size_t, std::string> why;
    std::string fallback;
    bool located = true;
};

PartitionPlan tolerant_partition(const std::vector<std::string> &images) {
    PartitionPlan pl;
    for (size_t i = 0; i < images.size(); i++) {
        try {
            pl.entries[i] = find_zfs_partition(images[i]);
            pl.why[i] = "own GPT at LBA1";
        } catch (const std::exception &e) {
            pl.why[i] = std::string("PENDING:") + e.what();
        }
    }
    if (pl.entries.empty()) { /* partition fallback: the reader refused here without it */
        std::map<size_t, std::string> tried;
        for (size_t i = 0; i < images.size(); i++) {
            try {
                pl.entries[i] = read_backup_gpt(images[i]);
                pl.why[i] = "own BACKUP GPT at the last LBA (header and entry-array CRC32 verified); the primary GPT "
                            "is unreadable: " + pl.why[i].substr(8);
            } catch (const std::exception &e) {
                tried[i] = std::string("backup GPT: ") + e.what();
            }
        }
        if (!pl.entries.empty()) {
            pl.fallback = "backup_gpt";
        } else {
            for (size_t i = 0; i < images.size(); i++) {
                try {
                    auto r = probe_vdev_by_label(images[i]);
                    pl.entries[i] = r.first;
                    pl.why[i] = "vdev-label probe: " + r.second + "; no GPT readable on any member (primary: " +
                                pl.why[i].substr(8) + "; " + tried[i] + ")";
                } catch (const std::exception &e) {
                    tried[i] += std::string("; label probe: ") + e.what();
                }
            }
            if (!pl.entries.empty())
                pl.fallback = "label_probe";
        }
        for (size_t i = 0; i < images.size(); i++)
            if (!pl.entries.count(i))
                pl.why[i] += "; " + tried[i];
    }
    if (pl.entries.empty()) {
        pl.located = false;
        return pl;
    }
    const GptEntry donor = pl.entries.begin()->second;
    for (size_t i = 0; i < images.size(); i++)
        if (!pl.entries.count(i)) {
            pl.entries[i] = donor;
            pl.why[i] = "borrowed from a peer member (identical `zpool create` layout); this member's own GPT is "
                        "unreadable: " + pl.why[i].substr(8);
        }
    return pl;
}

constexpr uint64_t VDEV_LABEL_SIZE = 256 * 1024, VDEV_PHYS_OFF = 16 * 1024, VDEV_PHYS_SIZE = 112 * 1024,
                   UB_RING_OFF = 128 * 1024, UB_RING_SIZE = 128 * 1024, UBERBLOCK_MAGIC = 0x00bab10c;

std::vector<std::pair<int, uint64_t>> label_offsets(uint64_t vdev_size) {
    return {{0, 0}, {1, VDEV_LABEL_SIZE}, {2, vdev_size - 2 * VDEV_LABEL_SIZE}, {3, vdev_size - VDEV_LABEL_SIZE}};
}

struct Uber {
    uint64_t txg, timestamp, guid_sum;
    int devidx, label, slot;
};

std::vector<Uber> iter_uberblocks(const std::vector<uint8_t> &ring, int ashift) {
    const int shift = std::min(std::max(ashift, 10), 13);
    const size_t slot = size_t(1) << shift;
    std::vector<Uber> out;
    auto le64 = [&](size_t o) {
        uint64_t v = 0;
        for (int k = 7; k >= 0; k--)
            v = v << 8 | ring[o + size_t(k)];
        return v;
    };
    for (size_t s = 0; s < ring.size() / slot; s++) {
        const size_t o = s * slot;
        if (slot < 216 || o + 216 > ring.size()) /* uberblock struct size: 5*8 + 128 + 6*8 */
            continue;
        if (le64(o) != UBERBLOCK_MAGIC)
            continue;
        out.push_back(Uber{le64(o + 16), le64(o + 32), le64(o + 24), -1, -1, int(s)});
    }
    return out;
}

/* RaidzStream: fixed-size RAID-Z rows, as a Source */
class RaidzVolume : public RaidStream {
  public:
    RaidzVolume(int ndisks, int nparity, int ashift, raidz::Children children, uint64_t row_size, uint64_t size,
                std::vector<uint64_t> offsets, bool wh)
        : m_ndisks(ndisks), m_nparity(nparity), m_ashift(ashift), m_children(std::move(children)),
          m_row_size(row_size), m_size(size), m_offsets(std::move(offsets)), m_wh(wh) {
        m_row_asize = raidz::compute_row_asize(row_size, ashift, ndisks, nparity); /* eager validation */
    }
    uint64_t size() const override { return m_size; }
    const char *stream_class() const override { return m_offsets.empty() ? "RaidzStream" : "AddressedRaidzStream"; }
    const char *recovered_kind() const override { return "parity_reconstruction"; }
    std::string describe() const override { return "RaidzStream"; }

    uint64_t dva_offset_for_row(uint64_t i) const {
        if (!m_offsets.empty())
            return i < m_offsets.size() ? m_offsets[i] : 0;
        return i * m_row_asize;
    }

    PartialRead read_partial(uint64_t offset, size_t len_in) override {
        PartialRead pr;
        pr.data.assign(len_in, 0);
        const uint64_t length = offset >= m_size ? 0 : std::min<uint64_t>(len_in, m_size - offset);
        if (length < len_in) {
            const uint64_t a = std::max(offset, m_size);
            pr.failures.push_back(Gap{a, offset + len_in - a, "read past end of source"});
        }
        if (length == 0)
            return pr;
        const uint64_t rs = m_row_size;
        const uint64_t start_row = offset / rs, last_row = (offset + length - 1) / rs;
        for (uint64_t row = start_row; row <= last_row; row++) {
            const uint64_t row_start = row * rs, row_end = row_start + rs;
            const uint64_t dva = dva_offset_for_row(row);
            const uint64_t slice_start = std::max(offset, row_start) - row_start;
            const uint64_t slice_end = std::min(offset + length, row_end) - row_start;
            const uint64_t abs_start = row_start + slice_start, abs_len = slice_end - slice_start;
            const std::string where = "Row " + std::to_string(row) + " (logical offset [" + std::to_string(row_start) +
                                      ", " + std::to_string(row_end) + "), vdev DVA offset " + std::to_string(dva) + ")";
            raidz::RaidzMap rmap;
            try {
                rmap = raidz::compute_row_map(dva, rs, m_ashift, m_ndisks, m_nparity);
            } catch (const raidz::RAIDZError &e) {
                pr.failures.push_back(Gap{abs_start, abs_len, where + ": invalid row geometry: " + e.what()});
                continue;
            }
            std::vector<int> missing_data;
            for (const auto &c : rmap.data_columns()) {
                auto it = m_children.find(c.devidx);
                if (it == m_children.end() || !it->second)
                    missing_data.push_back(c.devidx);
            }
            std::sort(missing_data.begin(), missing_data.end());
            std::string missing_repr = "[";
            for (size_t k = 0; k < missing_data.size(); k++)
                missing_repr += (k ? ", " : "") + std::to_string(missing_data[k]);
            missing_repr += "]";
            std::vector<uint8_t> row_bytes;
            std::string exc;
            bool ok = true;
            try {
                if (m_wh && !missing_data.empty())
                    throw raidz::RAIDZError("data devidx " + missing_repr + " absent, reconstruction needed");
                row_bytes = raidz::read_row(rmap, m_children);
            } catch (const raidz::RAIDZError &e) {
                ok = false;
                exc = e.what();
            } catch (const raidz::ReadError &e) {
                ok = false;
                exc = e.what(); /* the child's read-error text */
            }
            const uint64_t buf_off = abs_start - offset;
            if (!ok && m_wh) {
                raidz::RowResult r = raidz::read_row_tolerant(rmap, m_children, uint64_t(1) << m_ashift);
                for (const auto &f : r.failures) {
                    const uint64_t s = std::max(f.off, slice_start), e = std::min(f.off + f.len, slice_end);
                    if (e > s) {
                        std::string reason = f.reason;
                        if (reason.rfind(raidz::PARITY_INCONSISTENT, 0) == 0)
                            reason += " (stale parity, or a row geometry here that differs from the real allocation)";
                        pr.failures.push_back(
                            Gap{row_start + s, e - s, where + ": " + reason + " (row-wide read failed: " + exc + ")"});
                    }
                }
                if (r.detail) {
                    const Verdict rv = raidz::row_verdict(r);
                    uint64_t cur = slice_start;
                    std::vector<raidz::RowFailure> fl = r.failures; /* already sorted */
                    fl.push_back(raidz::RowFailure{slice_end, 0, ""});
                    for (const auto &f : fl) {
                        const uint64_t seg_end = std::min(std::max(f.off, slice_start), slice_end);
                        if (seg_end > cur)
                            pr.recovered.push_back(Rebuilt{row_start + cur, seg_end - cur, rv,
                                                           "Row " + std::to_string(row) + ": " + *r.detail});
                        cur = std::max(cur, std::min(f.off + f.len, slice_end));
                    }
                }
                std::copy(r.data.begin() + long(slice_start), r.data.begin() + long(slice_end),
                          pr.data.begin() + long(buf_off));
                continue;
            }
            if (!ok) { /* 03def6b: column-granular literal fallback */
                auto present = raidz::read_row_partial(rmap, m_children).first;
                std::vector<uint8_t> row_buf(rs, 0);
                uint64_t col_pos = 0;
                for (const auto &c : rmap.data_columns()) {
                    auto it = present.find(c.devidx);
                    if (it != present.end()) {
                        std::copy(it->second.begin(), it->second.end(), row_buf.begin() + long(col_pos));
                    } else {
                        const uint64_t s = std::max(col_pos, slice_start), e = std::min(col_pos + c.size, slice_end);
                        if (e > s)
                            pr.failures.push_back(Gap{row_start + s, e - s,
                                                      where + ": data column devidx " + std::to_string(c.devidx) +
                                                          " unavailable and unrecoverable via parity in this row (" +
                                                          exc + ")"});
                    }
                    col_pos += c.size;
                }
                std::copy(row_buf.begin() + long(slice_start), row_buf.begin() + long(slice_end),
                          pr.data.begin() + long(buf_off));
                continue;
            }
            if (!missing_data.empty())
                pr.recovered.push_back(Rebuilt{abs_start, abs_len, Verdict::UnverifiableRebuild,
                                               "Row " + std::to_string(row) + ": reconstructed (missing data devidx " +
                                                   missing_repr + ")"});
            std::copy(row_bytes.begin() + long(slice_start), row_bytes.begin() + long(slice_end),
                      pr.data.begin() + long(buf_off));
        }
        return pr;
    }

  private:
    int m_ndisks, m_nparity, m_ashift;
    raidz::Children m_children;
    uint64_t m_row_size, m_size, m_row_asize = 0;
    std::vector<uint64_t> m_offsets;
    bool m_wh;
};

std::string opt(const Request &req, const std::string &k, const std::string &dflt) {
    auto it = req.opts.find(k);
    return it == req.opts.end() ? dflt : it->second;
}

} // namespace

VolumeHandle zfs_open_volume(const Request &req) {
    if (req.images.empty())
        throw Refusal("arguments", "zfs volume mode needs --images");
    const std::string stream_ver = opt(req, "stream", "958286c");
    if (stream_ver != "958286c" && stream_ver != "03def6b")
        throw Refusal("arguments", "--opt stream= must be 958286c or 03def6b, not " + stream_ver);
    for (const auto &kv : req.opts)
        if (kv.first != "stream" && kv.first != "addresses" && kv.first != "row_size" && kv.first != "size" &&
            kv.first != "configuration" /* member set */ && kv.first != "elimination_check" /* elimination check */)
            throw Refusal("arguments", "unknown --opt key for zfs: " + kv.first);
    const std::string elim_opt = opt(req, "elimination_check", "on");
    if (elim_opt != "on" && elim_opt != "off")
        throw Refusal("arguments", "--opt elimination_check= must be on or off, not " + elim_opt);
    std::vector<std::string> mapfiles = req.mapfiles;
    if (mapfiles.empty())
        mapfiles.assign(req.images.size(), "-");
    if (mapfiles.size() != req.images.size())
        throw Refusal("arguments", "--images and --mapfiles must pair up (use '-' for no mapfile)");
    Json probe = Json::array();

    /* tolerant_partition (partition fallback: + backup GPT / vdev-label probe when no primary GPT reads) */
    PartitionPlan plan = tolerant_partition(req.images);
    if (!plan.located)
        throw Refusal("vdev_label_roles", "ValueError: no member of the given images has a readable GPT");
    std::map<size_t, GptEntry> entries = plan.entries;
    std::map<size_t, std::string> part_why = plan.why;

    /* label roles: labels L0..L3 (raw image, read-only) */
    std::map<int, size_t> roles;
    std::map<size_t, std::string> label_used, role_why;
    std::vector<size_t> unplaced;
    std::optional<size_t> n_children;
    Json geo;
    int ashift = 0, nparity = 0, dcols = 0;
    std::optional<uint64_t> pool_guid;
    std::string pool_name;
    /* member set: every member's own label identity (specification §1-5) */
    struct Lab {
        std::shared_ptr<nv::List> config;
        std::optional<uint64_t> pool_guid, top_guid, txg;
        uint64_t guid = 0;
        std::optional<size_t> idx; /* the slot it claims: its own guid in its own children list */
        std::vector<uint64_t> child_guids;
    };
    std::vector<Lab> labs(req.images.size());
    bool first_readable_seen = false;
    for (size_t i = 0; i < req.images.size(); i++) {
        const GptEntry &e = entries[i];
        auto raw = std::make_shared<MemberSource>(req.images[i]);
        OffsetSource part(raw, e.offset(), std::min<uint64_t>(e.size(), raw->size() > e.offset() ? raw->size() - e.offset() : 0));
        std::shared_ptr<nv::List> config;
        std::vector<std::string> errs;
        for (const auto &lo : label_offsets(e.size())) {
            try {
                config = nv::loads(raw_read(part, lo.second + VDEV_PHYS_OFF, VDEV_PHYS_SIZE));
                label_used[i] = "L" + std::to_string(lo.first);
                break;
            } catch (const std::exception &) {
                errs.push_back("L" + std::to_string(lo.first) + ": InvalidLabelError");
            }
        }
        if (!config) {
            std::string j;
            for (size_t k = 0; k < errs.size(); k++)
                j += (k ? ", " : "") + errs[k];
            label_used[i] = "none readable (" + j + ")";
            role_why[i] = "no readable label on this member";
            probe.push_back(Json(req.images[i] + ": " + label_used[i]));
            continue;
        }
        try {
            const nv::Value *vt = nv::get(*config, "vdev_tree");
            if (!vt || vt->kind != nv::Value::ListV)
                throw std::runtime_error("KeyError: 'vdev_tree'");
            const nv::Value *ch = nv::get(*vt->list, "children");
            if (!ch || ch->kind != nv::Value::ListArr)
                throw std::runtime_error("KeyError: 'children'");
            Lab &l = labs[i];
            if (!first_readable_seen) { /* original order: the first readable label's geometry fails the same way */
                first_readable_seen = true;
                nv::uint_of(*vt->list, "ashift");
                nv::uint_of(*vt->list, "nparity");
                if (!nv::get(*vt->list, "type"))
                    throw std::runtime_error("KeyError: 'type'");
            }
            l.guid = nv::uint_of(*config, "guid");
            if (nv::get(*config, "pool_guid"))
                l.pool_guid = nv::uint_of(*config, "pool_guid");
            if (nv::get(*config, "top_guid"))
                l.top_guid = nv::uint_of(*config, "top_guid");
            if (nv::get(*config, "txg"))
                l.txg = nv::uint_of(*config, "txg");
            for (size_t k = 0; k < ch->lists.size(); k++) {
                l.child_guids.push_back(nv::uint_of(*ch->lists[k], "guid"));
                if (!l.idx && l.child_guids.back() == l.guid)
                    l.idx = k;
            }
            l.config = config;
        } catch (const std::exception &ex) {
            throw Refusal("vdev_label_roles", req.images[i] + ": " + ex.what());
        }
    }

    /* member set §1-5: the ZFS member-set selection (see mix_identity.hpp) */
    mix::Info info;
    mix::ZfsSelection sel;
    {
        std::vector<mix::ZfsLabel> zl(req.images.size());
        for (size_t i = 0; i < req.images.size(); i++) {
            const Lab &l = labs[i];
            if (!l.config)
                continue;
            zl[i].readable = true;
            zl[i].pool_guid = l.pool_guid;
            zl[i].top_guid = l.top_guid;
            zl[i].guid = l.guid;
            zl[i].txg = l.txg;
            for (uint64_t g : l.child_guids)
                zl[i].children.push_back({g, std::nullopt});
        }
        try {
            sel = mix::zfs_select_members(zl, mix::requested_configuration(req), false, {}, info);
        } catch (const mix::MemberSetError &) {
            throw;
        } catch (const std::runtime_error &e) {
            throw Refusal("vdev_label_roles", e.what());
        }
    }
    const Lab &A = labs[size_t(sel.anchor)];
    for (const auto &r : sel.roles)
        roles[int(r.first)] = size_t(r.second);
    for (const auto &p : sel.placed_by_label) {
        const Lab &l = labs[size_t(p.first)];
        role_why[size_t(p.first)] = l.idx ? "own " + label_used[size_t(p.first)] + " config: guid->children[] match"
                                          : "own " + label_used[size_t(p.first)] +
                                                " config: guid absent from its own children[], found in the anchor's "
                                                "children[]";
    }
    for (const auto &e : sel.eliminated)
        role_why[size_t(e.first)] += " -- placed at devidx " + std::to_string(e.second) +
                                     " BY ELIMINATION: every other member matched its own guid, leaving exactly this "
                                     "position free";
    /* Elimination check: a member placed by elimination is a guess, and raw rows carry no checksum to test it.
     * The evidence comes from the pool's own block pointers: the survivor-read walk (zfs_walk.cpp, pass 1) over the
     * same member images, every block the eliminated member carries data for checked against its blkptr's
     * fletcher4. Only "verified" keeps it; otherwise it is read as ABSENT (its rows rebuilt from parity
     * where the other members allow). --opt elimination_check=off keeps the placement unchecked. Without an
     * elimination nothing here runs. */
    for (const auto &e : sel.eliminated) {
        const int input = e.first;
        const int64_t slot = e.second;
        if (elim_opt == "off") {
            mix::elimination_check_not_run(info, slot, input, "--opt elimination_check=off");
            continue;
        }
        Request wr;
        wr.format = "zfs";
        wr.images = req.images;
        wr.mapfiles.assign(req.images.size(), "-");
        wr.opts["walk"] = "all_files";
        if (auto c = mix::requested_configuration(req))
            wr.opts["configuration"] = *c;
        Json ev;
        try {
            ev = zfs_walk_elimination_evidence(wr, int(slot));
        } catch (const std::exception &ex) {
            ev = Json::object();
            ev["child"] = static_cast<long long>(slot);
            ev["contributed"] = Json();
            ev["checked"] = 0;
            ev["verified"] = 0;
            ev["failed"] = 0;
            ev["verdict"] = std::string("unverifiable");
            ev["walk_error"] = std::string(ex.what()).substr(0, 600);
        }
        ev["checksum_source"] = std::string("the block pointers' fletcher4, as the survivor walk (tsk zfs_walk pass 1) over "
                                            "the same member images reads them (no oracle input)");
        if (!mix::apply_elimination_check(info, slot, input, ev))
            roles.erase(int(slot));
    }
    /* the geometry and the pool, from the anchor's own label */
    try {
        const nv::Value *vt = nv::get(*A.config, "vdev_tree");
        const nv::Value *ch = nv::get(*vt->list, "children");
        pool_guid = A.pool_guid;
        if (A.pool_guid)
            if (const nv::Value *nm = nv::get(*A.config, "name"))
                pool_name = nm->kind == nv::Value::Str ? nm->s : "";
        n_children = ch->lists.size();
        ashift = int(nv::uint_of(*vt->list, "ashift"));
        nparity = int(nv::uint_of(*vt->list, "nparity"));
        dcols = int(ch->lists.size());
        const nv::Value *ty = nv::get(*vt->list, "type");
        if (!ty)
            throw std::runtime_error("KeyError: 'type'");
        geo = Json::object();
        geo["ashift"] = ashift;
        geo["nparity"] = nparity;
        geo["dcols"] = dcols;
        geo["type"] = ty->kind == nv::Value::Str ? ty->s : "";
    } catch (const std::exception &ex) {
        throw Refusal("vdev_label_roles", req.images[size_t(sel.anchor)] + ": " + ex.what());
    }
    (void)unplaced;
    if (geo.at("type").as_string() != "raidz")
        throw Refusal("vdev_label_roles", "vdev_tree type is " + geo.at("type").as_string() +
                                              ", not raidz (dRAID: --format draid)");

    /* uberblocks: every ring of every placed member, magic only, highest txg, first seen wins */
    std::map<uint64_t, Uber> by_txg;
    for (const auto &r : roles) {
        const GptEntry &e = entries[r.second];
        auto raw = std::make_shared<MemberSource>(req.images[r.second]);
        OffsetSource part(raw, e.offset(), std::min<uint64_t>(e.size(), raw->size() > e.offset() ? raw->size() - e.offset() : 0));
        for (const auto &lo : label_offsets(e.size())) {
            for (auto u : iter_uberblocks(raw_read(part, lo.second + UB_RING_OFF, UB_RING_SIZE), ashift)) {
                u.devidx = r.first;
                u.label = lo.first;
                by_txg.emplace(u.txg, u);
            }
        }
    }

    /* children: the member (through its mapfile) at partition + 4 MiB */
    auto members = open_members(req.images, mapfiles);
    raidz::Children children;
    uint64_t min_child = UINT64_MAX;
    for (const auto &r : roles) {
        const uint64_t base = entries[r.second].offset() + VDEV_LABEL_START_SIZE;
        const uint64_t part_end = entries[r.second].offset() + entries[r.second].size();
        const uint64_t img = members[r.second]->size();
        const uint64_t sz = img > base ? img - base : 0;
        children[r.first] = std::make_shared<OffsetSource>(members[r.second], base, sz);
        /* the allocatable area: up to the end labels (VDEV_LABEL_END_SIZE) */
        min_child = std::min(min_child, part_end > base + 2 * VDEV_LABEL_SIZE ? part_end - 2 * VDEV_LABEL_SIZE - base : 0);
    }

    uint64_t row_size = std::stoull(opt(req, "row_size", "131072"));
    std::vector<uint64_t> offsets;
    uint64_t size = 0;
    bool size_inferred = false;
    std::string rows_source;
    const std::string addr = opt(req, "addresses", "");
    if (!addr.empty()) {
        const Json ad = Json::parse_file(addr);
        row_size = ad.at("datablksz").as_uint();
        for (const auto &b : ad.at("blocks").items()) {
            if (b[2].as_uint() != row_size || b[3].as_uint() != row_size || b[4].as_string() != "off")
                throw Refusal("arguments", "block " + std::to_string(b[0].as_int()) +
                                               " is not an uncompressed full " + std::to_string(row_size) +
                                               "-byte row; this read is row-uniform only");
            offsets.push_back(b[1].as_uint());
        }
        size = uint64_t(offsets.size()) * row_size;
        rows_source = "row i at the DVA offset of block i in " + addr +
                      " (an all-members walk: ORACLE-assisted addressing)";
    } else {
        const uint64_t asz = raidz::compute_row_asize(row_size, ashift, dcols, nparity);
        if (req.opts.count("size")) {
            size = std::stoull(req.opts.at("size"));
        } else {
            size = (min_child * uint64_t(dcols) / asz) * row_size;
            size_inferred = true;
        }
        rows_source = "fixed " + std::to_string(row_size) + "-byte rows packed from DVA 0 at compute_row_asize() "
                      "strides (RaidzStream's own geometry assumption, not the real allocation)";
    }
    auto vol = std::make_shared<RaidzVolume>(dcols, nparity, ashift, children, row_size, size, offsets,
                                             stream_ver == "958286c");

    VolumeHandle h;
    h.volume = vol;
    Json &m = h.meta;
    m["format"] = "zfs";
    m["stream_class"] = vol->stream_class();
    Json present = Json::array(), missing = Json::array();
    for (int k = 0; k < dcols; k++)
        (roles.count(k) ? present : missing).push_back(k);
    Json layer = Json::object();
    layer["layer"] = "raidz";
    layer["name"] = pool_name;
    layer["level"] = "raidz" + std::to_string(nparity);
    layer["layout"] = "raidz";
    layer["stripe_size"] = row_size;
    layer["num_disks"] = dcols;
    layer["size"] = size;
    layer["present_roles"] = present;
    layer["missing_roles"] = missing;
    layer["size_inferred"] = size_inferred;
    Json layers = Json::array();
    layers.push_back(layer);
    m["layers"] = layers;
    m["probe_log"] = probe;
    m["recovered_kind"] = "parity_reconstruction";
    m["geometry"] = geo;
    Json rj = Json::object();
    for (const auto &r : roles)
        rj[std::to_string(r.first)] = req.images[r.second];
    m["roles"] = rj;
    Json prov = Json::object();
    std::string pg, lu, rw;
    for (const auto &r : roles) {
        const std::string d = "disk " + std::to_string(r.first) + ": ";
        pg += (pg.empty() ? "" : "; ") + d + part_why[r.second];
        lu += (lu.empty() ? "" : "; ") + d + label_used[r.second];
        rw += (rw.empty() ? "" : "; ") + d + role_why[r.second];
    }
    prov["partition_geometry_source"] = pg;
    prov["label_used"] = lu;
    prov["role_source"] = rw;
    if (!plan.fallback.empty()) /* partition fallback: only when no member had a readable primary GPT */
        prov["partition_fallback"] = plan.fallback;
    m["provenance"] = prov;
    m["pool_guid"] = pool_guid ? Json(std::to_string(*pool_guid)) : Json();
    Json txgs = Json::array();
    for (const auto &kv : by_txg)
        txgs.push_back(kv.first);
    m["uberblock_txgs"] = txgs;
    if (by_txg.empty()) {
        m["txg"] = Json();
        m["uberblock"] = "no valid uberblock on any survivor";
    } else {
        const Uber &u = by_txg.rbegin()->second;
        m["txg"] = u.txg;
        Json uj = Json::object();
        uj["txg"] = u.txg;
        uj["timestamp"] = u.timestamp;
        uj["guid_sum"] = std::to_string(u.guid_sum);
        uj["devidx"] = u.devidx;
        uj["label"] = "L" + std::to_string(u.label);
        uj["slot"] = u.slot;
        m["uberblock"] = uj;
    }
    m["row_size"] = row_size;
    m["rows_source"] = rows_source;
    m["stream_semantics"] = stream_ver == "958286c"
                                ? "RaidzStream.read_partial, stream=958286c (read_row_tolerant)"
                                : "RaidzStream.read_partial, stream=03def6b (read_row_partial fallback)";
    m["reader_module"] = "tsk/raid/raidz.cpp";
    info.write(m);
    return h;
}

/* ---- additive: member discovery for the evidence-only file-tree walks (zfs_walk.cpp) -------
 *
 * The partition and label roles, as zfs_open_volume does them above (same helpers, same texts),
 * with two differences: no vdev_tree type check (the walkers never test it) and exception texts
 * unprefixed by the image path ("<ExceptionType>: <message>"). Member set: see below. */
ZfsRoles zfs_tolerant_roles(const std::vector<std::string> &images, const std::optional<std::string> &configuration) {
    ZfsRoles z;
    auto py_list = [](const std::vector<std::string> &v) {
        std::string s = "[";
        for (size_t k = 0; k < v.size(); k++)
            s += (k ? ", '" : "'") + v[k] + "'";
        return s + "]";
    };
    /* partition fallback: + backup GPT / vdev-label probe when no member's primary GPT reads */
    PartitionPlan plan = tolerant_partition(images);
    if (!plan.located)
        throw Refusal("vdev_label_roles", "ValueError: no member of " + py_list(images) + " has a readable GPT");
    std::map<size_t, GptEntry> entries = plan.entries;
    std::map<size_t, std::string> part_why = plan.why;
    z.partition_fallback = plan.fallback;
    /* member set (the ZFS member-set selection):
     * every label first, then selection, the newest-txg anchor's checks, no slot overwrite,
     * elimination only for the sole unlabeled member into the sole free slot (disclosed), other
     * unlabeled members excluded unlabeled_unplaced; the geometry is the anchor's. This replaces
     * the pool_guid safeguard and the "elimination is only sound when both are 1" refusal. */
    std::map<size_t, std::string> label_used, role_why;
    std::vector<std::shared_ptr<nv::List>> configs(images.size());
    std::vector<mix::ZfsLabel> zl(images.size());
    std::vector<bool> own_match(images.size(), false);
    bool first_readable_seen = false;
    for (size_t i = 0; i < images.size(); i++) {
        const GptEntry &e = entries[i];
        auto raw = std::make_shared<MemberSource>(images[i]);
        OffsetSource part(raw, e.offset(), std::min<uint64_t>(e.size(), raw->size() > e.offset() ? raw->size() - e.offset() : 0));
        std::shared_ptr<nv::List> config;
        std::vector<std::string> errs;
        for (const auto &lo : label_offsets(e.size())) {
            try {
                config = nv::loads(raw_read(part, lo.second + VDEV_PHYS_OFF, VDEV_PHYS_SIZE));
                label_used[i] = "L" + std::to_string(lo.first);
                break;
            } catch (const std::exception &) {
                errs.push_back("L" + std::to_string(lo.first) + ": InvalidLabelError");
            }
        }
        if (!config) {
            std::string j;
            for (size_t k = 0; k < errs.size(); k++)
                j += (k ? ", " : "") + errs[k];
            label_used[i] = "none readable (" + j + ")";
            role_why[i] = "no readable label on this member";
            continue;
        }
        /* what the dRAID walk (--reader draid) reads off this label;
         * recorded, never raised here (only the dRAID walk uses it) */
        try {
            const nv::Value *vt = nv::get(*config, "vdev_tree");
            if (!vt || vt->kind != nv::Value::ListV)
                throw std::runtime_error("KeyError: 'vdev_tree'");
            const nv::Value *ch = nv::get(*vt->list, "children");
            if (!ch || ch->kind != nv::Value::ListArr)
                throw std::runtime_error("KeyError: 'children'");
            std::vector<int64_t> g{int64_t(ch->lists.size())};
            for (const char *k : {"nparity", "draid_ndata", "draid_nspares", "draid_ngroups", "ashift"})
                g.push_back(int64_t(nv::uint_of(*vt->list, k)));
            z.draid_label[i] = std::move(g);
        } catch (const std::exception &ex) {
            z.draid_label_error[i] = ex.what();
        }
        try {
            const nv::Value *vt = nv::get(*config, "vdev_tree");
            if (!vt || vt->kind != nv::Value::ListV)
                throw std::runtime_error("KeyError: 'vdev_tree'");
            const nv::Value *ch = nv::get(*vt->list, "children");
            if (!ch || ch->kind != nv::Value::ListArr)
                throw std::runtime_error("KeyError: 'children'");
            if (!first_readable_seen) { /* original evaluation order: the first readable label's geometry */
                first_readable_seen = true;
                nv::uint_of(*vt->list, "ashift");
                /* c4_zfs_mirror: a mirror vdev_tree node carries
                 * no nparity; it is not a refusal here (geometry.nparity null below) */
                if (!nv::get(*vt->list, "type"))
                    throw std::runtime_error("KeyError: 'type'");
            }
            mix::ZfsLabel &l = zl[i];
            l.readable = true;
            l.guid = nv::uint_of(*config, "guid");
            if (nv::get(*config, "pool_guid"))
                l.pool_guid = nv::uint_of(*config, "pool_guid");
            if (nv::get(*config, "top_guid"))
                l.top_guid = nv::uint_of(*config, "top_guid");
            if (nv::get(*config, "txg"))
                l.txg = nv::uint_of(*config, "txg");
            for (size_t k = 0; k < ch->lists.size(); k++) {
                const uint64_t g = nv::uint_of(*ch->lists[k], "guid");
                l.children.push_back({g, std::nullopt});
                own_match[i] = own_match[i] || g == *l.guid;
            }
            configs[i] = config;
        } catch (const std::exception &ex) {
            throw Refusal("vdev_label_roles", ex.what());
        }
    }
    mix::ZfsSelection sel;
    try {
        sel = mix::zfs_select_members(zl, configuration, false, {}, z.info);
    } catch (const mix::MemberSetError &) {
        throw;
    } catch (const std::runtime_error &e) {
        throw Refusal("vdev_label_roles", std::string("ValueError: ") + e.what());
    }
    for (const auto &r : sel.roles)
        z.roles[int(r.first)] = size_t(r.second);
    for (const auto &p : sel.placed_by_label)
        role_why[size_t(p.first)] = own_match[size_t(p.first)]
                                        ? "own " + label_used[size_t(p.first)] + " config: guid->children[] match"
                                        : "own " + label_used[size_t(p.first)] +
                                              " config: guid absent from its own children[], found in the anchor's "
                                              "children[]";
    for (const auto &e : sel.eliminated)
        role_why[size_t(e.first)] += " -- placed at devidx " + std::to_string(e.second) +
                                     " BY ELIMINATION: every other member matched its own guid, leaving exactly this "
                                     "position free";
    try {
        const nv::List &A = *configs[size_t(sel.anchor)];
        const nv::Value *vt = nv::get(A, "vdev_tree");
        const nv::Value *ch = nv::get(*vt->list, "children");
        z.ashift = int(nv::uint_of(*vt->list, "ashift"));
        /* c4_zfs_mirror: a mirror vdev_tree node carries no nparity (only raidz /
         * draid do); recorded as absent (null).
         * The RAID-Z readers still refuse without it (zfs_walk_read_file). */
        z.has_nparity = nv::get(*vt->list, "nparity") != nullptr;
        z.nparity = z.has_nparity ? int(nv::uint_of(*vt->list, "nparity")) : 0;
        z.dcols = int(ch->lists.size());
        const nv::Value *ty = nv::get(*vt->list, "type");
        if (!ty)
            throw std::runtime_error("KeyError: 'type'");
        z.type = ty->kind == nv::Value::Str ? ty->s : "";
        z.geometry = Json::object();
        z.geometry["ashift"] = z.ashift;
        z.geometry["nparity"] = z.has_nparity ? Json(z.nparity) : Json();
        z.geometry["dcols"] = z.dcols;
        z.geometry["type"] = z.type;
    } catch (const std::exception &ex) {
        throw Refusal("vdev_label_roles", ex.what());
    }
    for (size_t i = 0; i < images.size(); i++) {
        z.part_offset.push_back(entries[i].offset());
        z.part_size.push_back(entries[i].size());
    }
    std::string pg, lu, rw;
    for (const auto &r : z.roles) {
        const std::string d = "disk " + std::to_string(r.first) + ": ";
        pg += (pg.empty() ? "" : "; ") + d + part_why[r.second];
        lu += (lu.empty() ? "" : "; ") + d + label_used[r.second];
        rw += (rw.empty() ? "" : "; ") + d + role_why[r.second];
    }
    z.provenance = Json::object();
    z.provenance["partition_geometry_source"] = pg;
    z.provenance["label_used"] = lu;
    z.provenance["role_source"] = rw;
    if (!plan.fallback.empty()) /* partition fallback: only when no member had a readable primary GPT */
        z.provenance["partition_fallback"] = plan.fallback;
    return z;
}

} // namespace tsk_raid

