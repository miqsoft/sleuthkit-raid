/* zfs backend unit tests (RAID-Z). Tag [zfs].
 *
 * 1. row map / asize vectors and error texts (vectors from the Dissect extension, a cross-check);
 * 2. GF(2^8), fletcher4, sha256, checksum calibration and the blkptr verifier;
 * 3. an oracle table: inputs generated from a splitmix64 stream reproduced here, expected outputs
 *    (data sha256, detail, failures, rebuilt_out, per-position verdicts, escaping RAIDZError)
 *    computed by a fixture script running the Dissect extension's RAID-Z reader (embedded below),
 *    as a cross-check against our other implementation, not an independent reference (with the 512-byte re-solve and the zero-length-column
 *    handling; z2_zero_size_absent_raises does not raise);
 * 4. exhaustive synthetic sweeps: RAID-Z1/2/3 rows of several sizes / ashifts, every 1..nparity
 *    column loss (absent child and unreadable column) recovered exactly, R used on RAID-Z3,
 *    beyond-nparity losses reported exactly;
 * 5. zfs_read_file end to end over GPT member images + a ddrescue mapfile + a zdb block listing
 *    with 64-bit checksum words above 2^63.
 * Temp files go under $RAID_TEST_TMPDIR (default "."), never /tmp.
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/json.hpp"
#include "tsk/raid/raidz.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <set>
#include <sstream>

using namespace tsk_raid;
using namespace tsk_raid::raidz;

namespace {

using Bytes = std::vector<uint8_t>;

/* An in-memory child: any read overlapping a bad range fails as a whole. */
class FlakySource : public Source {
  public:
    FlakySource(Bytes d, std::vector<std::pair<uint64_t, uint64_t>> bad) : m_d(std::move(d)), m_bad(std::move(bad)) {}
    uint64_t size() const override { return m_d.size(); }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr;
        pr.data.assign(len, 0);
        for (const auto &b : m_bad)
            if (off < b.second && off + len > b.first)
                pr.failures.push_back(Gap{std::max(off, b.first), std::min<uint64_t>(off + len, b.second) - std::max(off, b.first), "bad"});
        if (off + len > m_d.size())
            pr.failures.push_back(Gap{off, len, "past end"});
        if (pr.failures.empty())
            std::copy(m_d.begin() + long(off), m_d.begin() + long(off + len), pr.data.begin());
        return pr;
    }

  private:
    Bytes m_d;
    std::vector<std::pair<uint64_t, uint64_t>> m_bad;
};

std::string hex32(const std::array<uint8_t, 32> &d) {
    static const char *h = "0123456789abcdef";
    std::string s;
    for (auto b : d) {
        s += h[b >> 4];
        s += h[b & 15];
    }
    return s;
}

std::string sha_hex(const Bytes &b) { return hex32(sha256(b.data(), b.size())); }

struct SplitMix {
    uint64_t x;
    explicit SplitMix(uint64_t s) : x(s) {}
    uint64_t next() {
        x += 0x9E3779B97F4A7C15ULL;
        uint64_t z = x;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
};

/* Independent parity generator (not the solver's code path): P = XOR, Q = fold *2, R = fold *4
 * over the data columns in map order, each column zero-padded to the parity size. */
void write_parity(const RaidzMap &rmap, std::map<int, Bytes> &bufs) {
    const uint64_t psize = rmap.columns[0].size;
    for (int p = 0; p < rmap.nparity; p++) {
        const uint8_t mul = p == 0 ? 1 : p == 1 ? 2 : 4;
        Bytes acc(psize, 0);
        for (const auto &c : rmap.data_columns()) {
            if (p > 0)
                for (auto &x : acc)
                    x = gf_mul(x, mul);
            for (uint64_t i = 0; i < c.size; i++)
                acc[i] ^= bufs[c.devidx][c.offset + i];
        }
        const auto &pc = rmap.columns[size_t(p)];
        std::copy(acc.begin(), acc.end(), bufs[pc.devidx].begin() + long(pc.offset));
    }
}

/* the fixture build: splitmix64 child buffers, then parity */
std::map<int, Bytes> build_children(const RaidzMap &rmap, uint64_t sector, uint64_t seed) {
    uint64_t end = 0;
    for (const auto &c : rmap.columns)
        end = std::max(end, c.offset + c.size);
    end += sector;
    end = (end + 7) / 8 * 8;
    SplitMix g(seed);
    std::map<int, Bytes> bufs;
    for (int d = 0; d < rmap.dcols; d++) {
        Bytes b(end);
        for (uint64_t i = 0; i < end; i += 8) {
            const uint64_t v = g.next();
            for (int k = 0; k < 8; k++)
                b[i + uint64_t(k)] = uint8_t(v >> (8 * k));
        }
        bufs[d] = std::move(b);
    }
    write_parity(rmap, bufs);
    return bufs;
}

Bytes truth_of(const RaidzMap &rmap, const std::map<int, Bytes> &bufs) {
    Bytes t;
    for (const auto &c : rmap.data_columns())
        t.insert(t.end(), bufs.at(c.devidx).begin() + long(c.offset), bufs.at(c.devidx).begin() + long(c.offset + c.size));
    return t;
}

struct Trip {
    int mi;
    uint64_t lo, hi;
};
struct FailX {
    uint64_t off, len;
    const char *reason;
};
struct ServedX {
    uint64_t off, len;
};
struct LabelX {
    uint64_t off, len;
    char v;
};
struct Fixture {
    const char *name;
    int dcols, nparity, ashift;
    uint64_t off_s, size_s;
    uint64_t seed;
    std::vector<int> absent;
    std::vector<Trip> bad, stale;
    const char *vkind;
    const char *sha, *truth;
    uint64_t n;
    const char *detail, *matched, *raised;
    std::vector<FailX> fails;
    std::vector<ServedX> served;
    std::vector<LabelX> labels;
};

const std::vector<Fixture> &fixtures() {
    static const std::vector<Fixture> f = {
/* generated by the fixture script from the Dissect extension's RAID-Z reader; do not edit */
    {"z1_absent_data", 3, 1, 12, 5, 3, 11u, {0}, {}, {}, "none",
     "e72c44f597661ea0ae14eb948d0416e239f3e2f299f19649f63f20d42f403866", "e72c44f597661ea0ae14eb948d0416e239f3e2f299f19649f63f20d42f403866", 12288, R"~(sector-granular reconstruction (2 of 2 sector positions rebuilt, 0 unsolvable); no block checksum given; unverified: 2 of 2 rebuilt sector positions had a single reconstruction and nothing to compare it with)~", nullptr, nullptr,
     {},
     {{0, 8192}},
     {{0, 4096, 'S'}, {4096, 4096, 'S'}}},
    {"z1_absent_parity", 4, 1, 9, 2, 7, 12u, {2}, {}, {}, "f4",
     "ab06558619e2665860285c6a15794d6cefd7285f54dd2f93639ff4c42290d5d4", "ab06558619e2665860285c6a15794d6cefd7285f54dd2f93639ff4c42290d5d4", 3584, nullptr, nullptr, nullptr,
     {},
     {},
     {}},
    {"z2_absent_two_data", 4, 2, 12, 0, 32, 13u, {2, 3}, {}, {}, "none",
     "cd98f30c590873b28c1d24388f3542a709004b0a65376a0e21e3fba91a8185bb", "cd98f30c590873b28c1d24388f3542a709004b0a65376a0e21e3fba91a8185bb", 131072, R"~(sector-granular reconstruction (16 of 16 sector positions rebuilt, 0 unsolvable); no block checksum given; unverified: 16 of 16 rebuilt sector positions had a single reconstruction and nothing to compare it with)~", nullptr, nullptr,
     {},
     {{0, 131072}},
     {{0, 4096, 'S'}, {65536, 4096, 'S'}, {4096, 4096, 'S'}, {69632, 4096, 'S'}, {8192, 4096, 'S'}, {73728, 4096, 'S'}, {12288, 4096, 'S'}, {77824, 4096, 'S'}, {16384, 4096, 'S'}, {81920, 4096, 'S'}, {20480, 4096, 'S'}, {86016, 4096, 'S'}, {24576, 4096, 'S'}, {90112, 4096, 'S'}, {28672, 4096, 'S'}, {94208, 4096, 'S'}, {32768, 4096, 'S'}, {98304, 4096, 'S'}, {36864, 4096, 'S'}, {102400, 4096, 'S'}, {40960, 4096, 'S'}, {106496, 4096, 'S'}, {45056, 4096, 'S'}, {110592, 4096, 'S'}, {49152, 4096, 'S'}, {114688, 4096, 'S'}, {53248, 4096, 'S'}, {118784, 4096, 'S'}, {57344, 4096, 'S'}, {122880, 4096, 'S'}, {61440, 4096, 'S'}, {126976, 4096, 'S'}}},
    {"z2_absent_two_data_f4", 4, 2, 12, 9, 32, 14u, {3, 0}, {}, {}, "f4",
     "4f9839636436d41609f1b4dfee21398d52bb2a9810c60695c496e1312a7812f2", "4f9839636436d41609f1b4dfee21398d52bb2a9810c60695c496e1312a7812f2", 131072, R"~(sector-granular reconstruction (16 of 16 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from PQ))~", R"~(fletcher4)~", nullptr,
     {},
     {{0, 131072}},
     {{0, 131072, 'V'}}},
    {"z2_absent_p_and_data", 5, 2, 12, 3, 7, 15u, {3, 0}, {}, {}, "sha",
     "d3ad84d38d44828b70522d68ea9714b3645e8217183efc3e94906f65f3e3ce62", "d3ad84d38d44828b70522d68ea9714b3645e8217183efc3e94906f65f3e3ce62", 28672, R"~(sector-granular reconstruction (3 of 3 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from Q))~", R"~(sha256)~", nullptr,
     {},
     {{0, 12288}},
     {{0, 12288, 'V'}}},
    {"z2_beyond", 4, 2, 12, 9, 32, 16u, {0, 1, 2}, {}, {}, "none",
     "4b23847524a92b8ccb1b7f93e81424b33f17241d179954aa4b2d1edf8f6d4767", "292960b9c50c9a5d6367233f6a35963eb30920171006770e3efea17d269fd3f8", 131072, nullptr, nullptr, nullptr,
     {{65536, 65536, R"~(sector 0+ of data column devidx 0: 3 columns unavailable in this row (devidx [0, 1, 2]) exceeds this vdev's nparity (2) -- unrecoverable)~"}},
     {},
     {}},
    {"z3_absent_three_data", 7, 3, 12, 6, 8, 17u, {2, 3, 4}, {}, {}, "f4",
     "217cd438f8a958ce3d20b054971a9f37d53d6731c6e8467201531c012a6f7547", "217cd438f8a958ce3d20b054971a9f37d53d6731c6e8467201531c012a6f7547", 32768, R"~(sector-granular reconstruction (2 of 2 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from PQR))~", R"~(fletcher4)~", nullptr,
     {},
     {{0, 24576}},
     {{0, 24576, 'V'}}},
    {"z3_absent_three_data_noverify", 7, 3, 12, 6, 8, 17u, {2, 3, 4}, {}, {}, "none",
     "217cd438f8a958ce3d20b054971a9f37d53d6731c6e8467201531c012a6f7547", "217cd438f8a958ce3d20b054971a9f37d53d6731c6e8467201531c012a6f7547", 32768, R"~(sector-granular reconstruction (2 of 2 sector positions rebuilt, 0 unsolvable); no block checksum given; unverified: 2 of 2 rebuilt sector positions had a single reconstruction and nothing to compare it with)~", nullptr, nullptr,
     {},
     {{0, 24576}},
     {{0, 4096, 'S'}, {8192, 4096, 'S'}, {16384, 4096, 'S'}, {4096, 4096, 'S'}, {12288, 4096, 'S'}, {20480, 4096, 'S'}}},
    {"z3_zero_size_absent_quirk", 7, 3, 12, 6, 9, 17u, {2, 3, 4}, {}, {}, "f4",
     "3f72fdc56493c7144bcfef43744e986a2ed4c3bf385115ebb97e98d731f46ca5", "3f72fdc56493c7144bcfef43744e986a2ed4c3bf385115ebb97e98d731f46ca5", 36864, R"~(sector-granular reconstruction (3 of 3 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from P/PQR))~", R"~(fletcher4)~", nullptr,
     {},
     {{0, 28672}},
     {{0, 28672, 'V'}}},
    {"z3_absent_pq_one_data_uses_r", 6, 3, 12, 0, 12, 18u, {0, 1, 3}, {}, {}, "f4",
     "1baac59e2ae8c62230b44ffb8a24532d24b95b454bf620362c0ffd972a249e8a", "1baac59e2ae8c62230b44ffb8a24532d24b95b454bf620362c0ffd972a249e8a", 49152, R"~(sector-granular reconstruction (4 of 4 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from R))~", R"~(fletcher4)~", nullptr,
     {},
     {{0, 16384}},
     {{0, 16384, 'V'}}},
    {"z3_absent_pq_one_data_noverify", 6, 3, 12, 0, 12, 18u, {0, 1, 3}, {}, {}, "none",
     "1baac59e2ae8c62230b44ffb8a24532d24b95b454bf620362c0ffd972a249e8a", "1baac59e2ae8c62230b44ffb8a24532d24b95b454bf620362c0ffd972a249e8a", 49152, R"~(sector-granular reconstruction (4 of 4 sector positions rebuilt, 0 unsolvable); no block checksum given; unverified: 4 of 4 rebuilt sector positions had a single reconstruction and nothing to compare it with)~", nullptr, nullptr,
     {},
     {{0, 16384}},
     {{0, 4096, 'S'}, {4096, 4096, 'S'}, {8192, 4096, 'S'}, {12288, 4096, 'S'}}},
    {"z3_absent_p_two_data", 5, 3, 9, 4, 2, 19u, {4, 2, 3}, {}, {}, "none",
     "d520f4fe0f44ca74a38598af125bb2d38a75fbe2210e40a709e6fe1e3377c397", "d520f4fe0f44ca74a38598af125bb2d38a75fbe2210e40a709e6fe1e3377c397", 1024, R"~(sector-granular reconstruction (1 of 1 sector positions rebuilt, 0 unsolvable); no block checksum given; unverified: 1 of 1 rebuilt sector positions had a single reconstruction and nothing to compare it with)~", nullptr, nullptr,
     {},
     {{0, 1024}},
     {{0, 512, 'S'}, {512, 512, 'S'}}},
    {"z3_beyond", 7, 3, 12, 6, 9, 20u, {0, 1, 2, 3}, {}, {}, "none",
     "9fcf0c5e4da4ff5eb564e589c7df2375938171e62273a796ca6f6229d8241baf", "0bb8dae5fa62bf85356bc7da7fd5246e57dc4be46fb23c1547a6cdd45d54ab37", 36864, R"~(sector-granular reconstruction (1 of 3 sector positions rebuilt, 2 unsolvable); no block checksum given; unverified: 1 of 1 rebuilt sector positions had a single reconstruction and nothing to compare it with)~", nullptr, nullptr,
     {{0, 8192, R"~(sector 0+ of data column devidx 2: 4 columns unavailable in this row (devidx [0, 1, 2, 3]) exceeds this vdev's nparity (3) -- unrecoverable)~"}, {12288, 8192, R"~(sector 0+ of data column devidx 3: 4 columns unavailable in this row (devidx [0, 1, 2, 3]) exceeds this vdev's nparity (3) -- unrecoverable)~"}},
     {{8192, 4096}},
     {{8192, 4096, 'S'}}},
    {"z2_badcol_data", 6, 2, 12, 11, 8, 21u, {}, {{2, 0, 8192}, {3, 0, 8192}}, {}, "none",
     "5dd5adba566a76016c9de365988f46dc8a426fd686ab5d40a04cd5db4b871778", "5dd5adba566a76016c9de365988f46dc8a426fd686ab5d40a04cd5db4b871778", 32768, R"~(sector-granular reconstruction (2 of 2 sector positions rebuilt, 0 unsolvable); no block checksum given; unverified: 2 of 2 rebuilt sector positions had a single reconstruction and nothing to compare it with)~", nullptr, nullptr,
     {},
     {{0, 16384}},
     {{0, 4096, 'S'}, {8192, 4096, 'S'}, {4096, 4096, 'S'}, {12288, 4096, 'S'}}},
    {"z3_badcol_pq_data", 8, 3, 9, 2, 13, 22u, {}, {{0, 0, 1024}, {1, 0, 1024}, {5, 0, 1024}}, {}, "sha",
     "133ee7305e8e7a10bd92c1d386a8c670aa958fc77bcc1e991cd1fd7b9928b8b4", "133ee7305e8e7a10bd92c1d386a8c670aa958fc77bcc1e991cd1fd7b9928b8b4", 6656, R"~(sector-granular reconstruction (2 of 3 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from R))~", R"~(sha256)~", nullptr,
     {},
     {{3072, 1024}},
     {{3072, 1024, 'V'}}},
    {"z2_sectors_three_cols", 4, 2, 12, 9, 32, 23u, {}, {{2, 0, 4096}, {3, 4096, 8192}, {0, 8192, 12288}}, {}, "f4",
     "4fbc2efc94b605c075c6f51fb4f223418eeadb4235cc7e96b6c3cad0620a97ed", "4fbc2efc94b605c075c6f51fb4f223418eeadb4235cc7e96b6c3cad0620a97ed", 131072, R"~(sector-granular reconstruction (2 of 16 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from P))~", R"~(fletcher4)~", nullptr,
     {},
     {{0, 4096}, {69632, 4096}},
     {{0, 4096, 'V'}, {69632, 4096, 'V'}}},
    {"z2_sectors_unsolvable", 4, 2, 12, 9, 32, 24u, {}, {{1, 0, 4096}, {2, 0, 4096}, {3, 0, 4096}}, {}, "f4",
     "514cffd9b7be4fa6e0ae0c8685399ec9477e96b70e98332104b86fc30e536020", "03acfc6e1c279ca731732074c11c6a9e26f5ec717f288303518fc388e0d055ce", 131072, nullptr, nullptr, nullptr,
     {{0, 4096, R"~(sector 0+ of data column devidx 3: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable)~"}, {65536, 4096, R"~(sector 0+ of data column devidx 0: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable)~"}},
     {},
     {}},
    {"z1_sectors_unsolvable", 3, 1, 12, 0, 6, 25u, {}, {{1, 4096, 8192}, {2, 4096, 8192}}, {}, "none",
     "e7be7d81ea2c082d4dc739f886e57770220d8ffe913da38fe2a9d3059dfbe284", "153e03f2a14f95dfd0bb45fd534b956ef4117460cf98390d0a4568669b62af9d", 24576, nullptr, nullptr, nullptr,
     {{4096, 4096, R"~(sector 1+ of data column devidx 1: 2 columns unavailable in this row (devidx [1, 2]) exceeds this vdev's nparity (1) -- unrecoverable)~"}, {16384, 4096, R"~(sector 1+ of data column devidx 2: 2 columns unavailable in this row (devidx [1, 2]) exceeds this vdev's nparity (1) -- unrecoverable)~"}},
     {},
     {}},
    {"z2_piece_one", 4, 2, 12, 0, 32, 26u, {}, {{2, 1024, 1536}}, {}, "none",
     "969e40549b1d579ffdda4ec5ffbfdb6813a5e1584d1a99f3f6217348a51386f8", "969e40549b1d579ffdda4ec5ffbfdb6813a5e1584d1a99f3f6217348a51386f8", 131072, R"~(sector-granular reconstruction (1 of 16 sector positions rebuilt, 0 unsolvable); no block checksum given; every rebuilt sector cross-checked between parities, all agree)~", nullptr, nullptr,
     {},
     {{1024, 512}},
     {{1024, 512, 'X'}}},
    {"z2_piece_two_cols", 4, 2, 12, 0, 32, 27u, {}, {{2, 1024, 1536}, {3, 1024, 2048}}, {}, "f4",
     "77ce7ad82ac7ce01844771926834f129e7ca5c12dfd853be0cf074ab0f3211a7", "77ce7ad82ac7ce01844771926834f129e7ca5c12dfd853be0cf074ab0f3211a7", 131072, R"~(sector-granular reconstruction (1 of 16 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from PQ))~", R"~(fletcher4)~", nullptr,
     {},
     {{1024, 512}, {66560, 1024}},
     {{1024, 512, 'V'}, {66560, 1024, 'V'}}},
    {"z1_piece_single_parity", 3, 1, 12, 5, 3, 28u, {}, {{1, 512, 1024}}, {}, "none",
     "081755b27fbb2e08623014786a2bd8cd00dd661e27d160b328021a013c9d9f87", "081755b27fbb2e08623014786a2bd8cd00dd661e27d160b328021a013c9d9f87", 12288, R"~(sector-granular reconstruction (1 of 2 sector positions rebuilt, 0 unsolvable); no block checksum given; every rebuilt sector cross-checked between parities, all agree)~", nullptr, nullptr,
     {},
     {{512, 512}},
     {{512, 512, 'X'}}},
    {"z1_piece_stale_p", 3, 1, 12, 5, 3, 29u, {}, {{1, 512, 1024}}, {{0, 0, 4096}}, "none",
     "f16b026b856a6ec253820ef4d4be72b3fbba0ae6a08cfe5a2091327bd6bcb91d", "e3978808f16960ddf8597790a5c751d85465655e74537335f2edd55a634842ff", 12288, R"~(sector-granular reconstruction (1 of 2 sector positions rebuilt, 0 unsolvable); no block checksum given; 1 of 1 rebuilt sector positions have disagreeing parity rebuilds and are withheld)~", nullptr, nullptr,
     {{512, 512, R"~(parity_inconsistent: sector 0+ of data column devidx 0: P rebuild disagrees with the directly read bytes of the same sector)~"}},
     {},
     {}},
    {"z3_piece", 7, 3, 12, 6, 9, 30u, {}, {{3, 2048, 2560}}, {}, "none",
     "d62e42477b9e4d0a9f900d2ff938674de388c59523ae8c42caf83ac6e093993c", "d62e42477b9e4d0a9f900d2ff938674de388c59523ae8c42caf83ac6e093993c", 36864, R"~(sector-granular reconstruction (1 of 3 sector positions rebuilt, 0 unsolvable); no block checksum given; every rebuilt sector cross-checked between parities, all agree)~", nullptr, nullptr,
     {},
     {{2048, 512}},
     {{2048, 512, 'X'}}},
    {"z2_stale_p_f4", 4, 2, 12, 0, 32, 31u, {}, {{2, 0, 4096}}, {{0, 0, 4096}}, "f4",
     "49a2262b25c9ea3d67d82664025d566ef7fd8951c9caf9136a511c0c4ac83d4a", "49a2262b25c9ea3d67d82664025d566ef7fd8951c9caf9136a511c0c4ac83d4a", 131072, R"~(sector-granular reconstruction (1 of 16 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from Q))~", R"~(fletcher4)~", nullptr,
     {},
     {{0, 4096}},
     {{0, 4096, 'V'}}},
    {"z2_stale_p_noverify", 4, 2, 12, 0, 32, 31u, {}, {{2, 0, 4096}}, {{0, 0, 4096}}, "none",
     "70fd172613e8286b98fcc5cbceaf6eb279273eefc9cf790f84730faa241edd2a", "49a2262b25c9ea3d67d82664025d566ef7fd8951c9caf9136a511c0c4ac83d4a", 131072, R"~(sector-granular reconstruction (1 of 16 sector positions rebuilt, 0 unsolvable); no block checksum given; 1 of 1 rebuilt sector positions have disagreeing parity rebuilds and are withheld)~", nullptr, nullptr,
     {{0, 4096, R"~(parity_inconsistent: sector 0+ of data column devidx 2: P and Q rebuilds disagree)~"}},
     {},
     {}},
    {"z2_stale_pq_f4", 4, 2, 12, 0, 32, 32u, {}, {{2, 0, 4096}}, {{0, 0, 4096}, {1, 0, 4096}}, "f4",
     "d3ff0b2cc62fad4828a9d6989099f7781db66a23ea65f04723f1b51cba14962d", "b1de4c8dd2849f98509798aeacdd31c7eb1f70d01dee92a77e2b2841cc07afa7", 131072, R"~(sector-granular reconstruction (1 of 16 sector positions rebuilt, 0 unsolvable); block checksum matches no reconstruction (tried P, Q); rebuilt sectors withheld)~", nullptr, nullptr,
     {{0, 4096, R"~(rebuild_cksum_mismatch: sector 0+ of data column devidx 2: the block checksum matches no reconstruction (tried P, Q))~"}},
     {},
     {}},
    {"z1_stale_p_f4", 3, 1, 12, 5, 3, 33u, {}, {{2, 0, 4096}}, {{0, 0, 4096}}, "f4",
     "03d58ca6e7929abe0f30032ed1c61ef7dac79876785b8009db0496b456a3d018", "e66db084c636ccda64e25735c537aa17d202b3be99e6cd8748bb53e0ce5429c9", 12288, R"~(sector-granular reconstruction (1 of 2 sector positions rebuilt, 0 unsolvable); block checksum matches no reconstruction (tried P); rebuilt sectors withheld)~", nullptr, nullptr,
     {{8192, 4096, R"~(rebuild_cksum_mismatch: sector 0+ of data column devidx 1: the block checksum matches no reconstruction (tried P))~"}},
     {},
     {}},
    {"z1_stale_p_noverify", 3, 1, 12, 5, 3, 33u, {}, {{2, 0, 4096}}, {{0, 0, 4096}}, "none",
     "88e24db4e2f822ef678cc6346bb49331931afea1bea318a60865a3faedee16bd", "e66db084c636ccda64e25735c537aa17d202b3be99e6cd8748bb53e0ce5429c9", 12288, R"~(sector-granular reconstruction (1 of 2 sector positions rebuilt, 0 unsolvable); no block checksum given; unverified: 1 of 1 rebuilt sector positions had a single reconstruction and nothing to compare it with)~", nullptr, nullptr,
     {},
     {{8192, 4096}},
     {{8192, 4096, 'S'}}},
    {"z3_stale_p_sha", 6, 3, 12, 0, 12, 34u, {}, {{4, 0, 4096}}, {{0, 0, 4096}}, "sha",
     "ada0893f7d59ecfbe77dc984a2ed33ce52627bd715992c7c81d430ffc8a586f3", "ada0893f7d59ecfbe77dc984a2ed33ce52627bd715992c7c81d430ffc8a586f3", 49152, R"~(sector-granular reconstruction (1 of 4 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from Q))~", R"~(sha256)~", nullptr,
     {},
     {{16384, 4096}},
     {{16384, 4096, 'V'}}},
    {"z2_cksum_wrong", 5, 2, 12, 3, 7, 35u, {0}, {}, {}, "wrong",
     "e2cc882994022f3c3c0078006f0b82fb94642344ca929769b0c45a86331c6afb", "34e2255b59f1f26325443dc59bc366b97566ab257c74598135e835bccdf545b4", 28672, R"~(sector-granular reconstruction (3 of 3 sector positions rebuilt, 0 unsolvable); block checksum matches no reconstruction (tried P, Q); rebuilt sectors withheld)~", nullptr, nullptr,
     {{0, 12288, R"~(rebuild_cksum_mismatch: sector 0+ of data column devidx 0: the block checksum matches no reconstruction (tried P, Q))~"}},
     {},
     {}},
    {"z2_cksum_unknown", 5, 2, 12, 3, 7, 36u, {0}, {}, {}, "unknown",
     "c698898c331777093e62bd9bc7fe53aa5ac34e02e2a01d2021dd938bc7fa4c6c", "c698898c331777093e62bd9bc7fe53aa5ac34e02e2a01d2021dd938bc7fa4c6c", 28672, R"~(sector-granular reconstruction (3 of 3 sector positions rebuilt, 0 unsolvable); block checksum algorithm unknown; every rebuilt sector cross-checked between parities, all agree)~", nullptr, nullptr,
     {},
     {{0, 12288}},
     {{0, 4096, 'X'}, {4096, 4096, 'X'}, {8192, 4096, 'X'}}},
    {"z2_cksum_not_computable", 4, 2, 12, 9, 32, 37u, {}, {{1, 0, 4096}, {2, 0, 4096}, {3, 0, 4096}, {2, 8192, 12288}}, {}, "f4",
     "27f779a7ce73d7b22b0f04b8c479aa748627643b51ebfde8bcd4dc50c089bee8", "35efa391d1279f7267da5b1606333e2e737deff731b899d64f50500d9c1cc9a6", 131072, R"~(sector-granular reconstruction (1 of 16 sector positions rebuilt, 1 unsolvable); block checksum not computable (1 sector positions unsolvable); every rebuilt sector cross-checked between parities, all agree)~", nullptr, nullptr,
     {{0, 4096, R"~(sector 0+ of data column devidx 3: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable)~"}, {65536, 4096, R"~(sector 0+ of data column devidx 0: 3 columns unavailable in this row (devidx [0, 2, 3]) exceeds this vdev's nparity (2) -- unrecoverable)~"}},
     {{8192, 4096}},
     {{8192, 4096, 'X'}}},
    {"z2_cksum_sha", 6, 2, 9, 1, 1, 38u, {3}, {}, {}, "sha",
     "46f5fd84931056fc62a43f15db64d885ded3bd59bfb81b7e0c6332031a94f5dd", "46f5fd84931056fc62a43f15db64d885ded3bd59bfb81b7e0c6332031a94f5dd", 512, R"~(sector-granular reconstruction (1 of 1 sector positions rebuilt, 0 unsolvable); block checksum verified (reconstruction from P))~", R"~(sha256)~", nullptr,
     {},
     {{0, 512}},
     {{0, 512, 'V'}}},
    {"z2_zero_size_absent_raises", 6, 2, 12, 0, 9, 39u, {4}, {}, {}, "none",
     "f494e65ed8048d27858a49601b5da3bd434ad7e1aab107b1e418726d8e62468f", "f494e65ed8048d27858a49601b5da3bd434ad7e1aab107b1e418726d8e62468f", 36864, R"~(sector-granular reconstruction (2 of 3 sector positions rebuilt, 0 unsolvable); no block checksum given; every rebuilt sector cross-checked between parities, all agree)~", nullptr, nullptr,
     {},
     {{20480, 8192}},
     {{20480, 4096, 'X'}, {24576, 4096, 'X'}}},
    {"z2_literal", 4, 2, 12, 9, 32, 40u, {}, {}, {}, "f4",
     "63ddef8f4cf03c8d553c4a7ba7be1517bd2297da91ba9ee9c0f3c1ec09ea49a6", "63ddef8f4cf03c8d553c4a7ba7be1517bd2297da91ba9ee9c0f3c1ec09ea49a6", 131072, nullptr, nullptr, nullptr,
     {},
     {},
     {}},
    {"z2_absent_parity_only", 4, 2, 12, 9, 32, 41u, {1}, {}, {}, "f4",
     "2fe0245c6ee8f71d06d27ee4f8444c4b3325c2652bb805fd8a4cce59755f9b5e", "2fe0245c6ee8f71d06d27ee4f8444c4b3325c2652bb805fd8a4cce59755f9b5e", 131072, nullptr, nullptr, nullptr,
     {},
     {},
     {}},
    };
    return f;
}

/* run one fixture's inputs through the C++ solver */
struct Built {
    RaidzMap rmap;
    std::map<int, Bytes> bufs;
    Bytes truth;
    Children children;
    std::unique_ptr<BlkptrVerifier> verify;
};

Built build_fixture(const Fixture &fx) {
    Built b;
    const uint64_t sec = uint64_t(1) << fx.ashift;
    b.rmap = compute_row_map(fx.off_s * sec, fx.size_s * sec, fx.ashift, fx.dcols, fx.nparity);
    b.bufs = build_children(b.rmap, sec, fx.seed);
    b.truth = truth_of(b.rmap, b.bufs);
    for (const auto &s : fx.stale) {
        const auto &c = b.rmap.columns[size_t(s.mi)];
        for (uint64_t x = c.offset + s.lo; x < c.offset + s.hi; x++)
            b.bufs[c.devidx][x] ^= 0x5A;
    }
    std::map<int, std::vector<std::pair<uint64_t, uint64_t>>> bad;
    for (const auto &t : fx.bad) {
        const auto &c = b.rmap.columns[size_t(t.mi)];
        bad[c.devidx].emplace_back(c.offset + t.lo, c.offset + t.hi);
    }
    for (const auto &kv : b.bufs)
        if (std::find(fx.absent.begin(), fx.absent.end(), kv.first) == fx.absent.end())
            b.children[kv.first] = std::make_shared<FlakySource>(kv.second, bad[kv.first]);
    const std::string vk = fx.vkind;
    if (vk == "f4")
        b.verify = make_blkptr_verifier(fletcher4(b.truth.data(), b.truth.size()));
    else if (vk == "sha")
        b.verify = make_blkptr_verifier(sha256_words(b.truth.data(), b.truth.size()));
    else if (vk == "wrong")
        b.verify = make_blkptr_verifier(CksumWords{1, 2, 3, 4});
    else if (vk == "unknown")
        b.verify = make_blkptr_verifier(fletcher4(b.truth.data(), b.truth.size()), std::vector<std::string>{});
    return b;
}

char verdict_char(Verdict v) {
    return v == Verdict::BlockChecksumVerified ? 'V' : v == Verdict::ParityCrossCheckAgrees ? 'X' : 'S';
}

/* every subset of size k of v */
void subsets(const std::vector<int> &v, size_t k, const std::function<void(const std::vector<int> &)> &f) {
    std::vector<int> cur;
    std::function<void(size_t)> rec = [&](size_t i) {
        if (cur.size() == k) {
            f(cur);
            return;
        }
        for (size_t j = i; j < v.size(); j++) {
            cur.push_back(v[j]);
            rec(j + 1);
            cur.pop_back();
        }
    };
    rec(0);
}

std::string tmpdir() {
    const char *t = std::getenv("RAID_TEST_TMPDIR");
    return t && *t ? t : ".";
}

} // namespace

TEST_CASE("compute_row_map / compute_row_asize match vdev_raidz_map_alloc (Dissect extension vectors)", "[zfs]") {
    auto cols = [](const RaidzMap &m) {
        std::vector<std::array<uint64_t, 4>> v;
        for (const auto &c : m.columns)
            v.push_back({uint64_t(c.map_index), uint64_t(c.devidx), c.offset, c.size});
        return v;
    };
    using V = std::vector<std::array<uint64_t, 4>>;
    CHECK(cols(compute_row_map(36864, 131072, 12, 4, 2)) == V{{0, 1, 8192, 65536}, {1, 2, 8192, 65536}, {2, 3, 8192, 65536}, {3, 0, 12288, 65536}});
    CHECK(cols(compute_row_map(20480, 12288, 12, 3, 1)) == V{{0, 2, 4096, 8192}, {1, 0, 8192, 8192}, {2, 1, 8192, 4096}});
    CHECK(cols(compute_row_map(24576, 36864, 12, 7, 3)) ==
          V{{0, 6, 0, 12288}, {1, 0, 4096, 12288}, {2, 1, 4096, 12288}, {3, 2, 4096, 12288}, {4, 3, 4096, 8192}, {5, 4, 4096, 8192}, {6, 5, 4096, 8192}});
    CHECK(cols(compute_row_map(512, 512, 9, 6, 2)) == V{{0, 1, 0, 512}, {1, 2, 0, 512}, {2, 3, 0, 512}});
    const auto m = compute_row_map(24576, 36864, 12, 7, 3);
    CHECK(m.parity_columns().size() == 3);
    CHECK(m.data_columns().size() == 4);
    CHECK(compute_row_asize(131072, 12, 4, 2) == 270336); /* the c4_zfs_raidz2 128 KiB record stride */
    CHECK(compute_row_asize(36864, 12, 7, 3) == 81920);
    CHECK(compute_row_asize(512, 9, 6, 2) == 1536);
    auto what = [](std::function<void()> f) {
        try {
            f();
        } catch (const RAIDZError &e) {
            return std::string(e.what());
        }
        return std::string("<no error>");
    };
    CHECK(what([] { compute_row_map(4097, 4096, 12, 4, 2); }) ==
          "offset (4097) and size (4096) must both be multiples of the sector size (4096) -- unaligned RAIDZ reads are "
          "not supported by this phase-1 implementation");
    CHECK(what([] { compute_row_map(0, 4096, 12, 4, 4); }) == "Invalid nparity: 4");
    CHECK(what([] { compute_row_map(0, 4096, 12, 3, 0); }) == "Invalid nparity: 0");
    CHECK(what([] { compute_row_map(0, 0, 12, 4, 2); }) == "Zero-length RAIDZ row (size must be > 0)");
    CHECK(what([] { compute_row_map(0, 4096, 12, 2, 2); }) == "dcols (2) must be > nparity (2)");
}

TEST_CASE("compute_row_map: RAID-Z1 swaps map columns 0 and 1 at vdev offsets with bit 20 set", "[zfs]") {
    /* OpenZFS vdev_raidz_map_alloc(), `rr_firstdatacol == 1 && (io_offset & (1ULL << 20))`:
     * rc_devidx / rc_offset of columns 0 (P) and 1 (D0) trade places; sizes and map indices stay.
     * 0x122000 = the first failing bigfile.bin DVA of c4_zfs_raidz1/clean_bigfile before the fix. */
    auto cols = [](const RaidzMap &m) {
        std::vector<std::array<uint64_t, 4>> v;
        for (const auto &c : m.columns)
            v.push_back({uint64_t(c.map_index), uint64_t(c.devidx), c.offset, c.size});
        return v;
    };
    using V = std::vector<std::array<uint64_t, 4>>;
    CHECK(cols(compute_row_map(0x122000, 131072, 12, 4, 1)) ==
          V{{0, 3, 294912, 45056}, {1, 2, 294912, 45056}, {2, 0, 299008, 45056}, {3, 1, 299008, 40960}});
    /* bit 20 clear: the plain rotation */
    CHECK(cols(compute_row_map(0x22000, 131072, 12, 4, 1)) ==
          V{{0, 2, 32768, 45056}, {1, 3, 32768, 45056}, {2, 0, 36864, 45056}, {3, 1, 36864, 40960}});
    /* a short row (q == 0, bc == r + 1 == 2 columns) swaps too */
    CHECK(cols(compute_row_map(0x100000, 4096, 12, 4, 1)) == V{{0, 1, 262144, 4096}, {1, 0, 262144, 4096}});
    /* nparity 2 / 3 never swap */
    CHECK(cols(compute_row_map(0x122000, 131072, 12, 4, 2)).at(0) == std::array<uint64_t, 4>{0, 2, 294912, 65536});
    CHECK(cols(compute_row_map(0x100000, 12288, 12, 5, 3)).at(0)[1] == 1); /* f = 256 % 5; swapped it would be 2 */
}

TEST_CASE("ZFS GF(2^8): vdev_raidz_pow2/log2 tables, generator 2, polynomial 0x11d", "[zfs]") {
    CHECK(gf_exp2(0) == 1);
    CHECK(gf_exp2(8) == 0x1d);
    CHECK(gf_exp2(255) == 1);
    CHECK(gf_exp2(-1) == gf_exp2(254));
    for (int a = 1; a < 256; a++) {
        CHECK(gf_mul(uint8_t(a), gf_div(1, uint8_t(a))) == 1);
        /* MUL2 of the real source: (a << 1) ^ (0x1d if a & 0x80) */
        CHECK(gf_mul(uint8_t(a), 2) == uint8_t(((a << 1) ^ ((a & 0x80) ? 0x1d : 0)) & 0xff));
    }
    CHECK(gf_mul(0, 7) == 0);
    CHECK_THROWS_AS(gf_div(3, 0), RAIDZError);
}

TEST_CASE("fletcher4, sha256, zio_checksum_matches, calibration, make_blkptr_verifier", "[zfs]") {
    const uint8_t w[12] = {1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0};
    CHECK(fletcher4(w, 12) == CksumWords{6, 10, 15, 21});
    CHECK_THROWS_AS(fletcher4(w, 5), std::invalid_argument);
    const std::string abc = "abc";
    CHECK(hex32(sha256(reinterpret_cast<const uint8_t *>(abc.data()), 3)) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hex32(sha256(nullptr, 0)) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    Bytes big(1000);
    for (size_t i = 0; i < big.size(); i++)
        big[i] = uint8_t(i * 7);
    CHECK(sha256_words(big.data(), 56)[0] == [&] {
        const auto d = sha256(big.data(), 56);
        uint64_t v = 0;
        for (int k = 0; k < 8; k++)
            v = v << 8 | d[size_t(k)];
        return v;
    }());
    const CksumWords f4 = fletcher4(big.data(), big.size());
    const CksumWords sh = sha256_words(big.data(), big.size());
    CHECK(zio_checksum_matches(big.data(), big.size(), f4) == std::optional<std::string>("fletcher4"));
    CHECK(zio_checksum_matches(big.data(), big.size(), sh) == std::optional<std::string>("sha256"));
    CHECK(!zio_checksum_matches(big.data(), big.size(), sh, {"fletcher4"}));
    CHECK(!zio_checksum_matches(big.data(), 999, f4)); /* not a multiple of 4: fletcher4 not tried */
    CHECK(calibrate_checksum_algorithms({{big, sh}, {big, f4}}) == std::vector<std::string>{"fletcher4", "sha256"});
    CHECK(calibrate_checksum_algorithms({{big, CksumWords{1, 2, 3, 4}}}).empty());
    CHECK(calibrate_checksum_algorithms({}).empty());
    auto v = make_blkptr_verifier(f4);
    CHECK(v->verify(big.data(), big.size()) == std::optional<bool>(true));
    CHECK(v->matched == std::optional<std::string>("fletcher4"));
    CHECK(v->verify(big.data(), 996) == std::optional<bool>(false));
    CHECK(!v->matched);
    auto u = make_blkptr_verifier(f4, std::vector<std::string>{});
    CHECK(!u->verify(big.data(), big.size()).has_value()); /* "cannot decide" */
    CHECK(!u->matched);
}

TEST_CASE("read_row_tolerant equals the Dissect extension on the oracle table", "[zfs]") {
    for (const auto &fx : fixtures()) {
        INFO(fx.name);
        Built b = build_fixture(fx);
        CHECK(sha_hex(b.truth) == fx.truth); /* inputs reproduced exactly (data and parity) */
        std::vector<std::pair<uint64_t, uint64_t>> served;
        const uint64_t sec = uint64_t(1) << fx.ashift;
        if (fx.raised) {
            try {
                read_row_tolerant(b.rmap, b.children, sec, b.verify.get(), &served);
                FAIL("expected RAIDZError");
            } catch (const RAIDZError &e) {
                CHECK(std::string("RAIDZError: ") + e.what() == fx.raised);
            }
            continue;
        }
        RowResult r = read_row_tolerant(b.rmap, b.children, sec, b.verify.get(), &served);
        CHECK(sha_hex(r.data) == fx.sha);
        CHECK(r.data.size() == fx.n);
        CHECK((r.detail ? *r.detail : std::string("<None>")) == (fx.detail ? fx.detail : "<None>"));
        CHECK((b.verify && b.verify->matched ? *b.verify->matched : std::string("<None>")) ==
              (fx.matched ? fx.matched : "<None>"));
        REQUIRE(r.failures.size() == fx.fails.size());
        for (size_t i = 0; i < r.failures.size(); i++) {
            CHECK(r.failures[i].off == fx.fails[i].off);
            CHECK(r.failures[i].len == fx.fails[i].len);
            CHECK(r.failures[i].reason == fx.fails[i].reason);
        }
        REQUIRE(served.size() == fx.served.size());
        for (size_t i = 0; i < served.size(); i++) {
            CHECK(served[i].first == fx.served[i].off);
            CHECK(served[i].second == fx.served[i].len);
        }
        const auto labels = rebuilt_labels(r, served);
        REQUIRE(labels.size() == fx.labels.size());
        for (size_t i = 0; i < labels.size(); i++) {
            CHECK(labels[i].off == fx.labels[i].off);
            CHECK(labels[i].len == fx.labels[i].len);
            CHECK(verdict_char(labels[i].verdict) == fx.labels[i].v);
        }
    }
}

TEST_CASE("every 1..nparity column loss is recovered exactly; beyond nparity is reported exactly", "[zfs]") {
    struct Cfg {
        int dcols, nparity, ashift;
        uint64_t off_s, size_s;
    };
    /* sizes: multiples of ndata (no zero-size sub-columns: absent children allowed) and not */
    const std::vector<Cfg> cfgs = {{3, 1, 12, 0, 4},  {3, 1, 9, 5, 3},   {4, 1, 12, 7, 6},  {4, 2, 12, 9, 32},
                                   {4, 2, 9, 2, 5},   {5, 2, 12, 3, 9},  {6, 2, 12, 11, 8}, {6, 2, 9, 1, 1},
                                   {5, 3, 12, 4, 2},  {7, 3, 12, 6, 8},  {7, 3, 12, 6, 9},  {8, 3, 9, 2, 13},
                                   {6, 3, 12, 0, 12}};
    size_t n_cases = 0, n_r_used = 0;
    for (const auto &cf : cfgs) {
        const uint64_t sec = uint64_t(1) << cf.ashift;
        const RaidzMap rmap = compute_row_map(cf.off_s * sec, cf.size_s * sec, cf.ashift, cf.dcols, cf.nparity);
        auto bufs = build_children(rmap, sec, 1000 + cf.off_s * 31 + cf.size_s);
        const Bytes truth = truth_of(rmap, bufs);
        bool uniform = true;
        for (const auto &c : rmap.columns)
            uniform = uniform && c.size == rmap.columns[0].size;
        std::vector<int> mis;
        for (const auto &c : rmap.columns)
            mis.push_back(c.map_index);
        for (size_t k = 1; k <= size_t(cf.nparity) + 1; k++) {
            subsets(mis, k, [&](const std::vector<int> &lost) {
                for (int mode = 0; mode < 2; mode++) { /* 0: absent child, 1: whole column unreadable */
                    if (mode == 0 && !uniform)
                        continue; /* an absent child under a zero-size sub-column: not part of this sweep */
                    INFO("dcols " << cf.dcols << " nparity " << cf.nparity << " size " << cf.size_s << " mode " << mode);
                    Children ch;
                    std::set<int> lost_dev;
                    for (int mi : lost)
                        lost_dev.insert(rmap.columns[size_t(mi)].devidx);
                    for (const auto &kv : bufs) {
                        std::vector<std::pair<uint64_t, uint64_t>> bad;
                        if (lost_dev.count(kv.first)) {
                            if (mode == 0)
                                continue;
                            for (const auto &c : rmap.columns)
                                if (c.devidx == kv.first && c.size)
                                    bad.emplace_back(c.offset, c.offset + c.size);
                        }
                        ch[kv.first] = std::make_shared<FlakySource>(kv.second, bad);
                    }
                    auto ver = make_blkptr_verifier(fletcher4(truth.data(), truth.size()));
                    std::vector<std::pair<uint64_t, uint64_t>> served;
                    RowResult r = read_row_tolerant(rmap, ch, sec, ver.get(), &served);
                    n_cases++;
                    /* the lost data bytes */
                    std::vector<std::pair<uint64_t, uint64_t>> lost_data;
                    uint64_t pos = 0;
                    for (const auto &c : rmap.data_columns()) {
                        if (lost_dev.count(c.devidx) && c.size)
                            lost_data.emplace_back(pos, c.size);
                        pos += c.size;
                    }
                    if (k <= size_t(cf.nparity)) {
                        CHECK(r.data == truth);
                        CHECK(r.failures.empty());
                        if (!lost_data.empty()) {
                            REQUIRE(r.detail);
                            CHECK(r.detail->find("block checksum verified (reconstruction from ") != std::string::npos);
                            /* rebuilt_out is exactly the lost data bytes */
                            uint64_t sb = 0, lb = 0;
                            for (const auto &s : served)
                                sb += s.second;
                            for (const auto &l : lost_data)
                                lb += l.second;
                            CHECK(sb == lb);
                            if (r.detail->find("from R)") != std::string::npos ||
                                r.detail->find("R)") != std::string::npos)
                                n_r_used++;
                        } else {
                            CHECK(!r.detail);
                        }
                        /* the same row through read_row (children membership only) */
                        if (mode == 0)
                            CHECK(read_row(rmap, ch) == truth);
                    } else {
                        /* beyond nparity: a sector position is unsolvable iff its unreadable
                         * parities + unreadable data sectors exceed nparity; its data sectors are
                         * the failures, every other byte is served exactly */
                        uint64_t fb = 0;
                        for (const auto &f : r.failures)
                            fb += f.len;
                        int lost_par = 0;
                        for (const auto &c : rmap.parity_columns())
                            lost_par += lost_dev.count(c.devidx) ? 1 : 0;
                        uint64_t lb = 0, maxs = 0;
                        for (const auto &c : rmap.columns)
                            maxs = std::max(maxs, c.size);
                        for (uint64_t kk = 0; kk < maxs / sec; kk++) {
                            int md = 0;
                            for (const auto &c : rmap.data_columns())
                                md += (lost_dev.count(c.devidx) && c.size > kk * sec) ? 1 : 0;
                            if (lost_par + md > cf.nparity)
                                lb += uint64_t(md) * sec;
                        }
                        CHECK(fb == lb);
                        Bytes masked = truth;
                        for (const auto &f : r.failures)
                            std::fill(masked.begin() + long(f.off), masked.begin() + long(f.off + f.len), 0);
                        CHECK(r.data == masked);
                        if (mode == 0) {
                            CHECK_THROWS_AS(read_row(rmap, ch), RAIDZError);
                        }
                    }
                }
            });
        }
    }
    CHECK(n_cases > 500);
    CHECK(n_r_used > 0); /* RAID-Z3 rows recovered through R */
}

TEST_CASE("RAID-Z3: R is used when P and Q are gone; PQR solves three data columns", "[zfs]") {
    const uint64_t sec = 4096;
    const RaidzMap rmap = compute_row_map(0, 12 * sec, 12, 6, 3); /* devidx 0,1,2 = P,Q,R; 3,4,5 data */
    auto bufs = build_children(rmap, sec, 77);
    const Bytes truth = truth_of(rmap, bufs);
    auto run = [&](std::set<int> absent, bool with_ck) {
        Children ch;
        for (const auto &kv : bufs)
            if (!absent.count(kv.first))
                ch[kv.first] = std::make_shared<FlakySource>(kv.second, std::vector<std::pair<uint64_t, uint64_t>>{});
        auto v = make_blkptr_verifier(fletcher4(truth.data(), truth.size()));
        return read_row_tolerant(rmap, ch, sec, with_ck ? v.get() : nullptr);
    };
    auto r1 = run({0, 1, 4}, true);
    CHECK(r1.data == truth);
    CHECK(*r1.detail == "sector-granular reconstruction (4 of 4 sector positions rebuilt, 0 unsolvable); block checksum "
                        "verified (reconstruction from R)");
    auto r2 = run({0, 3, 4}, true);
    CHECK(r2.data == truth);
    CHECK(*r2.detail == "sector-granular reconstruction (4 of 4 sector positions rebuilt, 0 unsolvable); block checksum "
                        "verified (reconstruction from QR)");
    auto r3 = run({3, 4, 5}, false);
    CHECK(r3.data == truth);
    CHECK(*r3.detail == "sector-granular reconstruction (4 of 4 sector positions rebuilt, 0 unsolvable); no block checksum "
                        "given; unverified: 4 of 4 rebuilt sector positions had a single reconstruction and nothing to "
                        "compare it with");
    auto r4 = run({4}, false); /* one data column, three parities: P, Q and R rebuilds cross-checked */
    CHECK(r4.data == truth);
    CHECK(*r4.detail == "sector-granular reconstruction (4 of 4 sector positions rebuilt, 0 unsolvable); no block checksum "
                        "given; every rebuilt sector cross-checked between parities, all agree");
    for (const auto &l : rebuilt_labels(r4, {}))
        CHECK(l.verdict == Verdict::ParityCrossCheckAgrees);
    /* the whole-row verdict follows the same evidence */
    CHECK(row_verdict(r1) == Verdict::BlockChecksumVerified);
    CHECK(row_verdict(r3) == Verdict::UnverifiableRebuild);
    CHECK(row_verdict(r4) == Verdict::ParityCrossCheckAgrees);
    for (const auto &l : rebuilt_labels(r3, {}))
        CHECK(l.verdict == Verdict::UnverifiableRebuild);
}

namespace {

void put_le(Bytes &b, size_t off, uint64_t v, int n) {
    for (int i = 0; i < n; i++)
        b[off + size_t(i)] = uint8_t(v >> (8 * i));
}

/* a GPT member image file with one partition at LBA 2048 holding `vdev` at +4 MiB */
void write_member(const std::string &path, const Bytes &vdev, uint64_t part_bytes) {
    const uint64_t part_off = 2048 * 512;
    Bytes head(part_off, 0);
    std::memcpy(&head[512], "EFI PART", 8);
    put_le(head, 512 + 72, 2, 8);    /* entry LBA */
    put_le(head, 512 + 80, 128, 4);  /* entry count */
    put_le(head, 512 + 84, 128, 4);  /* entry size */
    for (int i = 0; i < 16; i++)
        head[1024 + size_t(i)] = uint8_t(0xA0 + i); /* type GUID: nonzero */
    put_le(head, 1024 + 32, 2048, 8);
    put_le(head, 1024 + 40, 2048 + part_bytes / 512 - 1, 8);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char *>(head.data()), long(head.size()));
    Bytes labels(4 * 1024 * 1024, 0);
    f.write(reinterpret_cast<const char *>(labels.data()), long(labels.size()));
    f.write(reinterpret_cast<const char *>(vdev.data()), long(vdev.size()));
    Bytes tail(part_bytes - labels.size() - vdev.size(), 0);
    f.write(reinterpret_cast<const char *>(tail.data()), long(tail.size()));
}

void write_mapfile(const std::string &path, uint64_t image_size, std::vector<std::pair<uint64_t, uint64_t>> bad) {
    std::sort(bad.begin(), bad.end());
    std::ostringstream m;
    m << "# Mapfile. Created by a test\n# current_pos  current_status  current_pass\n0x00000000     +               1\n"
      << "#      pos        size  status\n";
    uint64_t pos = 0;
    char buf[128];
    for (const auto &b : bad) {
        if (b.first > pos) {
            std::snprintf(buf, sizeof buf, "0x%08llx  0x%08llx  +\n", (unsigned long long)pos, (unsigned long long)(b.first - pos));
            m << buf;
        }
        std::snprintf(buf, sizeof buf, "0x%08llx  0x%08llx  -\n", (unsigned long long)b.first, (unsigned long long)(b.second - b.first));
        m << buf;
        pos = b.second;
    }
    std::snprintf(buf, sizeof buf, "0x%08llx  0x%08llx  +\n", (unsigned long long)pos, (unsigned long long)(image_size - pos));
    m << buf;
    std::ofstream(path) << m.str();
}

} // namespace

TEST_CASE("zfs_read_file: GPT members, ddrescue mapfiles, zdb block listing (block-listing path)", "[zfs]") {
    const int ashift = 12, dcols = 4, nparity = 2;
    const uint64_t sec = 4096, psize = 131072, asize = compute_row_asize(psize, ashift, dcols, nparity);
    const uint64_t vdev_bytes = 2 * 1024 * 1024, part_bytes = 8 * 1024 * 1024;
    const uint64_t part_off = 2048 * 512, base = part_off + 4 * 1024 * 1024;
    std::map<int, Bytes> vdev;
    SplitMix g(4242);
    for (int d = 0; d < dcols; d++) {
        vdev[d].resize(vdev_bytes);
        for (auto &x : vdev[d])
            x = uint8_t(g.next());
    }
    const int nblocks = 5;
    std::vector<RaidzMap> rows;
    Bytes truth;
    for (int i = 0; i < nblocks; i++) {
        rows.push_back(compute_row_map(uint64_t(i) * asize, psize, ashift, dcols, nparity));
        write_parity(rows.back(), vdev);
        const Bytes t = truth_of(rows.back(), vdev);
        truth.insert(truth.end(), t.begin(), t.end());
    }
    const uint64_t file_size = 4 * psize + 1000; /* the last block is clipped */
    truth.resize(file_size);
    /* damage: block 1 loses a data sector on two members (rebuilt, checksum-verified);
     * block 2 loses the same sector position on three columns (unsolvable) and another sector on
     * one column (rebuilt, the checksum cannot decide -> parity cross-check);
     * block 3 has no cksum in the listing (no verifier) and loses one data sector. */
    std::map<int, std::vector<std::pair<uint64_t, uint64_t>>> bad;
    auto kill = [&](int blk, int mi, uint64_t k, uint64_t lo = 0, uint64_t hi = 4096) {
        const auto &c = rows[size_t(blk)].columns[size_t(mi)];
        bad[c.devidx].emplace_back(base + c.offset + k * sec + lo, base + c.offset + k * sec + hi);
    };
    kill(1, 2, 3);
    kill(1, 3, 5);
    kill(2, 1, 0);
    kill(2, 2, 0);
    kill(2, 3, 0);
    kill(2, 2, 7, 1024, 1536); /* a 512-byte piece */
    kill(3, 3, 9);
    const std::string dir = tmpdir();
    std::vector<std::string> images, mapfiles;
    for (int d = 0; d < dcols; d++) {
        images.push_back(dir + "/zfs_test_disk" + std::to_string(d) + ".raw");
        write_member(images.back(), vdev[d], part_bytes);
        if (bad.count(d)) {
            mapfiles.push_back(dir + "/zfs_test_disk" + std::to_string(d) + ".map");
            write_mapfile(mapfiles.back(), part_off + part_bytes, bad[d]);
        } else {
            mapfiles.push_back("-");
        }
    }
    /* the listing: children in a shuffled image order, cksum words exact (several > 2^63) */
    const std::vector<int> image_of = {2, 0, 3, 1}; /* devidx -> image index */
    std::vector<std::string> imgs2(4), maps2(4);
    for (int d = 0; d < dcols; d++) {
        imgs2[size_t(image_of[size_t(d)])] = images[size_t(d)];
        maps2[size_t(image_of[size_t(d)])] = mapfiles[size_t(d)];
    }
    std::ostringstream js;
    js << "{\"ashift\": 12, \"ndisks\": 4, \"nparity\": 2, \"children\": [";
    for (int d = 0; d < dcols; d++)
        js << (d ? ", " : "") << "{\"devidx\": " << d << ", \"guid\": \"1\", \"image_index\": " << image_of[size_t(d)]
           << ", \"partition_offset\": 1048576}";
    js << "], \"vdev_type\": \"raidz\", \"file_size\": " << file_size << ", \"blocks\": [";
    bool any_big = false;
    for (int i = 0; i < nblocks; i++) {
        const Bytes t = truth_of(rows[size_t(i)], vdev);
        js << (i ? ", " : "") << "{\"file_off\": " << uint64_t(i) * psize << ", \"vdev\": 0, \"dva_offset\": "
           << uint64_t(i) * asize << ", \"asize\": " << asize << ", \"lsize\": 131072, \"psize\": " << psize
           << ", \"cksum\": ";
        if (i == 3) {
            js << "null";
        } else {
            const CksumWords w = fletcher4(t.data(), t.size());
            js << "[" << w[0] << ", " << w[1] << ", " << w[2] << ", " << w[3] << "]";
            for (auto x : w)
                any_big = any_big || x > uint64_t(INT64_MAX);
        }
        js << ", \"blkid\": " << i << "}";
    }
    js << "]}";
    REQUIRE(any_big);
    const std::string zb = dir + "/zfs_test_blocks.json";
    std::ofstream(zb) << js.str();

    Request req;
    req.format = "zfs";
    req.images = imgs2;
    req.mapfiles = maps2;
    req.zfs_blocks = zb;
    FileResult r = zfs_read_file(req);
    CHECK(r.reader_module == "tsk/raid/raidz.cpp");
    CHECK(r.evidence_file_size == file_size);
    CHECK(r.length_source == "object size from zdb over the same ddrescued images");
    REQUIRE(r.pr.data.size() == file_size);
    /* failures: block 2, sector 0 of its three damaged data... columns (only data columns count) */
    uint64_t fb = 0;
    for (const auto &f : r.pr.failures) {
        CHECK(f.reason.rfind("block 2: sector 0+ of data column devidx ", 0) == 0);
        CHECK(f.reason.find("3 columns unavailable in this row") != std::string::npos);
        fb += f.len;
    }
    CHECK(fb == 2 * sec); /* columns map 2 and 3 are data; map 1 is Q */
    Bytes masked = truth;
    for (const auto &f : r.pr.failures)
        std::fill(masked.begin() + long(f.off), masked.begin() + long(f.off + f.len), 0);
    CHECK(r.pr.data == masked);
    /* recovered: block 1 by checksum, block 2 by cross-check, block 3 single P/Q cross-check */
    std::map<Verdict, uint64_t> by;
    for (const auto &rb : r.pr.recovered)
        by[rb.verdict] += rb.len;
    CHECK(by[Verdict::BlockChecksumVerified] == 2 * sec);
    CHECK(by[Verdict::ParityCrossCheckAgrees] == 512 + sec);
    CHECK(r.stats.at("recovered_bytes").as_uint() == 2 * sec + 512 + sec);
    CHECK(r.stats.at("recovered_bytes_semantics").as_string() ==
          "rebuilt-and-served bytes only (read_row_tolerant rebuilt_out)");
    const Json &cal = r.stats.at("zfs_cksum_calibration");
    CHECK(cal.at("blocks_tried").as_int() == 4); /* blocks 0,1,2,4 carry cksums; 1 and 2 fail literally */
    CHECK(cal.at("literal_blocks").as_int() == 2);
    CHECK(cal.at("algorithms").size() == 1);
    CHECK(cal.at("verdict").as_string() == "calibrated");
    const Json &ck = r.stats.at("zfs_blkptr_cksum");
    CHECK(ck.at("blocks_with_cksum").as_int() == 4);
    CHECK(ck.at("rebuilt_blocks").as_int() == 3);
    CHECK(ck.at("verified").as_int() == 1);
    CHECK(ck.at("mismatch").as_int() == 0);
    CHECK(ck.at("unverified").as_int() == 2);
    CHECK(ck.at("fallback_parity_check").as_int() == 1);
    CHECK(ck.at("matched_algorithms").at("fletcher4").as_int() == 1);
    /* a read window caps the length, and the length source says so */
    req.read_window = 200000;
    FileResult w = zfs_read_file(req);
    CHECK(w.pr.data.size() == 200000);
    CHECK(w.length_source == "min(read window 200000, object size from zdb over the same ddrescued images = " +
                                 std::to_string(file_size) + ")");
    for (const auto &p : images)
        std::remove(p.c_str());
    for (const auto &p : mapfiles)
        if (p != "-")
            std::remove(p.c_str());
    std::remove(zb.c_str());
}

/* ------------------------------------------------------------------------------------------------
 * Whole-disk mode (zfs_open_volume): synthetic GPT members carrying real XDR vdev labels and
 * uberblock rings, the RaidzStream read over them (both stream versions), role placement by own
 * guid / by elimination, the L0 -> L1 fallback, the pool_guid safeguard, highest-txg uberblock,
 * and the oracle-addressed rows (--opt addresses). */

namespace {

/* an XDR packed nvlist encoder (the inverse of the reader's nvlist decoder) */
struct NvEnc {
    Bytes b;
    void u32(uint32_t v) {
        for (int k = 3; k >= 0; k--)
            b.push_back(uint8_t(v >> (8 * k)));
    }
    void u64(uint64_t v) {
        u32(uint32_t(v >> 32));
        u32(uint32_t(v));
    }
    void str(const std::string &s) {
        u32(uint32_t(s.size()));
        b.insert(b.end(), s.begin(), s.end());
        while (b.size() % 4)
            b.push_back(0);
    }
};
struct NvPair {
    std::string name;
    uint32_t type, nelem;
    Bytes value;
};
Bytes nv_body(const std::vector<NvPair> &pairs) {
    NvEnc e;
    e.u32(0); /* nvl_version */
    e.u32(1); /* nvl_nvflag */
    for (const auto &p : pairs) {
        NvEnc body;
        body.str(p.name);
        body.u32(p.type);
        body.u32(p.nelem);
        body.b.insert(body.b.end(), p.value.begin(), p.value.end());
        e.u32(uint32_t(body.b.size() + 8));
        e.u32(uint32_t(body.b.size() + 8));
        e.b.insert(e.b.end(), body.b.begin(), body.b.end());
    }
    e.u32(0);
    e.u32(0);
    return e.b;
}
NvPair nv_u64(const std::string &n, uint64_t v) {
    NvEnc e;
    e.u64(v);
    return {n, 8, 1, e.b};
}
NvPair nv_str(const std::string &n, const std::string &v) {
    NvEnc e;
    e.str(v);
    return {n, 9, 1, e.b};
}
NvPair nv_list(const std::string &n, const std::vector<NvPair> &l) { return {n, 19, 1, nv_body(l)}; }
NvPair nv_lists(const std::string &n, const std::vector<std::vector<NvPair>> &ls) {
    Bytes v;
    for (const auto &l : ls) {
        const Bytes x = nv_body(l);
        v.insert(v.end(), x.begin(), x.end());
    }
    return {n, 20, uint32_t(ls.size()), v};
}

const uint64_t POOL_GUID = 0xF00DCAFE12345678ULL;
uint64_t child_guid(int d) { return 1000 + uint64_t(d) * 7; }

/* one 256 KiB vdev label: the config nvlist at +16 KiB, the uberblock ring at +128 KiB */
Bytes make_label(int devidx, int dcols, int nparity, int ashift, uint64_t pool_guid, const std::vector<uint64_t> &txgs) {
    std::vector<std::vector<NvPair>> kids;
    for (int d = 0; d < dcols; d++)
        kids.push_back({nv_u64("id", uint64_t(d)), nv_u64("guid", child_guid(d)), nv_str("type", "disk")});
    const std::vector<NvPair> cfg = {
        nv_u64("version", 5000), nv_str("name", "tank"), nv_u64("pool_guid", pool_guid),
        nv_u64("top_guid", 77), /* a real label names its top-level vdev (= vdev_tree.guid) */
        nv_u64("guid", child_guid(devidx)),
        nv_list("vdev_tree", {nv_str("type", "raidz"), nv_u64("guid", 77), nv_u64("nparity", uint64_t(nparity)),
                              nv_u64("ashift", uint64_t(ashift)), nv_lists("children", kids)})};
    Bytes nv = {1, 1, 0, 0};
    const Bytes body = nv_body(cfg);
    nv.insert(nv.end(), body.begin(), body.end());
    Bytes label(256 * 1024, 0);
    std::copy(nv.begin(), nv.end(), label.begin() + 16 * 1024);
    const size_t slot = size_t(1) << ashift;
    for (size_t s = 0; s < txgs.size(); s++) {
        const size_t o = 128 * 1024 + s * slot;
        put_le(label, o, 0x00bab10c, 8);
        put_le(label, o + 8, 5000, 8);
        put_le(label, o + 16, txgs[s], 8);
        put_le(label, o + 24, 0xABCDEF, 8);
        put_le(label, o + 32, 1577836800 + txgs[s], 8);
    }
    return label;
}

/* a GPT member image: partition at LBA 2048 (part_bytes long), L0 / L1 at its start, vdev data at +4 MiB */
void write_pool_member(const std::string &path, const Bytes &vdev, uint64_t part_bytes, const Bytes &l0, const Bytes &l1) {
    write_member(path, vdev, part_bytes);
    std::fstream f(path, std::ios::binary | std::ios::in | std::ios::out);
    f.seekp(2048 * 512);
    f.write(reinterpret_cast<const char *>(l0.data()), long(l0.size()));
    f.write(reinterpret_cast<const char *>(l1.data()), long(l1.size()));
}

} // namespace

TEST_CASE("zfs_open_volume: labels, roles, uberblock, RaidzStream read (958286c and 03def6b)", "[zfs]") {
    const int ashift = 12, dcols = 4, nparity = 2;
    const uint64_t psize = 131072, asize = compute_row_asize(psize, ashift, dcols, nparity);
    const uint64_t vdev_bytes = 1024 * 1024, part_bytes = 8 * 1024 * 1024;
    const int nrows = 6;
    std::map<int, Bytes> vdev;
    SplitMix g(777);
    for (int d = 0; d < dcols; d++) {
        vdev[d].resize(vdev_bytes);
        for (auto &x : vdev[d])
            x = uint8_t(g.next());
    }
    std::vector<RaidzMap> rows;
    Bytes truth;
    for (int i = 0; i < nrows; i++) {
        rows.push_back(compute_row_map(uint64_t(i) * asize, psize, ashift, dcols, nparity));
        write_parity(rows.back(), vdev);
        const Bytes t = truth_of(rows.back(), vdev);
        truth.insert(truth.end(), t.begin(), t.end());
    }
    const std::string dir = tmpdir();
    /* devidx -> image file; disk 2's L0 is garbage (L1 is read), disk 1 has no readable label at all */
    std::vector<std::string> img(dcols);
    Bytes junk(256 * 1024, 0x5A);
    for (int d = 0; d < dcols; d++) {
        img[size_t(d)] = dir + "/zfs_vol_disk" + std::to_string(d) + ".raw";
        const std::vector<uint64_t> txgs = d == 3 ? std::vector<uint64_t>{4, 9, 6} : std::vector<uint64_t>{4, 5};
        Bytes good = make_label(d, dcols, nparity, ashift, POOL_GUID, txgs);
        Bytes none(256 * 1024, 0);
        if (d == 1)
            write_pool_member(img[size_t(d)], vdev[d], part_bytes, none, none);
        else if (d == 2)
            write_pool_member(img[size_t(d)], vdev[d], part_bytes, junk, good);
        else
            write_pool_member(img[size_t(d)], vdev[d], part_bytes, good, good);
    }
    /* Elimination check: disk 1 is placed by elimination. These synthetic members carry raw rows and labels but
     * no ZFS block tree, so no block checksum can confirm the placement: by default disk 1 is then read as
     * ABSENT (section "elimination check"); the sections below pin the unchecked placement through
     * --opt elimination_check=off. */
    std::string elim_check = "off";
    auto open = [&](std::vector<int> held, std::string stream = "958286c", std::string addresses = "") {
        Request req;
        req.format = "zfs";
        req.volume_mode = true;
        for (int i = int(held.size()) - 1; i >= 0; i--) /* image order is not role order */
            req.images.push_back(img[size_t(held[size_t(i)])]);
        req.opts["stream"] = stream;
        if (!elim_check.empty())
            req.opts["elimination_check"] = elim_check;
        if (addresses.empty())
            req.opts["size"] = std::to_string(uint64_t(nrows) * psize);
        else
            req.opts["addresses"] = addresses;
        return zfs_open_volume(req);
    };

    SECTION("all members: every byte, no failure, no rebuild; meta") {
        VolumeHandle h = open({0, 1, 2, 3});
        REQUIRE(h.volume->size() == truth.size());
        PartialRead pr = h.volume->read_partial(0, truth.size());
        CHECK(pr.data == truth);
        CHECK(pr.failures.empty());
        CHECK(pr.recovered.empty());
        CHECK(h.meta.at("geometry").at("dcols").as_int() == 4);
        CHECK(h.meta.at("geometry").at("type").as_string() == "raidz");
        CHECK(h.meta.at("pool_guid").as_string() == std::to_string(POOL_GUID));
        CHECK(h.meta.at("txg").as_uint() == 9);
        CHECK(h.meta.at("uberblock").at("devidx").as_int() == 3);
        CHECK(h.meta.at("uberblock").at("slot").as_int() == 1);
        const std::string lu = h.meta.at("provenance").at("label_used").as_string();
        CHECK(lu.find("disk 2: L1") != std::string::npos);
        CHECK(lu.find("disk 0: L0") != std::string::npos);
        const std::string rw = h.meta.at("provenance").at("role_source").as_string();
        CHECK(rw.find("BY ELIMINATION") != std::string::npos); /* disk 1 */
        CHECK(h.meta.at("roles").at("1").as_string() == img[1]);
        CHECK(h.meta.at("stream_class").as_string() == "RaidzStream");
    }
    SECTION("elimination check: the eliminated disk is unverifiable here, so it is read as absent; data exact") {
        elim_check = ""; /* the default: on */
        VolumeHandle h = open({0, 1, 2, 3});
        PartialRead pr = h.volume->read_partial(0, truth.size());
        CHECK(pr.data == truth);
        CHECK(pr.failures.empty());
        CHECK(!pr.recovered.empty()); /* disk 1's columns rebuilt from parity */
        CHECK(!h.meta.at("roles").has("1"));
        CHECK(h.meta.at("placed_by_elimination").size() == 0);
        const Json &ex = h.meta.at("excluded_inputs");
        REQUIRE(ex.size() == 1);
        INFO(h.meta.at("elimination_check").dump());
        CHECK(ex[0][1].as_string().rfind("eliminated_member_unverifiable(slot 1:", 0) == 0);
        CHECK(h.meta.at("elimination_check").at("verdict").as_string() == "unverifiable");
        CHECK(h.meta.at("elimination_check").at("action").as_string() == "treated_absent");
    }
    SECTION("nparity members absent: rebuilt rows, data exact, both stream versions") {
        for (const char *ver : {"958286c", "03def6b"}) {
            VolumeHandle h = open({0, 3}, ver);
            PartialRead pr = h.volume->read_partial(0, truth.size());
            CHECK(pr.data == truth);
            CHECK(pr.failures.empty());
            CHECK(!pr.recovered.empty());
            const Json &lay = h.meta.at("layers")[0];
            CHECK(lay.at("missing_roles").size() == 2);
        }
    }
    SECTION("beyond nparity: failures are exactly the absent data columns") {
        for (const char *ver : {"958286c", "03def6b"}) {
            VolumeHandle h = open({3}, ver);
            PartialRead pr = h.volume->read_partial(0, truth.size());
            Bytes want = truth;
            uint64_t expect_fail = 0;
            for (int i = 0; i < nrows; i++) {
                uint64_t pos = 0;
                for (const auto &c : rows[size_t(i)].data_columns()) {
                    if (c.devidx != 3) {
                        std::fill(want.begin() + long(uint64_t(i) * psize + pos),
                                  want.begin() + long(uint64_t(i) * psize + pos + c.size), 0);
                        expect_fail += c.size;
                    }
                    pos += c.size;
                }
            }
            uint64_t fb = 0;
            for (const auto &f : pr.failures)
                fb += f.len;
            CHECK(fb == expect_fail);
            CHECK(pr.data == want);
            CHECK(pr.recovered.empty());
        }
    }
    SECTION("windowed reads equal the whole read") {
        VolumeHandle h = open({2, 3}); /* {1, 2} would refuse: disk 1 unlabelled, two positions free */
        PartialRead a = h.volume->read_partial(0, truth.size());
        Bytes cat;
        for (uint64_t o = 0; o < truth.size(); o += 100000) {
            const size_t n = size_t(std::min<uint64_t>(100000, truth.size() - o));
            PartialRead p = h.volume->read_partial(o, n);
            CHECK(p.failures.empty());
            cat.insert(cat.end(), p.data.begin(), p.data.end());
        }
        CHECK(cat == a.data);
        CHECK(a.data == truth);
        PartialRead past = h.volume->read_partial(truth.size() - 10, 20);
        REQUIRE(past.failures.size() == 1);
        CHECK(past.failures[0].off == truth.size());
        CHECK(past.failures[0].reason == "read past end of source");
    }
    SECTION("--opt addresses: row i at the listed DVA offset (oracle-addressed)") {
        const std::vector<int> order = {4, 0, 5, 2};
        std::ostringstream js;
        js << "{\"datablksz\": 131072, \"blocks\": [";
        for (size_t i = 0; i < order.size(); i++)
            js << (i ? ", " : "") << "[" << i << ", " << uint64_t(order[i]) * asize << ", 131072, 131072, \"off\", 1]";
        js << "]}";
        const std::string ap = dir + "/zfs_vol_addresses.json";
        std::ofstream(ap) << js.str();
        VolumeHandle h = open({0, 2, 3}, "958286c", ap);
        REQUIRE(h.volume->size() == order.size() * psize);
        CHECK(h.meta.at("stream_class").as_string() == "AddressedRaidzStream");
        PartialRead pr = h.volume->read_partial(0, order.size() * psize);
        Bytes want;
        for (int r : order)
            want.insert(want.end(), truth.begin() + long(uint64_t(r) * psize), truth.begin() + long(uint64_t(r + 1) * psize));
        CHECK(pr.data == want);
        CHECK(pr.failures.empty());
        /* a compressed block refuses, as cmd_read does */
        std::ofstream(ap) << "{\"datablksz\": 131072, \"blocks\": [[0, 0, 131072, 65536, \"lz4\", 1]]}";
        CHECK_THROWS_AS(open({0, 2, 3}, "958286c", ap), Refusal);
        std::remove(ap.c_str());
    }
    SECTION("safeguards: a foreign pool_guid is refused; two unlabelled members are not placed") {
        const std::string foreign = dir + "/zfs_vol_foreign.raw";
        write_pool_member(foreign, vdev[2], part_bytes, make_label(2, dcols, nparity, ashift, POOL_GUID ^ 1, {4}),
                          make_label(2, dcols, nparity, ashift, POOL_GUID ^ 1, {4}));
        Request req;
        req.format = "zfs";
        req.volume_mode = true;
        req.images = {img[0], foreign, img[3]};
        try {
            zfs_open_volume(req);
            FAIL("foreign pool member was assembled");
        } catch (const Refusal &r) {
            /* two configurations, no longer "members of two pools" */
            CHECK(r.stage() == "member_set");
            CHECK(std::string(r.what()).rfind("multiple_configurations(n=2: zfs:", 0) == 0);
        }
        const std::string bare = dir + "/zfs_vol_bare.raw";
        Bytes none(256 * 1024, 0);
        write_pool_member(bare, vdev[2], part_bytes, none, none);
        req.images = {img[0], img[1], bare};
        {
            /* two unlabelled members, so no elimination: both excluded, never placed
             * (earlier versions refused the whole set) */
            VolumeHandle h = zfs_open_volume(req);
            const Json &ex = h.meta.at("excluded_inputs");
            REQUIRE(ex.size() == 2);
            CHECK(ex[0][0].as_int() == 1);
            CHECK(ex[0][1].as_string() == "unlabeled_unplaced");
            CHECK(ex[1][1].as_string() == "unlabeled_unplaced");
            CHECK(h.meta.at("placed_by_elimination").size() == 0);
            CHECK(h.meta.at("roles").size() == 1);
        }
        req.opts["stream"] = "abc";
        CHECK_THROWS_AS(zfs_open_volume(req), Refusal);
        std::remove(foreign.c_str());
        std::remove(bare.c_str());
    }
    for (const auto &p : img)
        std::remove(p.c_str());
}

/* ---- ZFS mirror, per-sector survivors across the copies ---------------------------------------- */

TEST_CASE("zfs: mirror read_block_tolerant pieces a block from copies unreadable at different places", "[zfs][per_sector]") {
    const int ashift = 12;
    const uint64_t off = 3 * 4096, psize = 16384;
    Bytes img(off + psize + 8192);
    SplitMix r(77);
    for (auto &b : img)
        b = uint8_t(r.next());
    const Bytes block(img.begin() + long(off), img.begin() + long(off + psize));
    const CksumWords ck = fletcher4(block.data(), block.size());
    using Bad = std::vector<std::pair<uint64_t, uint64_t>>;
    auto two = [&](Bad b0, Bad b1, const Bytes *alt0 = nullptr) {
        Children ch;
        ch[0] = std::make_shared<FlakySource>(alt0 ? *alt0 : img, b0);
        ch[1] = std::make_shared<FlakySource>(img, b1);
        return ch;
    };
    SECTION("every copy readable: read_block serves copy 0, verified, not pieced") {
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 2, two({}, {}), ck);
        CHECK(m.has_data);
        CHECK(m.data == block);
        CHECK(m.checksum_ok == std::optional<bool>(true));
        CHECK_FALSE(m.pieced);
    }
    SECTION("each copy unreadable somewhere else: pieced, verified, nothing lost") {
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 2, two({{off + 512, off + 1024}}, {{off + 8192, off + 12288}}), ck);
        CHECK(m.has_data);
        CHECK(m.data == block);
        CHECK(m.failures.empty());
        CHECK(m.pieced);
        CHECK(m.checksum_ok == std::optional<bool>(true));
        REQUIRE(m.rejected.size() == 2); /* both whole-copy reads failed first */
        /* read_block alone refuses the block */
        MirrorRead w = mirror_read_block(off, psize, ashift, 2, two({{off + 512, off + 1024}}, {{off + 8192, off + 12288}}), ck);
        CHECK_FALSE(w.has_data);
    }
    SECTION("both copies unreadable over one 512-byte piece: exactly that piece fails, unverified") {
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 2, two({{off + 4096, off + 6144}}, {{off + 5120, off + 5632}}), ck);
        CHECK(m.has_data);
        REQUIRE(m.failures.size() == 1);
        CHECK(std::get<0>(m.failures[0]) == 5120);
        CHECK(std::get<1>(m.failures[0]) == 512);
        CHECK(std::get<2>(m.failures[0]).find("no copy readable (512-byte pieces): ") == 0);
        CHECK_FALSE(m.checksum_ok.has_value());
        Bytes want = block;
        std::fill(want.begin() + 5120, want.begin() + 5632, 0);
        CHECK(m.data == want);
    }
    SECTION("a copy that reads whole but fails its checksum is never a source") {
        Bytes stale = img;
        stale[off + 100] ^= 0xFF;
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 2, two({}, {{off, off + 512}}, &stale), ck);
        /* candidates: copy 1 only (its READ failed); its first 512 bytes are unreadable */
        CHECK(m.has_data);
        REQUIRE(m.failures.size() == 1);
        CHECK(std::get<0>(m.failures[0]) == 0);
        CHECK(std::get<1>(m.failures[0]) == 512);
        CHECK(std::equal(m.data.begin() + 512, m.data.end(), block.begin() + 512));
        CHECK(std::all_of(m.data.begin(), m.data.begin() + 512, [](uint8_t b) { return b == 0; }));
    }
    SECTION("a pieced block that does not match the checksum is refused") {
        Bytes stale = img;
        stale[off + 100] ^= 0xFF; /* copy 0 wrong in sector 0, copy 1 unreadable in sector 1 */
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 2, two({{off + 8192, off + 8704}}, {{off + 12288, off + 12800}}, &stale), ck);
        CHECK_FALSE(m.has_data);
        CHECK(m.checksum_ok == std::optional<bool>(false));
        CHECK(m.rejected.back() == "sector-pieced block from the readable copies: fletcher4 does not match the blkptr");
    }
}

/* The block-level cases of the Dissect extension's dissect.zfs/tests/test_mirror_copy_tags.py, same
 * geometry (ashift 12, psize 8 sectors, the block at vdev offset 0x40000), same expected ranges: the bytes
 * served by a copy other than child 0 (block-relative, adjacent pieces coalesced). The caller labels
 * them "block checksum verified" when checksum_ok, else "unverified copy". */
TEST_CASE("zfs: mirror copy_ranges are the bytes a copy other than child 0 served", "[zfs][mirror]") {
    const int ashift = 12;
    const uint64_t S = 4096, psize = 8 * S, off = 0x40000;
    Bytes payload(psize);
    SplitMix r(91);
    for (auto &b : payload)
        b = uint8_t(r.next());
    auto image = [&](const Bytes &content) {
        Bytes img(off + psize + S, 0);
        std::copy(content.begin(), content.end(), img.begin() + long(off));
        return img;
    };
    using Bad = std::vector<std::pair<uint64_t, uint64_t>>;
    auto child = [&](const Bad &bad, const Bytes *content = nullptr) -> SourcePtr {
        Bad abs;
        for (const auto &b : bad)
            abs.emplace_back(off + b.first, off + b.first + b.second); /* (block offset, length) */
        return std::make_shared<FlakySource>(image(content ? *content : payload), abs);
    };
    const CksumWords ck = fletcher4(payload.data(), payload.size());
    using Ranges = std::vector<std::pair<uint64_t, uint64_t>>;
    auto both_reads = [&](const Children &ch, const std::optional<CksumWords> &c, int n = 2) {
        return std::vector<MirrorRead>{mirror_read_block(off, psize, ashift, n, ch, c),
                                       mirror_read_block_tolerant(off, psize, ashift, n, ch, c)};
    };
    SECTION("child 0 missing: the whole block, verified / unverified") {
        Children ch;
        ch[1] = child({});
        for (const MirrorRead &m : both_reads(ch, ck)) {
            CHECK(m.data == payload);
            CHECK(m.checksum_ok == std::optional<bool>(true));
            CHECK(m.copy_ranges == Ranges{{0, psize}});
        }
        MirrorRead u = mirror_read_block(off, psize, ashift, 2, ch, std::nullopt);
        CHECK_FALSE(u.checksum_ok.has_value());
        CHECK(u.copy_ranges == Ranges{{0, psize}});
    }
    SECTION("child 0 unread over a range: child 1 serves the whole block, not pieced") {
        Children ch;
        ch[0] = child({{2 * S + 512, 1024}});
        ch[1] = child({});
        for (const MirrorRead &m : both_reads(ch, ck)) {
            CHECK(m.data == payload);
            CHECK_FALSE(m.pieced);
            CHECK(m.copy_ranges == Ranges{{0, psize}});
        }
    }
    SECTION("child 0 failing fletcher-4: the verified copy, whole block") {
        Bytes stale = payload;
        stale[100] ^= 0x01;
        Children ch;
        ch[0] = child({}, &stale);
        ch[1] = child({});
        for (const MirrorRead &m : both_reads(ch, ck)) {
            CHECK(m.data == payload);
            CHECK(m.checksum_ok == std::optional<bool>(true));
            CHECK(m.copy_ranges == Ranges{{0, psize}});
        }
    }
    SECTION("first copy present: no range, verifiable or not") {
        Children ch;
        ch[0] = child({});
        ch[1] = child({});
        for (const auto &c : {std::optional<CksumWords>(ck), std::optional<CksumWords>()})
            for (const MirrorRead &m : both_reads(ch, c)) {
                CHECK(m.data == payload);
                CHECK(m.copy_ranges.empty());
            }
        Children only0; /* a missing child after the serving copy changes nothing */
        only0[0] = child({});
        for (const MirrorRead &m : both_reads(only0, ck))
            CHECK(m.copy_ranges.empty());
    }
    SECTION("pieced: only the sector child 1 served") {
        Children ch;
        ch[0] = child({{1 * S, S}});
        ch[1] = child({{5 * S + 512, 512}});
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 2, ch, ck);
        CHECK(m.data == payload);
        CHECK(m.pieced);
        CHECK(m.failures.empty());
        CHECK(m.checksum_ok == std::optional<bool>(true));
        CHECK(m.copy_ranges == Ranges{{S, S}});
    }
    SECTION("pieced with a gap: the readable pieces child 1 served around it, unverified") {
        Children ch;
        ch[0] = child({{3 * S, S}});
        ch[1] = child({{3 * S + 1024, 512}});
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 2, ch, ck);
        REQUIRE(m.failures.size() == 1);
        CHECK(std::get<0>(m.failures[0]) == 3 * S + 1024);
        CHECK(std::get<1>(m.failures[0]) == 512);
        CHECK_FALSE(m.checksum_ok.has_value());
        CHECK(m.copy_ranges == Ranges{{3 * S, 1024}, {3 * S + 1536, S - 1536}});
        CHECK(std::equal(m.data.begin(), m.data.begin() + long(3 * S + 1024), payload.begin()));
        CHECK(std::equal(m.data.begin() + long(3 * S + 1536), m.data.end(), payload.begin() + long(3 * S + 1536)));
    }
    SECTION("pieced without child 0: every piece, coalesced across children 1 and 2") {
        Children ch;
        ch[1] = child({{0, S}});
        ch[2] = child({{4 * S, S}});
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 3, ch, ck);
        CHECK(m.data == payload);
        CHECK(m.pieced);
        CHECK(m.copy_ranges == Ranges{{0, psize}});
    }
    SECTION("a refused pieced block and an unreadable block have no range") {
        Bytes wrong = payload;
        wrong[6 * S] ^= 1;
        Children ch;
        ch[0] = child({{0, S}, {6 * S, S}});
        ch[1] = child({{1 * S, S}}, &wrong);
        MirrorRead m = mirror_read_block_tolerant(off, psize, ashift, 2, ch, ck);
        CHECK_FALSE(m.has_data);
        CHECK(m.copy_ranges.empty());
        MirrorRead none = mirror_read_block(off, psize, ashift, 2, Children{}, ck);
        CHECK_FALSE(none.has_data);
        CHECK(none.copy_ranges.empty());
    }
}

namespace {

/* zfs_mirror_read_file over a two-child mirror (GPT member images, optional ddrescue mapfiles, a zdb
 * listing with vdev_type "mirror"). present: the children the listing names (an absent child is
 * missing); bad0: unreadable ranges of child 0's vdev area; with_cksum: the listing carries the
 * fletcher-4 words. (A copy that reads whole but is wrong would fail the checksum calibration of the
 * whole file; that rejection is covered at the read_block level above.) */
FileResult mirror_file(const std::string &tag, const std::set<int> &present, const std::vector<std::pair<uint64_t, uint64_t>> &bad0,
                       bool with_cksum, Bytes &truth, const std::vector<std::pair<uint64_t, uint64_t>> &bad1 = {}) {
    const uint64_t psize = 16384, vdev_bytes = 1024 * 1024, part_bytes = 8 * 1024 * 1024;
    const uint64_t part_off = 2048 * 512, base = part_off + 4 * 1024 * 1024;
    const int nblocks = 4;
    Bytes vdev(vdev_bytes);
    SplitMix g(5150);
    for (auto &x : vdev)
        x = uint8_t(g.next());
    const uint64_t dva0 = 64 * 1024;
    truth.assign(vdev.begin() + long(dva0), vdev.begin() + long(dva0 + nblocks * psize));
    const std::string dir = tmpdir();
    std::vector<std::string> images, mapfiles;
    std::map<int, size_t> image_of;
    for (int d : present) {
        image_of[d] = images.size();
        images.push_back(dir + "/zfs_mirror_" + tag + "_child" + std::to_string(d) + ".raw");
        write_member(images.back(), vdev, part_bytes);
        const auto &bad = d == 0 ? bad0 : bad1;
        if (d <= 1 && !bad.empty()) {
            std::vector<std::pair<uint64_t, uint64_t>> abs;
            for (const auto &b : bad)
                abs.emplace_back(base + b.first, base + b.second);
            mapfiles.push_back(dir + "/zfs_mirror_" + tag + "_child" + std::to_string(d) + ".map");
            write_mapfile(mapfiles.back(), part_off + part_bytes, abs);
        } else {
            mapfiles.push_back("-");
        }
    }
    std::ostringstream js;
    js << "{\"ashift\": 12, \"ndisks\": 2, \"nparity\": 0, \"children\": [";
    bool first = true;
    for (int d : present) {
        js << (first ? "" : ", ") << "{\"devidx\": " << d << ", \"guid\": \"1\", \"image_index\": " << image_of[d]
           << ", \"partition_offset\": 1048576}";
        first = false;
    }
    js << "], \"vdev_type\": \"mirror\", \"file_size\": " << truth.size() << ", \"blocks\": [";
    for (int i = 0; i < nblocks; i++) {
        js << (i ? ", " : "") << "{\"file_off\": " << uint64_t(i) * psize << ", \"vdev\": 0, \"dva_offset\": "
           << dva0 + uint64_t(i) * psize << ", \"asize\": " << psize << ", \"lsize\": " << psize
           << ", \"psize\": " << psize << ", \"cksum\": ";
        if (with_cksum) {
            const CksumWords w = fletcher4(truth.data() + uint64_t(i) * psize, psize);
            js << "[" << w[0] << ", " << w[1] << ", " << w[2] << ", " << w[3] << "]";
        } else {
            js << "null";
        }
        js << ", \"blkid\": " << i << "}";
    }
    js << "]}";
    const std::string zb = dir + "/zfs_mirror_" + tag + "_blocks.json";
    std::ofstream(zb) << js.str();
    Request req;
    req.format = "zfs";
    req.images = images;
    req.mapfiles = mapfiles;
    req.zfs_blocks = zb;
    FileResult r = zfs_read_file(req);
    for (const auto &p : images)
        std::remove(p.c_str());
    for (const auto &p : mapfiles)
        if (p != "-")
            std::remove(p.c_str());
    std::remove(zb.c_str());
    return r;
}

} // namespace

TEST_CASE("zfs: mirror file mode tags bytes served by a later copy, never the first copy's", "[zfs][mirror]") {
    const uint64_t psize = 16384, dva0 = 64 * 1024;
    Bytes truth;
    SECTION("child 0 missing, fletcher-4 listed: every block block-checksum verified") {
        FileResult r = mirror_file("m_ck", {1}, {}, true, truth);
        CHECK(r.pr.failures.empty());
        CHECK(r.pr.data == truth);
        REQUIRE(r.pr.recovered.size() == 4);
        for (size_t i = 0; i < 4; i++) {
            CHECK(r.pr.recovered[i].off == i * psize);
            CHECK(r.pr.recovered[i].len == psize);
            CHECK(r.pr.recovered[i].verdict == Verdict::BlockChecksumVerified);
            CHECK(r.pr.recovered[i].how == "mirror: served by a later copy");
        }
        CHECK(r.stats.at("zfs_cksum_calibration").at("verdict").as_string() == "fletcher4");
        CHECK(r.stats.at("recovered_bytes").as_uint() == 4 * psize);
    }
    SECTION("child 0 missing, no checksum: unverified copy") {
        FileResult r = mirror_file("m_nock", {1}, {}, false, truth);
        CHECK(r.pr.failures.empty());
        CHECK(r.pr.data == truth);
        REQUIRE(r.pr.recovered.size() == 4);
        for (const auto &x : r.pr.recovered)
            CHECK(x.verdict == Verdict::UnverifiedCopy);
    }
    SECTION("child 0 rejected (its read failed): that block only, by the later copy") {
        FileResult r = mirror_file("rej", {0, 1}, {{dva0 + psize + 4096, dva0 + psize + 8192}}, true, truth);
        CHECK(r.pr.failures.empty());
        CHECK(r.pr.data == truth);
        REQUIRE(r.pr.recovered.size() == 1);
        CHECK(r.pr.recovered[0].off == psize);
        CHECK(r.pr.recovered[0].len == psize);
        CHECK(r.pr.recovered[0].verdict == Verdict::BlockChecksumVerified);
        CHECK(r.pr.recovered[0].how == "mirror: served by a later copy");
    }
    SECTION("pieced blocks: only the pieces child 1 served, also around a hole") {
        /* block 1: child 0 unreadable in its sector 1, child 1 in its sector 3 -> pieced, verified;
         * block 2: child 0 unreadable in sector 0, child 1 over 512 bytes of it -> a hole, unverified */
        FileResult r = mirror_file("pieced", {0, 1}, {{dva0 + psize + 4096, dva0 + psize + 8192}, {dva0 + 2 * psize, dva0 + 2 * psize + 4096}},
                                   true, truth, {{dva0 + psize + 12288, dva0 + psize + 16384}, {dva0 + 2 * psize + 1024, dva0 + 2 * psize + 1536}});
        REQUIRE(r.pr.failures.size() == 1);
        CHECK(r.pr.failures[0].off == 2 * psize + 1024);
        CHECK(r.pr.failures[0].len == 512);
        Bytes want = truth;
        std::fill(want.begin() + long(2 * psize + 1024), want.begin() + long(2 * psize + 1536), 0);
        CHECK(r.pr.data == want);
        REQUIRE(r.pr.recovered.size() == 3);
        CHECK(r.pr.recovered[0].off == psize + 4096);
        CHECK(r.pr.recovered[0].len == 4096);
        CHECK(r.pr.recovered[0].verdict == Verdict::BlockChecksumVerified);
        CHECK(r.pr.recovered[0].how == "mirror: pieced per sector from the readable copies");
        CHECK(r.pr.recovered[1].off == 2 * psize);
        CHECK(r.pr.recovered[1].len == 1024);
        CHECK(r.pr.recovered[2].off == 2 * psize + 1536);
        CHECK(r.pr.recovered[2].len == 4096 - 1536);
        for (size_t i = 1; i < 3; i++)
            CHECK(r.pr.recovered[i].verdict == Verdict::UnverifiedCopy);
        CHECK(r.stats.at("recovered_bytes").as_uint() == 4096 + 4096 - 512);
    }
    SECTION("first copy present and readable (child 1 missing or present): no tag") {
        for (const std::set<int> &present : {std::set<int>{0, 1}, std::set<int>{0}}) {
            FileResult r = mirror_file("first" + std::to_string(present.size()), present, {}, true, truth);
            CHECK(r.pr.failures.empty());
            CHECK(r.pr.data == truth);
            CHECK(r.pr.recovered.empty());
        }
    }
}

/* ------------------------------------------------------------------------------------------------
 * EOF zero padding: the zero padding after a file's last record as known sectors. A row whose
 * data from row-relative `eof` on is zero (the last record of an uncompressed file), with parity
 * over it; known = eof_known_sectors (512-byte data sectors wholly at or past eof). */

namespace {

struct PadRow {
    RaidzMap rmap;
    std::map<int, Bytes> bufs;
    Bytes truth;
    uint64_t pos_last = 0; /* row-relative data offset of the last data column */
};

/* data bytes from row-relative `zero_from` on are zero; parity written after */
PadRow pad_row(int dcols, int nparity, uint64_t size_s, uint64_t zero_from, uint64_t seed) {
    const uint64_t sec = 4096;
    PadRow p;
    p.rmap = compute_row_map(0, size_s * sec, 12, dcols, nparity);
    p.bufs = build_children(p.rmap, sec, seed);
    uint64_t pos = 0;
    for (const auto &c : p.rmap.data_columns()) {
        p.pos_last = pos;
        for (uint64_t i = 0; i < c.size; i++)
            if (pos + i >= zero_from)
                p.bufs[c.devidx][c.offset + i] = 0;
        pos += c.size;
    }
    write_parity(p.rmap, p.bufs);
    p.truth = truth_of(p.rmap, p.bufs);
    return p;
}

using BadMap = std::map<int, std::vector<std::pair<uint64_t, uint64_t>>>;

Children pad_children(const PadRow &p, const BadMap &bad, const std::set<int> &absent = {}) {
    Children ch;
    for (const auto &kv : p.bufs) {
        if (absent.count(kv.first))
            continue;
        auto it = bad.find(kv.first);
        ch[kv.first] = std::make_shared<FlakySource>(kv.second, it == bad.end() ? std::vector<std::pair<uint64_t, uint64_t>>{}
                                                                                : it->second);
    }
    return ch;
}

/* map index `mi`, column sector k, bytes [lo, hi) of it, unreadable */
void pad_kill(const PadRow &p, BadMap &bad, int mi, uint64_t k, uint64_t lo = 0, uint64_t hi = 4096) {
    const auto &c = p.rmap.columns[size_t(mi)];
    bad[c.devidx].emplace_back(c.offset + k * 4096 + lo, c.offset + k * 4096 + hi);
}

uint64_t gap_bytes(const RowResult &r) {
    uint64_t n = 0;
    for (const auto &f : r.failures)
        n += f.len;
    return n;
}

bool same_ranges(const RowResult &a, const RowResult &b) {
    if (a.failures.size() != b.failures.size())
        return false;
    for (size_t i = 0; i < a.failures.size(); i++)
        if (a.failures[i].off != b.failures[i].off || a.failures[i].len != b.failures[i].len)
            return false;
    return true;
}

} // namespace

TEST_CASE("zfs EOF padding: eof_known_sectors is the scorer's rule (wholly past EOF, inside the data, never straddling)",
          "[zfs][eof_known]") {
    const RaidzMap rmap = compute_row_map(0, 8 * 4096, 12, 4, 2); /* 2 data columns of 16 KiB */
    const int d1 = 3;                                              /* map index of the second data column */
    /* EOF exactly at the start of D1's sector 2: D1 sectors 2, 3 (16 pieces) known, nothing in D0 */
    KnownSectors k = eof_known_sectors(rmap, 0, 8 * 4096, 16384 + 2 * 4096);
    CHECK(k.size() == 16);
    CHECK(k.count({d1, 2 * 4096}) == 1);
    CHECK(k.count({d1, 2 * 4096 - 512}) == 0);
    for (const auto &x : k)
        CHECK(x.first == d1);
    /* EOF 100 bytes into a piece: that piece straddles and is not known, the next one is */
    k = eof_known_sectors(rmap, 0, 8 * 4096, 16384 + 2 * 4096 + 100);
    CHECK(k.size() == 15);
    CHECK(k.count({d1, 2 * 4096}) == 0);
    CHECK(k.count({d1, 2 * 4096 + 512}) == 1);
    /* the row's file offset counts: a row ending before EOF has none, a row past EOF has all */
    CHECK(eof_known_sectors(rmap, 1000000, 8 * 4096, 1000000 + 8 * 4096).empty());
    CHECK(eof_known_sectors(rmap, 1000000, 8 * 4096, 1000000).size() == 64);
    /* data_size bounds it: nothing past the block's own data (a dRAID row's padding) */
    CHECK(eof_known_sectors(rmap, 0, 16384 + 4096, 16384).size() == 8);
    /* parity columns are never known */
    for (const auto &x : eof_known_sectors(rmap, 0, 8 * 4096, 0))
        CHECK(x.first >= rmap.nparity);
}

TEST_CASE("zfs EOF padding: a position past nparity is solved with the known zeros and served on a verified checksum",
          "[zfs][eof_known]") {
    struct Cfg {
        int dcols, nparity;
    };
    size_t n = 0;
    for (const Cfg cf : {Cfg{3, 1}, Cfg{5, 2}, Cfg{7, 3}, Cfg{6, 2}}) {
        const int ndata = cf.dcols - cf.nparity;
        const uint64_t size_s = uint64_t(ndata) * 4, sec = 4096; /* every column 4 sectors */
        PadRow probe = pad_row(cf.dcols, cf.nparity, size_s, UINT64_MAX, 1);
        const uint64_t eof = probe.pos_last + 3 * sec; /* the last data column's sector 3 is padding */
        const PadRow p = pad_row(cf.dcols, cf.nparity, size_s, eof, 7000 + uint64_t(cf.dcols) * 10 + uint64_t(cf.nparity));
        const int last = cf.dcols - 1;
        const KnownSectors known = eof_known_sectors(p.rmap, 0, size_s * sec, eof);
        REQUIRE(known.size() == 8);
        for (int mode = 0; mode < 2; mode++) { /* 0: the padded column's sector unreadable; 1: its child absent */
            INFO("dcols " << cf.dcols << " nparity " << cf.nparity << " mode " << mode);
            BadMap bad;
            std::set<int> absent;
            if (mode == 0)
                pad_kill(p, bad, last, 3);
            else
                absent.insert(p.rmap.columns[size_t(last)].devidx);
            for (int i = 0; i < cf.nparity; i++) /* nparity data columns before EOF, same position */
                pad_kill(p, bad, cf.nparity + i, 3);
            const Children ch = pad_children(p, bad, absent);
            auto ver = make_blkptr_verifier(fletcher4(p.truth.data(), p.truth.size()));
            std::vector<std::pair<uint64_t, uint64_t>> s9;
            const RowResult plain = read_row_tolerant(p.rmap, ch, sec, ver.get(), &s9);
            /* the plain read loses the nparity data columns' sector 3 (before EOF): the over-report */
            uint64_t before = 0;
            for (const auto &f : plain.failures)
                before += f.off < eof ? std::min<uint64_t>(f.len, eof - f.off) : 0;
            CHECK(before == uint64_t(cf.nparity) * sec);
            CHECK(known_unreadable(p.rmap, ch, known) == 8);
            /* no known set: byte-identical to the plain read */
            std::vector<std::pair<uint64_t, uint64_t>> s0;
            KnownOutcome oc0;
            const RowResult r0 = read_row_tolerant_known(p.rmap, ch, sec, ver.get(), &s0, 512, {}, ver.get(), &oc0);
            CHECK(r0.data == plain.data);
            CHECK(r0.failures == plain.failures);
            CHECK(r0.detail == plain.detail);
            CHECK(s0 == s9);
            CHECK_FALSE(oc0.attempted);
            /* with the known zeros: exact, verified, labelled */
            std::vector<std::pair<uint64_t, uint64_t>> s1;
            KnownOutcome oc;
            const RowResult r1 = read_row_tolerant_known(p.rmap, ch, sec, ver.get(), &s1, 512, known, ver.get(), &oc);
            CHECK(r1.failures.empty());
            CHECK(r1.data == p.truth);
            CHECK(oc.attempted);
            CHECK(oc.served);
            CHECK(oc.n_unreadable == 8);
            REQUIRE(r1.detail);
            CHECK(r1.detail->find("block checksum verified (reconstruction from ") != std::string::npos);
            const std::string note = "; EOF zero padding: 8 unreadable 512-byte pieces wholly past the file's EOF "
                                     "taken as known zeros; block checksum verified";
            CHECK(r1.detail->size() > note.size());
            CHECK(r1.detail->compare(r1.detail->size() - note.size(), note.size(), note) == 0);
            uint64_t served = 0;
            for (const auto &s : s1)
                served += s.second;
            /* the nparity data sectors before EOF (and, with the child absent, the padded column's
             * other three sectors, rebuilt from parity); never the known sector itself */
            CHECK(served == uint64_t(cf.nparity) * sec + (mode == 1 ? 3 * sec : 0));
            for (const auto &l : rebuilt_labels(r1, s1))
                CHECK(l.verdict == Verdict::BlockChecksumVerified);
            n++;
        }
    }
    CHECK(n == 8);
}

TEST_CASE("zfs EOF padding: not served without a verified checksum -- the plain read's gaps stay, marked", "[zfs][eof_known]") {
    const uint64_t sec = 4096;
    const int dcols = 5, nparity = 2, last = 4;
    PadRow probe = pad_row(dcols, nparity, 12, UINT64_MAX, 1);
    const uint64_t eof = probe.pos_last + 3 * sec;
    auto damage = [&](const PadRow &p) {
        BadMap bad;
        pad_kill(p, bad, last, 3);
        pad_kill(p, bad, 2, 3);
        pad_kill(p, bad, 3, 3);
        return pad_children(p, bad);
    };
    const KnownSectors known = eof_known_sectors(probe.rmap, 0, 12 * sec, eof);
    const std::string mark = std::string(" [") + EOF_KNOWN_ZERO_NOT_SERVED + ": ";
    auto check_plain_kept = [&](const RowResult &plain, const RowResult &r, const KnownOutcome &oc, const std::string &why) {
        CHECK(r.data == plain.data);
        CHECK(same_ranges(r, plain));
        CHECK(oc.attempted);
        CHECK_FALSE(oc.served);
        CHECK(oc.why == why);
        for (size_t i = 0; i < r.failures.size(); i++)
            CHECK(r.failures[i].reason == plain.failures[i].reason + mark + why + "]");
    };
    SECTION("the 'padding' is not zero (a wrong EOF): the checksum rejects the rebuild") {
        const PadRow p = pad_row(dcols, nparity, 12, UINT64_MAX, 31); /* no zeros past eof */
        const Children ch = damage(p);
        auto ver = make_blkptr_verifier(fletcher4(p.truth.data(), p.truth.size()));
        const RowResult plain = read_row_tolerant(p.rmap, ch, sec, ver.get());
        KnownOutcome oc;
        const RowResult r = read_row_tolerant_known(p.rmap, ch, sec, ver.get(), nullptr, 512, known, ver.get(), &oc);
        check_plain_kept(plain, r, oc, "the rebuild that takes the padding as zeros is rejected (the block checksum matches no "
                                 "reconstruction)");
    }
    const PadRow p = pad_row(dcols, nparity, 12, eof, 32);
    const Children ch = damage(p);
    SECTION("no block checksum: never served") {
        const RowResult plain = read_row_tolerant(p.rmap, ch, sec, nullptr);
        KnownOutcome oc;
        const RowResult r = read_row_tolerant_known(p.rmap, ch, sec, nullptr, nullptr, 512, known, nullptr, &oc);
        check_plain_kept(plain, r, oc, "no block checksum to verify the rebuild that takes the padding as zeros");
    }
    SECTION("checksum algorithm unknown (calibration found none): never served") {
        auto ver = make_blkptr_verifier(fletcher4(p.truth.data(), p.truth.size()), std::vector<std::string>{});
        const RowResult plain = read_row_tolerant(p.rmap, ch, sec, ver.get());
        KnownOutcome oc;
        const RowResult r = read_row_tolerant_known(p.rmap, ch, sec, ver.get(), nullptr, 512, known, ver.get(), &oc);
        check_plain_kept(plain, r, oc, "the block checksum cannot decide (algorithm unknown)");
    }
    SECTION("a checksum of other data: the rebuild is rejected") {
        Bytes other = p.truth;
        other[5] ^= 1;
        auto ver = make_blkptr_verifier(fletcher4(other.data(), other.size()));
        const RowResult plain = read_row_tolerant(p.rmap, ch, sec, ver.get());
        KnownOutcome oc;
        const RowResult r = read_row_tolerant_known(p.rmap, ch, sec, ver.get(), nullptr, 512, known, ver.get(), &oc);
        check_plain_kept(plain, r, oc, "the rebuild that takes the padding as zeros is rejected (the block checksum matches no "
                                 "reconstruction)");
    }
}

TEST_CASE("zfs EOF padding: uncalibrated checksum -- a match under any supported algorithm serves, no match keeps the gap",
          "[zfs][uncalibrated]") {
    const uint64_t sec = 4096;
    const int dcols = 5, nparity = 2, last = 4;
    PadRow probe = pad_row(dcols, nparity, 12, UINT64_MAX, 1);
    const uint64_t eof = probe.pos_last + 3 * sec;
    const PadRow p = pad_row(dcols, nparity, 12, eof, 32);
    BadMap bad;
    pad_kill(p, bad, last, 3);
    pad_kill(p, bad, 2, 3);
    pad_kill(p, bad, 3, 3);
    const Children ch = pad_children(p, bad);
    const KnownSectors known = eof_known_sectors(p.rmap, 0, 12 * sec, eof);
    const std::string mark = std::string(" [") + EOF_KNOWN_ZERO_NOT_SERVED + ": ";
    const std::string note = "; EOF zero padding: 8 unreadable 512-byte pieces wholly past the file's EOF "
                             "taken as known zeros; block checksum verified";
    auto ends_with_note = [&](const RowResult &r) {
        return r.detail && r.detail->size() > note.size() &&
               r.detail->compare(r.detail->size() - note.size(), note.size(), note) == 0;
    };
    for (const std::string alg : {"fletcher4", "sha256"}) {
        SECTION("uncalibrated, the block checksum matches under " + alg + ": served, exact") {
            const CksumWords words =
                alg == "fletcher4" ? fletcher4(p.truth.data(), p.truth.size()) : sha256_words(p.truth.data(), p.truth.size());
            auto ver = make_blkptr_verifier(words, std::vector<std::string>{}); /* calibration found none */
            auto kz = make_known_zero_verifier(words);
            const RowResult plain = read_row_tolerant(p.rmap, ch, sec, ver.get());
            CHECK(gap_bytes(plain) == 3 * sec);
            std::vector<std::pair<uint64_t, uint64_t>> s1;
            KnownOutcome oc;
            const RowResult r =
                read_row_tolerant_known(p.rmap, ch, sec, ver.get(), &s1, 512, known, ver.get(), &oc, kz.get());
            CHECK(r.failures.empty());
            CHECK(r.data == p.truth);
            CHECK(oc.attempted);
            CHECK(oc.served);
            CHECK(ends_with_note(r));
            REQUIRE(kz->matched);
            CHECK(*kz->matched == alg);
            CHECK_FALSE(s1.empty());
        }
    }
    SECTION("uncalibrated, a checksum of other data: cannot decide, the plain read's gaps stay, marked") {
        Bytes other = p.truth;
        other[5] ^= 1;
        const CksumWords words = fletcher4(other.data(), other.size());
        auto ver = make_blkptr_verifier(words, std::vector<std::string>{});
        auto kz = make_known_zero_verifier(words);
        const RowResult plain = read_row_tolerant(p.rmap, ch, sec, ver.get());
        KnownOutcome oc;
        const RowResult r =
            read_row_tolerant_known(p.rmap, ch, sec, ver.get(), nullptr, 512, known, ver.get(), &oc, kz.get());
        CHECK(r.data == plain.data);
        CHECK(same_ranges(r, plain));
        CHECK(oc.attempted);
        CHECK_FALSE(oc.served);
        const std::string why = "the block checksum cannot decide (algorithm unknown)";
        CHECK(oc.why == why);
        for (size_t i = 0; i < r.failures.size(); i++)
            CHECK(r.failures[i].reason == plain.failures[i].reason + mark + why + "]");
        /* never false: a mismatch is "cannot decide", not a rejection */
        CHECK_FALSE(kz->verify(p.truth.data(), p.truth.size()).has_value());
        CHECK_FALSE(kz->matched);
    }
    SECTION("calibrated: no decision verifier passed, every output equals the call without one") {
        for (const bool match : {true, false}) {
            Bytes data = p.truth;
            if (!match)
                data[5] ^= 1;
            auto ver = make_blkptr_verifier(fletcher4(data.data(), data.size()), std::vector<std::string>{"fletcher4"});
            std::vector<std::pair<uint64_t, uint64_t>> sa, sb;
            KnownOutcome oa, ob;
            const RowResult a = read_row_tolerant_known(p.rmap, ch, sec, ver.get(), &sa, 512, known, ver.get(), &oa);
            const RowResult b =
                read_row_tolerant_known(p.rmap, ch, sec, ver.get(), &sb, 512, known, ver.get(), &ob, nullptr);
            CHECK(a.data == b.data);
            CHECK(a.failures == b.failures);
            CHECK(a.detail == b.detail);
            CHECK(sa == sb);
            CHECK(oa.served == ob.served);
            CHECK(oa.why == ob.why);
            CHECK(oa.served == match);
        }
    }
}

TEST_CASE("zfs EOF padding: a sector straddling EOF is never known; it is used only where it reads", "[zfs][eof_known]") {
    const uint64_t sec = 4096;
    const int dcols = 5, nparity = 2, last = 4;
    PadRow probe = pad_row(dcols, nparity, 12, UINT64_MAX, 1);
    const uint64_t eof = probe.pos_last + 3 * sec + 100; /* piece 0 of the last column's sector 3 straddles */
    const PadRow p = pad_row(dcols, nparity, 12, eof, 41);
    const KnownSectors known = eof_known_sectors(p.rmap, 0, 12 * sec, eof);
    REQUIRE(known.size() == 7);
    CHECK(known.count({last, 3 * sec}) == 0);
    auto ver = make_blkptr_verifier(fletcher4(p.truth.data(), p.truth.size()));
    SECTION("the straddling piece unreadable, block not known unencrypted: its position stays lost, nothing is "
            "served, the rest is marked") {
        BadMap bad;
        pad_kill(p, bad, last, 3);
        pad_kill(p, bad, 2, 3);
        pad_kill(p, bad, 3, 3);
        const Children ch = pad_children(p, bad);
        const RowResult plain = read_row_tolerant(p.rmap, ch, sec, ver.get());
        CHECK(gap_bytes(plain) == 3 * sec);
        KnownOutcome oc;
        const RowResult r =
            read_row_tolerant_known(p.rmap, ch, sec, ver.get(), nullptr, 512, known, ver.get(), &oc, nullptr, false);
        CHECK(r.data == plain.data);
        CHECK(same_ranges(r, plain));
        CHECK_FALSE(oc.served);
        /* piece 0 of the three columns stays unsolved; pieces 1..7 would have closed */
        CHECK(oc.why == "1536 bytes stay gaps even with the padding taken as zeros, so the block checksum cannot decide");
        uint64_t closable = 0;
        for (const auto &c : oc.closable)
            closable += c.second;
        CHECK(closable == 3 * (sec - 512));
        for (const auto &f : r.failures)
            CHECK(f.reason.find(EOF_KNOWN_ZERO_NOT_SERVED) != std::string::npos);
    }
    SECTION("the straddling piece unreadable, block known unencrypted: served with the straddling pieces left "
            "in gaps, no wrong byte, never checksum verified") {
        BadMap bad;
        pad_kill(p, bad, last, 3);
        pad_kill(p, bad, 2, 3);
        pad_kill(p, bad, 3, 3);
        const Children ch = pad_children(p, bad);
        KnownOutcome oc;
        std::vector<std::pair<uint64_t, uint64_t>> served;
        const RowResult r =
            read_row_tolerant_known(p.rmap, ch, sec, ver.get(), &served, 512, known, ver.get(), &oc, nullptr, true);
        CHECK(oc.served);
        CHECK(oc.unverified);
        CHECK(oc.unsolved_bytes == 1536);
        CHECK(gap_bytes(r) == 1536);
        std::vector<bool> gap(r.data.size(), false);
        for (const auto &f : r.failures)
            for (uint64_t i = f.off; i < f.off + f.len && i < gap.size(); i++)
                gap[size_t(i)] = true;
        size_t wrong = 0;
        for (size_t i = 0; i < r.data.size() && i < size_t(eof); i++)
            if (!gap[i] && r.data[i] != p.truth[i])
                wrong++;
        CHECK(wrong == 0);
        REQUIRE(r.detail);
        CHECK(r.detail->find("so the block checksum cannot decide") != std::string::npos);
        CHECK(row_verdict(r) != Verdict::BlockChecksumVerified);
        for (const auto &l : rebuilt_labels(r, served))
            CHECK(l.verdict != Verdict::BlockChecksumVerified);
    }
    SECTION("the straddling piece readable: the position is solved piece by piece, verified, exact") {
        BadMap bad;
        pad_kill(p, bad, last, 3, 512, 4096); /* pieces 1..7 (all known) */
        pad_kill(p, bad, 2, 3);
        pad_kill(p, bad, 3, 3);
        const Children ch = pad_children(p, bad);
        const RowResult plain = read_row_tolerant(p.rmap, ch, sec, ver.get());
        CHECK(gap_bytes(plain) > 0);
        KnownOutcome oc;
        std::vector<std::pair<uint64_t, uint64_t>> s1;
        const RowResult r = read_row_tolerant_known(p.rmap, ch, sec, ver.get(), &s1, 512, known, ver.get(), &oc);
        CHECK(r.failures.empty());
        CHECK(r.data == p.truth);
        CHECK(oc.served);
        CHECK(oc.n_unreadable == 7);
    }
}

TEST_CASE("zfs EOF padding: zfs_read_file --eof-known on the committed RAID-Z3 case (c4_zfs_raidz3 clean_realistic "
          "overlap_control, block 243)",
          "[zfs][eof_known]") {
    /* The committed geometry and damage: RAID-Z3 of 5, ashift 12, 128 KiB uncompressed records; the
     * file ends 94536 bytes into its last block, whose map is P Q R D0 D1 (64 KiB columns; D1 holds
     * data bytes 65536.., so its sectors 8..15 are wholly past EOF). Unreadable on that block (from
     * the committed mapfiles): P at sectors 7, 9..12; R, D0, D1 at sectors 9..12; Q reads. At 9..12
     * four columns are unreadable, one more than nparity, but D1 is padding: three unknowns, which Q
     * solves. The plain read reports D0's 4 sectors (16384 bytes before EOF) lost -- the committed over-report.
     * Content is synthetic; the row starts at column 3 (map 2..4 wrap one sector down), as there. */
    const int ashift = 12, dcols = 5, nparity = 3;
    const uint64_t sec = 4096, psize = 131072, asize = compute_row_asize(psize, ashift, dcols, nparity);
    const uint64_t vdev_bytes = 2 * 1024 * 1024, part_bytes = 8 * 1024 * 1024;
    const uint64_t part_off = 2048 * 512, base = part_off + 4 * 1024 * 1024;
    const uint64_t dva1 = 4096 * (5 * 20 + 3), file_size = psize + 94536;
    std::map<int, Bytes> vdev;
    SplitMix g(9431);
    for (int d = 0; d < dcols; d++) {
        vdev[d].resize(vdev_bytes);
        for (auto &x : vdev[d])
            x = uint8_t(g.next());
    }
    const std::vector<RaidzMap> rows = {compute_row_map(0, psize, ashift, dcols, nparity),
                                        compute_row_map(dva1, psize, ashift, dcols, nparity)};
    REQUIRE(rows[1].columns[0].devidx == 3);
    REQUIRE(rows[1].columns[2].offset == rows[1].columns[0].offset + sec);
    /* the last record's padding: data bytes from 94536 on are zero */
    {
        uint64_t pos = 0;
        for (const auto &c : rows[1].data_columns()) {
            for (uint64_t i = 0; i < c.size; i++)
                if (pos + i >= 94536)
                    vdev[c.devidx][c.offset + i] = 0;
            pos += c.size;
        }
    }
    Bytes truth;
    for (const auto &rm : rows) {
        write_parity(rm, vdev);
        const Bytes t = truth_of(rm, vdev);
        truth.insert(truth.end(), t.begin(), t.end());
    }
    truth.resize(file_size);
    std::map<int, std::vector<std::pair<uint64_t, uint64_t>>> bad;
    auto kill = [&](int mi, uint64_t k) {
        const auto &c = rows[1].columns[size_t(mi)];
        bad[c.devidx].emplace_back(base + c.offset + k * sec, base + c.offset + (k + 1) * sec);
    };
    kill(0, 7);
    for (uint64_t k = 9; k <= 12; k++)
        for (int mi : {0, 2, 3, 4})
            kill(mi, k);
    const std::string dir = tmpdir();
    std::vector<std::string> images, mapfiles;
    for (int d = 0; d < dcols; d++) {
        images.push_back(dir + "/padfix_disk" + std::to_string(d) + ".raw");
        write_member(images.back(), vdev[d], part_bytes);
        if (bad.count(d)) {
            mapfiles.push_back(dir + "/padfix_disk" + std::to_string(d) + ".map");
            write_mapfile(mapfiles.back(), part_off + part_bytes, bad[d]);
        } else {
            mapfiles.push_back("-");
        }
    }
    auto listing = [&](uint64_t lsize1) {
        std::ostringstream js;
        js << "{\"ashift\": 12, \"ndisks\": 5, \"nparity\": 3, \"children\": [";
        for (int d = 0; d < dcols; d++)
            js << (d ? ", " : "") << "{\"devidx\": " << d << ", \"guid\": \"1\", \"image_index\": " << d
               << ", \"partition_offset\": 1048576}";
        js << "], \"vdev_type\": \"raidz\", \"file_size\": " << file_size << ", \"blocks\": [";
        for (int i = 0; i < 2; i++) {
            const Bytes t = truth_of(rows[size_t(i)], vdev);
            const CksumWords w = fletcher4(t.data(), t.size());
            js << (i ? ", " : "") << "{\"file_off\": " << uint64_t(i) * psize << ", \"vdev\": 0, \"dva_offset\": "
               << (i ? dva1 : 0) << ", \"asize\": " << asize << ", \"lsize\": " << (i ? lsize1 : psize)
               << ", \"psize\": " << psize << ", \"cksum\": [" << w[0] << ", " << w[1] << ", " << w[2] << ", " << w[3]
               << "], \"blkid\": " << 242 + i << "}";
        }
        js << "]}";
        const std::string zb = dir + "/padfix_blocks_" + std::to_string(lsize1) + ".json";
        std::ofstream(zb) << js.str();
        return zb;
    };
    Request req;
    req.format = "zfs";
    req.images = images;
    req.mapfiles = mapfiles;
    req.zfs_blocks = listing(psize);
    const FileResult plain = zfs_read_file(req); /* no --eof-known: the plain read */
    uint64_t plain_lost = 0;
    for (const auto &f : plain.pr.failures) {
        plain_lost += f.len;
        CHECK(f.reason.rfind("block 243: ", 0) == 0);
        CHECK(f.reason.find(EOF_KNOWN_ZERO_NOT_SERVED) == std::string::npos);
    }
    CHECK(plain_lost == 16384);
    CHECK_FALSE(plain.stats.has("zfs_eof_known"));

    Request rq = req;
    rq.opts["eof_known"] = "1";
    const FileResult fx = zfs_read_file(rq);
    CHECK(fx.pr.failures.empty());
    CHECK(fx.pr.data == truth);
    uint64_t verified = 0;
    for (const auto &rb : fx.pr.recovered) {
        CHECK(rb.verdict == Verdict::BlockChecksumVerified);
        CHECK(rb.how.find("EOF zero padding: 32 unreadable 512-byte pieces") != std::string::npos);
        verified += rb.len;
    }
    CHECK(verified == 16384); /* D0 at sectors 9..12; D1 there is padding (read as zeros, not rebuilt) */
    const Json &ek = fx.stats.at("zfs_eof_known");
    CHECK(ek.at("blocks_known_unreadable").as_int() == 1);
    CHECK(ek.at("known_sectors_unreadable").as_int() == 32);
    CHECK(ek.at("blocks_attempted").as_int() == 1);
    CHECK(ek.at("blocks_served").as_int() == 1);
    CHECK(ek.at("blocks_not_uncompressed").as_int() == 0);
    CHECK(fx.stats.at("zfs_blkptr_cksum").at("verified").as_int() == 1);

    /* the same block listed as compressed (lsize != psize): never masked, exactly the plain read */
    rq.zfs_blocks = listing(2 * psize);
    const FileResult cz = zfs_read_file(rq);
    CHECK(cz.pr.data == plain.pr.data);
    REQUIRE(cz.pr.failures.size() == plain.pr.failures.size());
    for (size_t i = 0; i < cz.pr.failures.size(); i++) {
        CHECK(cz.pr.failures[i].off == plain.pr.failures[i].off);
        CHECK(cz.pr.failures[i].reason == plain.pr.failures[i].reason);
    }
    CHECK(cz.stats.at("zfs_eof_known").at("blocks_not_uncompressed").as_int() == 1);
    CHECK(cz.stats.at("zfs_eof_known").at("blocks_served").as_int() == 0);
    for (const auto &p : images)
        std::remove(p.c_str());
    for (const auto &p : mapfiles)
        if (p != "-")
            std::remove(p.c_str());
    std::remove(listing(psize).c_str());
    std::remove(listing(2 * psize).c_str());
}

TEST_CASE("zfs EOF padding: only a listing block that says encrypted false allows an unverified rebuild",
          "[zfs][eof_known]") {
    CHECK(listing_block_unencrypted(Json::parse(R"({"psize": 4096, "lsize": 4096, "encrypted": false})")));
    CHECK_FALSE(listing_block_unencrypted(Json::parse(R"({"psize": 4096, "lsize": 4096, "encrypted": true})")));
    CHECK_FALSE(listing_block_unencrypted(Json::parse(R"({"psize": 4096, "lsize": 4096})")));
}
