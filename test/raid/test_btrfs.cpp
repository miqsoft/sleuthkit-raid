/* btrfs backend unit tests.
 *
 * Part 1 (always run): synthetic chunk layouts built in memory for every profile (SINGLE, DUP,
 * RAID0, RAID1, RAID1C3, RAID1C4, RAID10, RAID5, RAID6), laid out as the kernel's
 * __btrfs_map_block places them, read back through ChunkStream.read_partial: whole reads, reads
 * across stripe boundaries, missing devices, bad sectors (per-position RAID5/6 rebuild at 4096
 * then 512 B; P, Q and P+Q), short reads, mirror fallback, every csum-verify outcome.
 *
 * Part 2 (needs BTRFS_FIXTURES = a directory holding the Dissect btrfs test images
 * tests/_data/btrfs-*.bin, gunzipped): real mkfs.btrfs filesystems, file mode end to end.
 * Mapfile tests additionally need RAID_TEST_TMPDIR (a writable directory for small mapfiles).
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/btrfs_chunk.hpp"
#include "tsk/raid/gf256.hpp"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <random>
#include <set>
#include <sstream>
#include <sys/stat.h>

using namespace tsk_raid;
using namespace tsk_raid::btrfs;

namespace {

/* A Source over a buffer with injectable unreadable ranges (an image's own I/O errors). */
class TestSource : public Source {
  public:
    explicit TestSource(std::vector<uint8_t> b) : buf(std::move(b)) {}
    uint64_t size() const override { return buf.size(); }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr;
        pr.data.assign(len, 0);
        uint64_t n = off >= buf.size() ? 0 : std::min<uint64_t>(len, buf.size() - off);
        if (n) std::memcpy(pr.data.data(), buf.data() + off, n);
        for (auto &b : bad) {
            uint64_t s = std::max(b.first, off), e = std::min(b.first + b.second, off + len);
            if (s < e) {
                std::fill(pr.data.begin() + (s - off), pr.data.begin() + (e - off), 0);
                pr.failures.push_back(Gap{s, e - s, "I/O error: test bad sector"});
            }
        }
        if (n < len) pr.failures.push_back(Gap{off + n, len - n, "read past end of source"});
        return pr;
    }
    std::vector<uint8_t> buf;
    std::vector<std::pair<uint64_t, uint64_t>> bad;
};

/* Overlay over another Source: patched bytes, injected bad ranges (no file is ever written). */
class OverlaySource : public Source {
  public:
    explicit OverlaySource(SourcePtr in) : inner(std::move(in)) {}
    uint64_t size() const override { return inner->size(); }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr = inner->read_partial(off, len);
        for (auto &p : patches)
            for (size_t i = 0; i < p.second.size(); i++) {
                uint64_t a = p.first + i;
                if (a >= off && a < off + len) pr.data[a - off] = p.second[i];
            }
        for (auto &b : bad) {
            uint64_t s = std::max(b.first, off), e = std::min(b.first + b.second, off + len);
            if (s < e) pr.failures.push_back(Gap{s, e - s, "I/O error: overlay bad range"});
        }
        return pr;
    }
    SourcePtr inner;
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> patches;
    std::vector<std::pair<uint64_t, uint64_t>> bad;
};

const uint64_t C0 = 0x100000; /* logical start of the synthetic chunk */

struct Layout {
    uint64_t type;
    int n;      /* num_stripes */
    int sub;    /* sub_stripes */
    uint64_t sl; /* stripe_len */
    uint64_t length;
    std::vector<uint8_t> logical;
    std::vector<std::shared_ptr<TestSource>> devs;
    std::vector<int> stripe_dev;       /* device index of each stripe */
    std::vector<uint64_t> stripe_off;  /* offset of each stripe on its device */
    std::vector<bool> missing;         /* per device */
};

int nparity_of(uint64_t t) { return (t & BG_RAID6) ? 2 : (t & BG_RAID5) ? 1 : 0; }

/* Lay `rows` full rows of random data out as the kernel would. */
Layout make_layout(uint64_t type, int n, uint64_t sl = 65536, int rows = 3, int sub = 0, uint32_t seed = 1) {
    Layout L;
    L.type = type;
    L.n = n;
    L.sub = sub ? sub : ((type & BG_RAID10) ? 2 : (type & BG_DUP) ? 0 : 1);
    L.sl = sl;
    const int np = nparity_of(type);
    int data_cols;
    if (type & BG_RAID0) data_cols = n;
    else if (type & BG_RAID10) data_cols = n / L.sub;
    else if (type & BG_RAID56_MASK) data_cols = n - np;
    else data_cols = 1;
    L.length = sl * data_cols * rows;
    std::mt19937 rng(seed);
    L.logical.resize(L.length);
    for (auto &b : L.logical) b = (uint8_t)rng();
    const int ndev = (type & BG_DUP) ? 1 : n;
    const uint64_t dev_size = 0x10000 + sl * rows * ((type & BG_DUP) ? 2 : 1) + 0x10000 + L.length * 2;
    for (int d = 0; d < ndev; d++) L.devs.push_back(std::make_shared<TestSource>(std::vector<uint8_t>(dev_size, 0)));
    L.missing.assign(ndev, false);
    for (int s = 0; s < n; s++) {
        L.stripe_dev.push_back((type & BG_DUP) ? 0 : s);
        L.stripe_off.push_back(0x10000 + ((type & BG_DUP) ? s * (L.length + 0x10000) : 0x1000 * s));
    }
    auto put = [&](int stripe, uint64_t off, uint8_t v) { L.devs[L.stripe_dev[stripe]]->buf[L.stripe_off[stripe] + off] = v; };
    if (type & BG_RAID56_MASK) {
        for (int row = 0; row < rows; row++) {
            for (uint64_t b = 0; b < sl; b++) {
                uint8_t p = 0, q = 0;
                for (int c = 0; c < data_cols; c++) {
                    uint8_t d = L.logical[(row * data_cols + c) * sl + b];
                    put((row + c) % n, row * sl + b, d);
                    p ^= d;
                    q ^= gf::mul(gf::pow_g(c), d);
                }
                put((row + data_cols) % n, row * sl + b, p);
                if (np == 2) put((row + data_cols + 1) % n, row * sl + b, q);
            }
        }
    } else {
        for (uint64_t l = 0; l < L.length; l++) {
            uint64_t stripe_nr = l / sl, so = l % sl;
            if (type & BG_RAID0) {
                put((int)(stripe_nr % n), (stripe_nr / n) * sl + so, L.logical[l]);
            } else if (type & BG_RAID10) {
                uint64_t factor = n / L.sub;
                for (int j = 0; j < L.sub; j++)
                    put((int)((stripe_nr % factor) * L.sub + j), (stripe_nr / factor) * sl + so, L.logical[l]);
            } else {
                for (int s = 0; s < n; s++) put(s, l, L.logical[l]);
            }
        }
    }
    return L;
}

std::shared_ptr<ChunkStream> make_stream(Layout &L, bool allow_beyond = false) {
    Chunk c;
    c.offset = C0;
    c.length = L.length;
    c.stripe_length = L.sl;
    c.type = BG_DATA | L.type;
    c.num_stripes = (uint16_t)L.n;
    c.sub_stripes = (uint16_t)((L.type & BG_RAID10) ? L.sub : 1);
    c.data_stripes = 0;
    for (int s = 0; s < L.n; s++) {
        Stripe st;
        int d = L.stripe_dev[s];
        st.dev = L.missing[d] ? nullptr : std::make_shared<Device>(L.devs[d], "dev" + std::to_string(d));
        st.offset = L.stripe_off[s];
        st.devid = d + 1;
        st.dev_uuid = "00000000-0000-0000-0000-00000000000" + std::to_string(d);
        c.stripes.push_back(st);
    }
    auto cs = std::make_shared<ChunkStream>();
    cs->set_allow_missing_beyond_tolerance(allow_beyond);
    cs->add_chunk(c);
    return cs;
}

/* physical (device, offset) of logical byte l of a RAID5/6 layout's data, and of its P / Q */
struct Phys {
    int dev;
    uint64_t off;
};
Phys raid56_data(const Layout &L, uint64_t l) {
    int dc = L.n - nparity_of(L.type);
    uint64_t snr = l / L.sl, row = snr / dc, col = snr % dc;
    int s = (int)((row + col) % L.n);
    return {L.stripe_dev[s], L.stripe_off[s] + row * L.sl + l % L.sl};
}
Phys raid56_parity(const Layout &L, uint64_t l, int which /* 0 P, 1 Q */) {
    int dc = L.n - nparity_of(L.type);
    uint64_t row = (l / L.sl) / dc;
    int s = (int)((row + dc + which) % L.n);
    return {L.stripe_dev[s], L.stripe_off[s] + row * L.sl + l % L.sl};
}

bool equal_logical(const Layout &L, const PartialRead &pr, uint64_t off = 0) {
    return std::memcmp(pr.data.data(), L.logical.data() + off, pr.data.size()) == 0;
}

/* A mirror profile (RAID1/RAID1C3/RAID1C4/DUP/RAID10): the 512-byte logical units (offsets from C0 / 512)
 * whose first copy (stripe 0; RAID10: the first stripe of the column's mirror group) is on a missing
 * device while another copy is present -- the units a read serves from a later copy. */
std::set<uint64_t> later_copy_units(const Layout &L) {
    std::set<uint64_t> out;
    for (uint64_t l = 0; l < L.length; l += 512) {
        int first = 0, ncopies = L.n;
        if (L.type & BG_RAID10) {
            first = (int)(((l / L.sl) % (uint64_t)(L.n / L.sub)) * L.sub);
            ncopies = L.sub;
        }
        bool other = false;
        for (int j = 1; j < ncopies; j++) other = other || !L.missing[L.stripe_dev[first + j]];
        if (L.missing[L.stripe_dev[first]] && other) out.insert(l / 512);
    }
    return out;
}

/* the 512-byte units (offsets from C0 / 512) the recovered ranges cover */
std::set<uint64_t> recovered_units(const PartialRead &pr) {
    std::set<uint64_t> out;
    for (const auto &r : pr.recovered)
        for (uint64_t p = r.off - C0; p < r.off - C0 + r.len; p += 512) out.insert(p / 512);
    return out;
}

/* A verifier with known-good crc32c per sector; behaviour switchable per test. */
class FakeVerifier : public CsumVerifier {
  public:
    FakeVerifier(const Layout &L, uint32_t sector) : sec(sector) {
        for (uint64_t s = 0; s + sector <= L.length; s += sector) good[C0 + s] = crc32c(L.logical.data() + s, sector);
    }
    uint32_t sector_size() const override { return sec; }
    std::optional<bool> verify_data_sector(uint64_t logical, const uint8_t *data, size_t len) override {
        calls++;
        if (mode == 1) return std::nullopt;
        if (mode == 2) throw std::runtime_error("boom");
        REQUIRE(len == sec);
        return crc32c(data, len) == good.at(logical);
    }
    std::string csum_unverified_reason(uint64_t) override { return "unverified: test says no checksum"; }
    uint32_t sec;
    int mode = 0;
    int calls = 0;
    std::map<uint64_t, uint32_t> good;
};

const char *FIX = std::getenv("BTRFS_FIXTURES");
std::string fx(const std::string &n) { return std::string(FIX ? FIX : "") + "/btrfs-" + n + ".bin"; }
bool have_fixtures() {
    struct stat st;
    return FIX && stat(fx("raid5-1").c_str(), &st) == 0;
}

std::vector<uint8_t> large_txt(char c = 'a') {
    std::vector<uint8_t> v(5242880, (uint8_t)c);
    v.push_back('\n');
    return v;
}

Request file_req(std::vector<std::string> images, const std::string &path, uint64_t window = 0) {
    Request r;
    r.format = "btrfs";
    r.images = std::move(images);
    r.mapfiles.assign(r.images.size(), "-");
    r.target_path = path;
    r.read_window = window;
    return r;
}

std::vector<DevicePtr> fixture_devices(const std::vector<std::string> &names,
                                       std::vector<std::shared_ptr<OverlaySource>> *ov = nullptr) {
    std::vector<DevicePtr> d;
    for (auto &n : names) {
        auto m = std::make_shared<MemberSource>(fx(n));
        auto o = std::make_shared<OverlaySource>(m);
        if (ov) ov->push_back(o);
        d.push_back(std::make_shared<Device>(o, n));
    }
    return d;
}

} // namespace

/* =========================================================== Part 1: synthetic chunk layouts */

TEST_CASE("btrfs: helpers match Python's formatting and the kernel's hashes", "[btrfs]") {
    CHECK(hex(0) == "0x0");
    CHECK(hex(0xcfa0000) == "0xcfa0000");
    const uint8_t u[16] = {0x74, 0x38, 0x72, 0x26, 0xfa, 0x97, 0x4f, 0x42, 0xa2, 0x76, 0x9b, 0xb0, 0x7c, 0xe5, 0xe6, 0x2d};
    CHECK(uuid_str(u) == "74387226-fa97-4f42-a276-9bb07ce5e62d");
    CHECK(crc32c((const uint8_t *)"123456789", 9) == 0xE3069283u);
    /* "default" subvolume dir item hash used by every btrfs: crc32c(~1, "default") */
    CHECK(name_hash("default") == 0x8dbfc2d2u);
    CHECK(profile_name(BG_DATA | BG_RAID1C3) == "RAID1C3");
    CHECK(profile_name(BG_METADATA) == "SINGLE");
    CHECK(profile_name(BG_RAID1C4 | BG_SYSTEM) == "RAID1C4");
}

TEST_CASE("btrfs: every profile reads back whole and across stripe boundaries", "[btrfs]") {
    struct P {
        uint64_t t;
        int n;
    } profiles[] = {{0, 1},          {BG_DUP, 2},     {BG_RAID0, 3},   {BG_RAID1, 2},   {BG_RAID1C3, 3},
                    {BG_RAID1C4, 4}, {BG_RAID10, 4},  {BG_RAID10, 6},  {BG_RAID10, 2},  {BG_RAID5, 3},
                    {BG_RAID5, 4},   {BG_RAID6, 4},   {BG_RAID6, 5},   {BG_RAID5, 2},   {BG_RAID6, 3}};
    for (auto p : profiles) {
        Layout L = make_layout(p.t, p.n);
        auto cs = make_stream(L);
        INFO(profile_name(p.t) << " x" << p.n);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(pr.recovered.empty());
        CHECK(equal_logical(L, pr));
        /* odd-sized reads crossing stripe and row boundaries */
        for (uint64_t off : {uint64_t(1), uint64_t(65535), uint64_t(65536 + 4095), uint64_t(L.length - 70000)}) {
            PartialRead q = cs->read_partial(C0 + off, 70000 > L.length - off ? L.length - off : 70000);
            CHECK(q.failures.empty());
            CHECK(equal_logical(L, q, off));
        }
        CHECK(cs->size() == C0 + L.length);
    }
}

TEST_CASE("btrfs: stripe length comes from the chunk item", "[btrfs]") {
    for (uint64_t sl : {uint64_t(16384), uint64_t(32768), uint64_t(131072)}) {
        for (uint64_t t : {uint64_t(BG_RAID0), uint64_t(BG_RAID10), uint64_t(BG_RAID5), uint64_t(BG_RAID6)}) {
            Layout L = make_layout(t, t == BG_RAID10 ? 4 : 4, sl, 4);
            auto cs = make_stream(L);
            PartialRead pr = cs->read_partial(C0, L.length);
            INFO(profile_name(t) << " stripe_len " << sl);
            CHECK(pr.failures.empty());
            CHECK(equal_logical(L, pr));
        }
    }
}

TEST_CASE("btrfs: RAID10 with more than one mirror pair maps column k to stripe k*sub_stripes", "[btrfs]") {
    /* stripe k holds a copy of column k-1's pair; the kernel reads stripe k*2 */
    Layout L = make_layout(BG_RAID10, 4);
    auto cs = make_stream(L);
    PartialRead pr = cs->read_partial(C0 + 65536, 65536); /* column 1 of row 0 */
    CHECK(equal_logical(L, pr, 65536));
    /* a device missing (BTRFS_RAID_ATTRIBUTES: RAID10 tolerates one): still whole */
    L.missing[2] = true;
    auto cs2 = make_stream(L);
    PartialRead pr2 = cs2->read_partial(C0, L.length);
    CHECK(pr2.failures.empty());
    /* column 1's first copy (stripe 2) is missing: its bytes come from stripe 3, an unverified copy */
    CHECK(recovered_units(pr2) == later_copy_units(L));
    CHECK(recovered_units(pr2).size() * 512 == L.length / 2);
    for (auto &r : pr2.recovered) CHECK(r.verdict == Verdict::UnverifiedCopy);
    CHECK(equal_logical(L, pr2));
}

TEST_CASE("btrfs: missing devices within tolerance; beyond tolerance refuses at add (not RAID10)", "[btrfs]") {
    struct P {
        uint64_t t;
        int n;
        std::vector<int> drop;
        bool rebuilt;
    } cases[] = {{BG_RAID1, 2, {0}, false},      {BG_RAID1C3, 3, {0, 1}, false}, {BG_RAID1C4, 4, {0, 1, 2}, false},
                 {BG_RAID10, 4, {1}, false},  {BG_RAID5, 3, {0}, true},       {BG_RAID5, 3, {2}, true},
                 {BG_RAID6, 4, {0, 1}, true},    {BG_RAID6, 5, {1, 4}, true},    {BG_RAID6, 4, {3}, true},
                 /* two missing devices in different
                  * mirror groups -- admitted at add, every byte read from the group's other copy */
                 {BG_RAID10, 4, {0, 3}, false},  {BG_RAID10, 6, {1, 2, 5}, false}};
    for (auto &c : cases) {
        Layout L = make_layout(c.t, c.n);
        for (int d : c.drop) L.missing[d] = true;
        auto cs = make_stream(L);
        INFO(profile_name(c.t) << " x" << c.n << " drop " << c.drop.size());
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
        if (c.rebuilt) { /* parity rebuilds */
            CHECK(!pr.recovered.empty());
            for (auto &r : pr.recovered) CHECK(r.how.find(" missing") != std::string::npos);
        } else { /* mirror reads: tagged exactly where the first copy is missing */
            CHECK(recovered_units(pr) == later_copy_units(L));
            for (auto &r : pr.recovered) {
                CHECK(r.verdict == Verdict::UnverifiedCopy);
                CHECK(r.how.find("unavailable/unreadable, used mirror copy on stripe ") != std::string::npos);
            }
        }
    }
    /* beyond tolerance: ChunkStream.add throws */
    struct B {
        uint64_t t;
        int n;
        std::vector<int> drop;
    } beyond[] = {{0, 1, {0}}, {BG_RAID0, 3, {1}}, {BG_RAID1, 2, {0, 1}}, {BG_RAID5, 3, {0, 1}}, {BG_RAID6, 4, {0, 1, 2}},
                  {BG_DUP, 2, {0}}};
    for (auto &b : beyond) {
        Layout L = make_layout(b.t, b.n);
        for (int d : b.drop) L.missing[d] = true;
        INFO(profile_name(b.t));
        try {
            make_stream(L);
            FAIL("no Error");
        } catch (const Error &e) {
            CHECK(std::string(e.what()).rfind("Missing stripe disk for chunk offset 0x100000: ", 0) == 0);
        }
    }
    /* RAID10 is never refused at add and never 'beyond tolerance': a whole mirror group absent
     * is a read-time failure of that group's stripes only */
    {
        Layout L = make_layout(BG_RAID10, 4);
        L.missing[0] = L.missing[1] = true;
        auto cs = make_stream(L);
        REQUIRE(cs->chunks().size() == 1);
        CHECK_FALSE(cs->chunks()[0].beyond_tolerance);
        PartialRead pr = cs->read_partial(C0, L.length);
        REQUIRE_FALSE(pr.failures.empty());
        CHECK(pr.failures[0].reason == "No readable copy for chunk offset 0x100000 row 0: stripe 0 (devid 1) missing; "
                                       "stripe 1 (devid 2) missing");
        uint64_t lost = 0;
        for (const auto &f : pr.failures)
            lost += f.len;
        CHECK(lost == L.length / 2); /* exactly group 0's columns */
    }
}

TEST_CASE("btrfs: allow_missing_beyond_tolerance: only genuine surviving copies, else Gaps", "[btrfs]") {
    /* expected: which logical bytes still have a genuine source, and the reason of the first Gap */
    struct B {
        uint64_t t;
        int n;
        std::vector<int> drop;
        std::string reason; /* the first failure's reason ("" = no failure, "?" = not pinned) */
    } cases[] = {
        {0, 1, {0}, "Stripe 0 of chunk 0x100000 (<BTRFS_BLOCK_GROUP: 0>) is on missing device 1 "
                    "(00000000-0000-0000-0000-000000000000) and the profile holds no other copy of it"},
        {BG_RAID0, 3, {1}, "Stripe 1 of chunk 0x100000 (<BTRFS_BLOCK_GROUP.RAID0: 8>) is on missing device 2 "
                           "(00000000-0000-0000-0000-000000000001) and the profile holds no other copy of it"},
        {BG_RAID1, 2, {0, 1}, "No surviving copy for chunk 0x100000 (<BTRFS_BLOCK_GROUP.RAID1: 16>): all 2 stripes missing"},
        {BG_RAID1C3, 3, {0, 1, 2}, "No surviving copy for chunk 0x100000 (<BTRFS_BLOCK_GROUP.RAID1C3: 512>): all 3 stripes missing"},
        {BG_DUP, 2, {0}, "No surviving copy for chunk 0x100000 (<BTRFS_BLOCK_GROUP.DUP: 32>): all 2 stripes missing"},
        /* RAID10 is read per mirror group. Column 0's target stripe 0 is
         * missing but its partner stripe 1 holds it: no Gap (earlier versions: "Stripe 0 of chunk ... is on
         * missing device 1 ... no other copy of it", the conservative refusal) */
        {BG_RAID10, 4, {0, 3}, ""},
        {BG_RAID10, 4, {1, 3}, ""}, /* both targets (stripes 0 and 2) present: everything reads */
        {BG_RAID10, 4, {1, 2}, ""},
        /* a whole mirror group absent: its columns are Gaps, the other group's read */
        {BG_RAID10, 4, {0, 1}, "No readable copy for chunk offset 0x100000 row 0: stripe 0 (devid 1) missing; "
                               "stripe 1 (devid 2) missing"},
        {BG_RAID10, 4, {2, 3, 1}, "?"},
        {BG_RAID10, 6, {2, 3}, "?"},
        {BG_RAID5, 3, {0, 1}, "?"},
        {BG_RAID6, 4, {0, 1, 2}, "?"},
    };
    for (auto &b : cases) {
        Layout L = make_layout(b.t, b.n);
        for (int d : b.drop) L.missing[d] = true;
        INFO(profile_name(b.t) << " x" << b.n << " drop " << b.drop.size());
        auto cs = make_stream(L, true);
        REQUIRE(cs->chunks().size() == 1);
        /* a RAID10 chunk is never flagged beyond tolerance (per-group check at read time) */
        CHECK(cs->chunks()[0].beyond_tolerance == !(b.t & BG_RAID10));
        auto avail = [&](uint64_t l) -> bool {
            uint64_t snr = l / L.sl;
            if (b.t == 0) return !L.missing[0];
            if (b.t & BG_RAID0) return !L.missing[snr % L.n];
            if (b.t & BG_RAID10) { /* any copy of the column's mirror group */
                const int g = (int)((snr % (L.n / L.sub)) * L.sub);
                for (int j = 0; j < L.sub; j++)
                    if (!L.missing[g + j]) return true;
                return false;
            }
            if (b.t & BG_RAID56_MASK) return !L.missing[raid56_data(L, l).dev];
            for (int s = 0; s < L.n; s++)
                if (!L.missing[L.stripe_dev[s]]) return true;
            return false;
        };
        PartialRead pr = cs->read_partial(C0, L.length);
        std::set<uint64_t> want, got;
        for (uint64_t l = 0; l < L.length; l += 512)
            if (!avail(l)) want.insert(l / 512);
        for (auto &g : pr.failures)
            for (uint64_t p = g.off - C0; p < g.off - C0 + g.len; p += 512) got.insert(p / 512);
        CHECK(got == want);
        bool data_ok = true;
        for (uint64_t l = 0; l < L.length; l++)
            if ((avail(l) ? L.logical[l] : 0) != pr.data[l]) {
                data_ok = false;
                break;
            }
        CHECK(data_ok); /* surviving bytes as written; Gaps zero-filled, never another device's bytes */
        if (b.reason.empty()) {
            CHECK(pr.failures.empty());
        } else if (b.reason != "?") {
            REQUIRE(!pr.failures.empty());
            CHECK(pr.failures[0].reason == b.reason);
        }
        if (b.t & BG_RAID56_MASK) {
            for (auto &r : pr.recovered) CHECK(r.how.find(" missing") != std::string::npos);
        } else if (b.t & (BG_RAID1_MASK | BG_DUP | BG_RAID10)) { /* a later copy served: tagged, nothing else */
            CHECK(recovered_units(pr) == later_copy_units(L));
            for (auto &r : pr.recovered) CHECK(r.verdict == Verdict::UnverifiedCopy);
        } else {
            CHECK(pr.recovered.empty());
        }
    }
    /* within tolerance the flag changes nothing: beyond_tolerance false, the same rebuild */
    Layout L = make_layout(BG_RAID5, 3);
    L.missing[0] = true;
    auto cs = make_stream(L, true);
    CHECK_FALSE(cs->chunks()[0].beyond_tolerance);
    PartialRead pr = cs->read_partial(C0, L.length);
    CHECK(pr.failures.empty());
    CHECK(equal_logical(L, pr));
    /* default off: still refuses at add */
    Layout L2 = make_layout(BG_RAID0, 3);
    L2.missing[1] = true;
    CHECK_THROWS_AS(make_stream(L2), Error);
}

TEST_CASE("btrfs: RAID5/6 missing-member rebuild details and every reconstruction path", "[btrfs]") {
    /* RAID5: the missing device's data columns come back as "stripe N missing" */
    Layout L = make_layout(BG_RAID5, 3);
    L.missing[1] = true;
    auto cs = make_stream(L);
    PartialRead pr = cs->read_partial(C0, L.length);
    REQUIRE(equal_logical(L, pr));
    std::set<std::string> how;
    for (auto &r : pr.recovered) how.insert(r.how);
    CHECK(how == std::set<std::string>{"stripe 1 missing"});
    uint64_t rb = 0;
    for (auto &r : pr.recovered) rb += r.len;
    CHECK(rb == 2 * 65536); /* two of the three rows put a data column on device 1 */

    /* RAID6 P+Q (two data columns lost), Q only (data + P lost) */
    Layout L6 = make_layout(BG_RAID6, 5, 65536, 5);
    L6.missing[0] = true;
    L6.missing[1] = true;
    auto cs6 = make_stream(L6);
    PartialRead p6 = cs6->read_partial(C0, L6.length);
    CHECK(p6.failures.empty());
    CHECK(equal_logical(L6, p6));
}

TEST_CASE("btrfs: RAID5/6 bad sectors are rebuilt per position at 512 B", "[btrfs]") {
    SECTION("RAID5: bad sectors on two devices at different positions of one row: all recovered") {
        Layout L = make_layout(BG_RAID5, 3);
        Phys a = raid56_data(L, 1000);          /* row 0, column 0 */
        Phys b = raid56_data(L, 65536 + 8192);  /* row 0, column 1 */
        L.devs[a.dev]->bad.push_back({a.off / 512 * 512, 512});
        L.devs[b.dev]->bad.push_back({b.off / 512 * 512, 512});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
        REQUIRE(pr.recovered.size() == 2);
        CHECK(pr.recovered[0].off == C0 + 512);
        CHECK(pr.recovered[0].len == 512);
        CHECK(pr.recovered[0].how == "stripe read failed (I/O error: test bad sector), reconstructed");
        CHECK(pr.recovered[1].off == C0 + 65536 + 8192);
        CHECK(pr.recovered[1].len == 512);
    }
    SECTION("RAID5: the same position on two data columns is lost, exactly 512 B each") {
        Layout L = make_layout(BG_RAID5, 3);
        Phys a = raid56_data(L, 4096);
        Phys b = raid56_data(L, 65536 + 4096);
        L.devs[a.dev]->bad.push_back({a.off, 512});
        L.devs[b.dev]->bad.push_back({b.off, 512});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        REQUIRE(pr.failures.size() == 2);
        CHECK(pr.failures[0].off == C0 + 4096);
        CHECK(pr.failures[0].len == 512);
        CHECK(pr.failures[0].reason == "Cannot reconstruct chunk offset 0x100000: too many missing stripes to recover");
        CHECK(pr.failures[1].off == C0 + 65536 + 4096);
        for (auto &f : pr.failures)
            CHECK(std::all_of(pr.data.begin() + (f.off - C0), pr.data.begin() + (f.off - C0 + f.len), [](uint8_t x) { return x == 0; }));
        /* everything else as written */
        std::vector<uint8_t> want = L.logical;
        for (auto &f : pr.failures) std::fill(want.begin() + (f.off - C0), want.begin() + (f.off - C0 + f.len), 0);
        CHECK(pr.data == want);
    }
    SECTION("RAID5: data and P bad at one position: no surviving parity") {
        Layout L = make_layout(BG_RAID5, 3);
        Phys a = raid56_data(L, 0);
        Phys p = raid56_parity(L, 0, 0);
        L.devs[a.dev]->bad.push_back({a.off, 512});
        L.devs[p.dev]->bad.push_back({p.off, 512});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, 65536);
        REQUIRE(pr.failures.size() == 1);
        CHECK(pr.failures[0].len == 512);
        CHECK(pr.failures[0].reason ==
              "Cannot reconstruct chunk offset 0x100000: missing data stripe with no surviving parity to reconstruct it from");
    }
    SECTION("RAID6: Q path (data + P bad), P+Q path (two data bad), three bad = lost") {
        Layout L = make_layout(BG_RAID6, 5);
        Phys d0 = raid56_data(L, 0), p = raid56_parity(L, 0, 0);
        L.devs[d0.dev]->bad.push_back({d0.off, 512});
        L.devs[p.dev]->bad.push_back({p.off, 512});
        Phys x = raid56_data(L, 8192), y = raid56_data(L, 65536 + 8192);
        L.devs[x.dev]->bad.push_back({x.off, 512});
        L.devs[y.dev]->bad.push_back({y.off, 512});
        Phys u = raid56_data(L, 16384), v = raid56_data(L, 65536 + 16384), w = raid56_data(L, 2 * 65536 + 16384);
        L.devs[u.dev]->bad.push_back({u.off, 512});
        L.devs[v.dev]->bad.push_back({v.off, 512});
        L.devs[w.dev]->bad.push_back({w.off, 512});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        std::vector<uint8_t> want = L.logical;
        for (auto &f : pr.failures) std::fill(want.begin() + (f.off - C0), want.begin() + (f.off - C0 + f.len), 0);
        CHECK(pr.data == want);
        REQUIRE(pr.failures.size() == 3);
        for (auto &f : pr.failures) {
            CHECK(f.len == 512);
            CHECK(f.reason == "Cannot reconstruct chunk offset 0x100000: too many missing stripes to recover");
        }
        uint64_t rb = 0;
        for (auto &r : pr.recovered) rb += r.len;
        CHECK(rb == 3 * 512); /* d0 (via Q), x and y (via P+Q) */
    }
    SECTION("a missing member plus a bad sector on another one: recovered at that position only") {
        Layout L = make_layout(BG_RAID6, 4);
        L.missing[2] = true;
        Phys a = raid56_data(L, 100);
        if (a.dev == 2) a = raid56_data(L, 65536 + 100);
        L.devs[a.dev]->bad.push_back({a.off / 512 * 512, 512});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
    }
}

TEST_CASE("btrfs: a short read on a present member falls back to the redundancy", "[btrfs]") {
    SECTION("RAID5: truncated member image, tail rebuilt") {
        Layout L = make_layout(BG_RAID5, 3);
        Phys a = raid56_data(L, 2 * 65536 * 2 + 100); /* row 2 */
        L.devs[a.dev]->buf.resize(a.off + 1000);      /* truncate inside the unit */
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
        REQUIRE(!pr.recovered.empty());
        bool saw_short = false;
        for (auto &r : pr.recovered)
            if (r.how.find("short read on stripe") != std::string::npos) saw_short = true;
        CHECK(saw_short);
    }
    SECTION("RAID1 / DUP / RAID10: a bad or short copy is replaced by the other copy, tagged unverified copy") {
        for (uint64_t t : {uint64_t(BG_RAID1), uint64_t(BG_DUP), uint64_t(BG_RAID10), uint64_t(BG_RAID1C3)}) {
            Layout L = make_layout(t, t == BG_RAID10 ? 4 : t == BG_RAID1C3 ? 3 : 2);
            L.devs[0]->bad.push_back({L.stripe_off[0] + 5000, 3000});
            auto cs = make_stream(L);
            PartialRead pr = cs->read_partial(C0, L.length);
            INFO(profile_name(t));
            CHECK(pr.failures.empty());
            /* the read unit whose first copy failed (RAID10: column 0 of row 0; else the whole chunk span)
             * came from the next copy */
            REQUIRE(pr.recovered.size() == 1);
            CHECK(pr.recovered[0].off == C0);
            CHECK(pr.recovered[0].len == (t == BG_RAID10 ? 65536 : L.length));
            CHECK(pr.recovered[0].verdict == Verdict::UnverifiedCopy);
            CHECK(pr.recovered[0].how == std::string("primary stripe 0 (devid 1) unavailable/unreadable, used mirror "
                                                     "copy on stripe 1 (devid ") +
                                             (t == BG_DUP ? "1)" : "2)"));
            CHECK(equal_logical(L, pr));
        }
        Layout L = make_layout(BG_RAID1, 2);
        L.devs[0]->buf.resize(L.stripe_off[0] + 70000); /* copy 0 truncated */
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        REQUIRE(pr.recovered.size() == 1);
        CHECK(pr.recovered[0].verdict == Verdict::UnverifiedCopy);
        CHECK(equal_logical(L, pr));
    }
    SECTION("RAID1: both copies bad at one position: exactly that position is a gap") {
        Layout L = make_layout(BG_RAID1, 2);
        L.devs[0]->bad.push_back({L.stripe_off[0] + 4096, 4096});
        L.devs[1]->bad.push_back({L.stripe_off[1] + 6144, 1024});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        REQUIRE(pr.failures.size() == 1);
        CHECK(pr.failures[0].off == C0 + 6144);
        CHECK(pr.failures[0].len == 1024);
        CHECK(pr.failures[0].reason == "I/O error: test bad sector");
        std::vector<uint8_t> want = L.logical;
        std::fill(want.begin() + 6144, want.begin() + 7168, 0);
        CHECK(pr.data == want);
        /* only the bytes copy 1 served around the gap are tagged; copy 0 served the rest */
        REQUIRE(pr.recovered.size() == 2);
        CHECK(pr.recovered[0].off == C0 + 4096);
        CHECK(pr.recovered[0].len == 2048);
        CHECK(pr.recovered[1].off == C0 + 7168);
        CHECK(pr.recovered[1].len == 1024);
        for (auto &r : pr.recovered) CHECK(r.verdict == Verdict::UnverifiedCopy);
    }
    SECTION("SINGLE / RAID0: no redundancy, the unreadable 512 B are gaps") {
        Layout L = make_layout(BG_RAID0, 2);
        L.devs[1]->bad.push_back({L.stripe_off[1] + 512, 512});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        REQUIRE(pr.failures.size() == 1);
        CHECK(pr.failures[0].off == C0 + 65536 + 512);
        CHECK(pr.failures[0].len == 512);
    }
}

TEST_CASE("btrfs: bytes served by a later mirror copy are tagged unverified copy, first-copy bytes are not",
          "[btrfs]") {
    SECTION("RAID1: the first stripe's device missing") {
        Layout L = make_layout(BG_RAID1, 2);
        L.missing[0] = true;
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
        REQUIRE(pr.recovered.size() == 1);
        CHECK(pr.recovered[0].off == C0);
        CHECK(pr.recovered[0].len == L.length);
        CHECK(pr.recovered[0].verdict == Verdict::UnverifiedCopy);
        CHECK(std::string(verdict_str(pr.recovered[0].verdict)) == "unverified copy");
        CHECK(pr.recovered[0].how ==
              "primary stripe 0 (devid 1) unavailable/unreadable, used mirror copy on stripe 1 (devid 2)");
        CHECK(pr.outcome() == std::string("recovered"));
    }
    SECTION("RAID1: an unread range on the first copy tags exactly the read unit the second copy served") {
        Layout L = make_layout(BG_RAID1, 2);
        L.devs[0]->bad.push_back({L.stripe_off[0] + 8192, 512});
        auto cs = make_stream(L);
        PartialRead hit = cs->read_partial(C0 + 8192, 4096);
        CHECK(hit.failures.empty());
        CHECK(equal_logical(L, hit, 8192));
        REQUIRE(hit.recovered.size() == 1);
        CHECK(hit.recovered[0].off == C0 + 8192);
        CHECK(hit.recovered[0].len == 4096);
        CHECK(hit.recovered[0].verdict == Verdict::UnverifiedCopy);
        PartialRead miss = cs->read_partial(C0, 4096); /* the first copy reads: no tag */
        CHECK(miss.failures.empty());
        CHECK(miss.recovered.empty());
        CHECK(equal_logical(L, miss));
    }
    SECTION("first copy present (a later copy missing): no tag") {
        struct P {
            uint64_t t;
            int n;
            std::vector<int> drop;
        } cases[] = {{BG_RAID1, 2, {1}}, {BG_RAID1C3, 3, {2}}, {BG_RAID1C4, 4, {1, 3}}, {BG_RAID10, 4, {1, 3}}};
        for (auto &c : cases) {
            Layout L = make_layout(c.t, c.n);
            for (int d : c.drop) L.missing[d] = true;
            auto cs = make_stream(L);
            INFO(profile_name(c.t));
            PartialRead pr = cs->read_partial(C0, L.length);
            CHECK(pr.failures.empty());
            CHECK(pr.recovered.empty());
            CHECK(equal_logical(L, pr));
        }
    }
    SECTION("the csum pass leaves a copy alone: no bytes zeroed, the tag stays unverified copy") {
        Layout L = make_layout(BG_RAID1, 2);
        L.missing[0] = true;
        auto cs = make_stream(L);
        FakeVerifier v(L, 4096);
        for (auto &g : v.good) g.second ^= 1; /* every sector would mismatch, were it checked */
        cs->set_verifier(&v);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
        REQUIRE(pr.recovered.size() == 1);
        CHECK(pr.recovered[0].verdict == Verdict::UnverifiedCopy);
        CHECK(v.calls == 0);
    }
}

/* The synthetic cases of the Dissect extension's dissect.btrfs/tests/test_mirror_copy_tags.py on this
 * file's layouts, with the same expected ranges: a span the first copy did not serve is tagged whole;
 * when every copy fails somewhere in it, only the 4 KiB / 512 B sub-blocks another copy served,
 * coalesced within the unit. */
TEST_CASE("btrfs: copy tags match the Dissect extension's cases (sub-block retry, RAID10 groups)", "[btrfs]") {
    auto copy_units = [](const PartialRead &pr) {
        std::vector<std::pair<uint64_t, uint64_t>> v;
        for (const auto &r : pr.recovered) {
            CHECK(r.verdict == Verdict::UnverifiedCopy);
            v.emplace_back(r.off - C0, r.len);
        }
        return v;
    };
    using Ranges = std::vector<std::pair<uint64_t, uint64_t>>;
    const uint64_t SL = 65536;
    SECTION("every copy bad somewhere in one span: only copy 0's bad sub-block is tagged") {
        for (auto p : std::vector<std::pair<uint64_t, int>>{{BG_RAID1, 2}, {BG_RAID1C3, 3}, {BG_RAID1C4, 4}, {BG_DUP, 2}}) {
            Layout L = make_layout(p.first, p.second);
            for (int i = 0; i < p.second; i++)
                L.devs[L.stripe_dev[i]]->bad.push_back({L.stripe_off[i] + SL + i * 8192, 4096});
            auto cs = make_stream(L);
            INFO(profile_name(p.first));
            PartialRead pr = cs->read_partial(C0, L.length);
            CHECK(pr.failures.empty());
            CHECK(equal_logical(L, pr));
            CHECK(copy_units(pr) == Ranges{{SL, 4096}});
        }
    }
    SECTION("pieces next to a gap: tagged per side, the gap unchanged") {
        Layout L = make_layout(BG_RAID1, 2);
        L.devs[0]->bad.push_back({L.stripe_off[0] + 2 * SL, 4096});
        L.devs[1]->bad.push_back({L.stripe_off[1] + 2 * SL + 1024, 512});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        REQUIRE(pr.failures.size() == 1);
        CHECK(pr.failures[0].off == C0 + 2 * SL + 1024);
        CHECK(pr.failures[0].len == 512);
        CHECK(copy_units(pr) == Ranges{{2 * SL, 1024}, {2 * SL + 1536, 4096 - 1536}});
    }
    SECTION("RAID10: the first stripe missing tags its mirror group's columns only, one range per unit") {
        Layout L = make_layout(BG_RAID10, 4, SL, 4);
        L.missing[0] = true;
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
        CHECK(copy_units(pr) == Ranges{{0, SL}, {2 * SL, SL}, {4 * SL, SL}, {6 * SL, SL}});
        for (const auto &r : pr.recovered)
            CHECK(r.how == "primary stripe 0 (devid 1) unavailable/unreadable, used mirror copy on stripe 1 (devid 2)");
    }
    SECTION("RAID10: both copies of a unit bad at different places: only the sub-block from the mirror") {
        Layout L = make_layout(BG_RAID10, 4, SL, 4);
        L.devs[0]->bad.push_back({L.stripe_off[0], 4096});
        L.devs[1]->bad.push_back({L.stripe_off[1] + 16384, 4096});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
        CHECK(copy_units(pr) == Ranges{{0, 4096}});
    }
    SECTION("RAID10: the second group's first copy unread in row 1: that column whole") {
        Layout L = make_layout(BG_RAID10, 4, SL, 4);
        L.devs[2]->bad.push_back({L.stripe_off[2] + SL + 512, 512});
        auto cs = make_stream(L);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(copy_units(pr) == Ranges{{3 * SL, SL}});
    }
    SECTION("tags do not depend on the csum switch") {
        Layout L = make_layout(BG_RAID1, 2);
        L.devs[0]->bad.push_back({L.stripe_off[0] + SL, 512});
        auto cs = make_stream(L);
        for (bool verify : {true, false}) {
            PartialRead pr = cs->read_partial(C0, L.length, verify);
            CHECK(pr.failures.empty());
            CHECK(copy_units(pr) == Ranges{{0, L.length}});
        }
    }
}

TEST_CASE("btrfs: unmapped logical ranges", "[btrfs]") {
    Layout L = make_layout(BG_RAID1, 2);
    auto cs = make_stream(L);
    /* before the first chunk: zero, not a failure (a legitimate sparse gap) */
    PartialRead a = cs->read_partial(C0 - 4096, 8192);
    CHECK(a.failures.empty());
    CHECK(std::all_of(a.data.begin(), a.data.begin() + 4096, [](uint8_t x) { return x == 0; }));
    CHECK(std::memcmp(a.data.data() + 4096, L.logical.data(), 4096) == 0);
    /* past the last chunk: flagged */
    PartialRead b = cs->read_partial(C0 + L.length - 100, 300);
    REQUIRE(b.failures.size() == 1);
    CHECK(b.failures[0].off == C0 + L.length);
    CHECK(b.failures[0].len == 200);
    CHECK(b.failures[0].reason == "no chunk mapped for this offset");
}

TEST_CASE("btrfs: every rebuilt sector is checked against the csum tree", "[btrfs]") {
    SECTION("match: '; csum verified'") {
        Layout L = make_layout(BG_RAID5, 3);
        L.missing[0] = true;
        auto cs = make_stream(L);
        FakeVerifier v(L, 4096);
        cs->set_verifier(&v);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.failures.empty());
        CHECK(equal_logical(L, pr));
        REQUIRE(!pr.recovered.empty());
        for (auto &r : pr.recovered) {
            CHECK(r.how == "stripe 0 missing; csum verified");
            CHECK(r.verdict == Verdict::BlockChecksumVerified);
        }
        CHECK(v.calls == 2 * 16);
    }
    SECTION("stale parity: rebuild_csum_mismatch gap, rebuilt bytes zero, direct bytes kept") {
        Layout L = make_layout(BG_RAID5, 3);
        Phys a = raid56_data(L, 8192);
        Phys p = raid56_parity(L, 8192, 0);
        L.devs[a.dev]->bad.push_back({a.off, 512});    /* 512 B rebuilt ... */
        L.devs[p.dev]->buf[p.off + 7] ^= 0x55;         /* ... from stale parity */
        auto cs = make_stream(L);
        FakeVerifier v(L, 4096);
        cs->set_verifier(&v);
        PartialRead pr = cs->read_partial(C0, L.length);
        CHECK(pr.recovered.empty());
        REQUIRE(pr.failures.size() == 1);
        CHECK(pr.failures[0].off == C0 + 8192);
        CHECK(pr.failures[0].len == 512);
        CHECK(pr.failures[0].reason ==
              "rebuild_csum_mismatch: rebuilt data sector at logical 0x102000 does not match its data checksum (stale or "
              "corrupt parity)");
        std::vector<uint8_t> want = L.logical;
        std::fill(want.begin() + 8192, want.begin() + 8704, 0);
        CHECK(pr.data == want);
    }
    SECTION("no checksum / csum lookup failure: served, 'unverified: ...'") {
        Layout L = make_layout(BG_RAID5, 3);
        L.missing[2] = true;
        auto cs = make_stream(L);
        FakeVerifier v(L, 4096);
        cs->set_verifier(&v);
        v.mode = 1;
        PartialRead pr = cs->read_partial(C0, 65536 * 4);
        CHECK(pr.failures.empty());
        REQUIRE(!pr.recovered.empty());
        for (auto &r : pr.recovered) {
            CHECK(r.how == "stripe 2 missing; unverified: test says no checksum");
            CHECK(r.verdict == Verdict::UnverifiableRebuild);
        }
        v.mode = 2;
        PartialRead q = cs->read_partial(C0, 65536 * 4);
        for (auto &r : q.recovered) {
            CHECK(r.how == "stripe 2 missing; unverified: csum lookup failed (boom)");
            CHECK(r.verdict == Verdict::UnverifiableRebuild);
        }
    }
    SECTION("part of the sector unrecoverable: unverified, no mismatch verdict") {
        Layout L = make_layout(BG_RAID5, 3);
        Phys a = raid56_data(L, 0), b = raid56_data(L, 65536 + 1024);
        Phys a2 = raid56_data(L, 1024);
        L.devs[a.dev]->bad.push_back({a.off, 512});  /* rebuilt */
        L.devs[a2.dev]->bad.push_back({a2.off, 512}); /* lost: same position on both data columns */
        L.devs[b.dev]->bad.push_back({b.off, 512});
        auto cs = make_stream(L);
        FakeVerifier v(L, 4096);
        cs->set_verifier(&v);
        PartialRead pr = cs->read_partial(C0, 65536);
        REQUIRE(pr.failures.size() == 1);
        CHECK(pr.failures[0].off == C0 + 1024);
        REQUIRE(pr.recovered.size() == 1);
        CHECK(pr.recovered[0].off == C0);
        CHECK(pr.recovered[0].how ==
              "stripe read failed (I/O error: test bad sector), reconstructed; unverified: part of the sector is unrecoverable");
        CHECK(pr.recovered[0].verdict == Verdict::UnverifiableRebuild);
    }
    SECTION("a sector straddling the request is fetched whole for the check") {
        Layout L = make_layout(BG_RAID5, 3);
        L.missing[0] = true;
        auto cs = make_stream(L);
        FakeVerifier v(L, 4096);
        cs->set_verifier(&v);
        PartialRead pr = cs->read_partial(C0 + 1000, 2000);
        CHECK(pr.failures.empty());
        REQUIRE(pr.recovered.size() == 1);
        CHECK(pr.recovered[0].how == "stripe 0 missing; csum verified");
        CHECK(pr.recovered[0].verdict == Verdict::BlockChecksumVerified);
        CHECK(equal_logical(L, pr, 1000));
    }
}

TEST_CASE("btrfs: members read with ddrescue mapfile semantics", "[btrfs]") {
    const char *tmp = std::getenv("RAID_TEST_TMPDIR");
    if (!tmp || !have_fixtures()) {
        WARN("RAID_TEST_TMPDIR / BTRFS_FIXTURES not set: mapfile test skipped");
        return;
    }
    /* large.txt of the 2-device RAID5 fixture: find a data sector's device position */
    auto devs = fixture_devices({"raid5-1", "raid5-2"});
    Fs fs(devs);
    Inode ino = fs.get("large.txt");
    auto ex = fs.extents(ino);
    REQUIRE(ex);
    uint64_t logical = (*ex)[0].disk_offset + (*ex)[0].offset;
    const Chunk *c = fs.stream()->chunk_at(logical);
    REQUIRE(c);
    REQUIRE((c->type & BG_RAID5));
    uint64_t rel = logical - c->offset;
    uint64_t row = (rel / c->stripe_length) / c->data_stripes;
    int s = (int)(row % c->num_stripes); /* column 0 */
    uint64_t phys = c->stripes[s].offset + row * c->stripe_length + rel % c->stripe_length;
    std::string img = s == 0 ? fx("raid5-1") : fx("raid5-2");
    std::string mf = std::string(tmp) + "/s1a_btrfs_test.map";
    {
        std::ofstream m(mf);
        struct stat st;
        stat(img.c_str(), &st);
        m << "# test mapfile\n0x0 +\n";
        m << "0x0 0x" << std::hex << (phys + 4096) << " +\n";
        m << "0x" << (phys + 4096) << " 0x1000 -\n";
        m << "0x" << (phys + 8192) << " 0x" << ((uint64_t)st.st_size - phys - 8192) << " +\n";
    }
    Request r = file_req({fx("raid5-1"), fx("raid5-2")}, "large.txt");
    r.mapfiles[s] = mf;
    FileResult fr = btrfs_read_file(r);
    CHECK(fr.pr.data == large_txt());
    CHECK(fr.pr.failures.empty());
    REQUIRE(fr.pr.recovered.size() == 8); /* 4096 B bad, rebuilt as 8 x 512 */
    char want[256];
    snprintf(want, sizeof(want),
             "stripe read failed (simulated bad sector: read [%llu:%llu) overlaps [%llu:%llu)), reconstructed; csum verified",
             (unsigned long long)(phys + 4096), (unsigned long long)(phys + 4096 + 512), (unsigned long long)(phys + 4096),
             (unsigned long long)(phys + 8192));
    CHECK(fr.pr.recovered[0].how == want);
    CHECK(fr.pr.recovered[0].off == 4096);
    CHECK(fr.pr.recovered[0].len == 512);
    std::remove(mf.c_str());
}

/* ============================================================ Part 2: real Btrfs filesystems */

TEST_CASE("btrfs: file mode over every profile fixture", "[btrfs]") {
    if (!have_fixtures()) {
        WARN("BTRFS_FIXTURES not set: fixture tests skipped");
        return;
    }
    std::map<std::string, std::vector<std::string>> sets = {
        {"default", {"default"}},
        {"dup", {"dup-1", "dup-2"}},
        {"raid0", {"raid0-1", "raid0-2"}},
        {"raid1", {"raid1-1", "raid1-2"}},
        {"raid1c3", {"raid1c3-1", "raid1c3-2", "raid1c3-3"}},
        {"raid1c4", {"raid1c4-1", "raid1c4-2", "raid1c4-3", "raid1c4-4"}},
        {"raid10", {"raid10-1", "raid10-2"}},
        {"raid5", {"raid5-1", "raid5-2"}},
        {"raid6", {"raid6-1", "raid6-2", "raid6-3"}},
    };
    for (auto &kv : sets) {
        std::vector<std::string> imgs;
        for (auto &n : kv.second) imgs.push_back(fx(n));
        INFO(kv.first);
        FileResult fr = btrfs_read_file(file_req(imgs, "/large.txt"));
        CHECK(fr.pr.data == large_txt());
        CHECK(fr.pr.failures.empty());
        CHECK(fr.pr.recovered.empty());
        CHECK(fr.evidence_file_size == 5242881);
        CHECK(fr.length_source == "Btrfs inode size parsed from the evidence");
        CHECK(fr.reader_module == "tsk/raid/btrfs_raid.cpp");
        CHECK(fr.metadata_failures.size() == 0);
        FileResult fw = btrfs_read_file(file_req(imgs, "large.txt", 1000));
        CHECK(fw.pr.data.size() == 1000);
        CHECK(fw.length_source == "min(read window 1000, Btrfs inode size parsed from the evidence = 5242881)");
    }
}

TEST_CASE("btrfs: degraded fixtures (Dissect's own partial-profile cases)", "[btrfs]") {
    if (!have_fixtures()) return;
    /* dup / raid0 with a member missing: refused at open */
    for (auto imgs : std::vector<std::vector<std::string>>{{fx("dup-1")}, {fx("raid0-2")}}) {
        try {
            btrfs_read_file(file_req(imgs, "large.txt"));
            FAIL("not refused");
        } catch (const Refusal &e) {
            CHECK(std::string(e.what()).find("Missing stripe disk for chunk offset 0x") != std::string::npos);
        }
    }
    struct D {
        std::vector<std::string> imgs;
        bool rebuilt;
    } ok[] = {{{"raid1-2"}, false},
              {{"raid1c3-2", "raid1c3-3"}, false},
              {{"raid1c4-3"}, false},
              {{"raid10-2"}, false},
              {{"raid5-2"}, true},
              {{"raid6-3"}, true},
              {{"raid5-1"}, true}};
    for (auto &d : ok) {
        std::vector<std::string> imgs;
        for (auto &n : d.imgs) imgs.push_back(fx(n));
        INFO(d.imgs[0]);
        FileResult fr = btrfs_read_file(file_req(imgs, "large.txt"));
        CHECK(fr.pr.data == large_txt());
        CHECK(fr.pr.failures.empty());
        if (d.rebuilt) {
            /* the rebuilt data is checked against the csum tree */
            for (auto &r : fr.pr.recovered) {
                CHECK(r.how.size() > 15);
                CHECK(r.how.substr(r.how.size() - 15) == "; csum verified");
                CHECK(r.verdict == Verdict::BlockChecksumVerified);
            }
        }
    }
}

TEST_CASE("btrfs: stale parity on a real filesystem becomes rebuild_csum_mismatch", "[btrfs]") {
    if (!have_fixtures()) return;
    /* raid5-1 alone (raid5-2 missing): every row whose data column sits on raid5-2 is rebuilt
     * from parity on raid5-1. Corrupt one parity byte (in an overlay) for one such sector. */
    std::vector<std::shared_ptr<OverlaySource>> ov;
    auto devs = fixture_devices({"raid5-1"}, &ov);
    Fs fs(devs);
    Inode ino = fs.get("large.txt");
    auto ex = fs.extents(ino);
    REQUIRE(ex);
    uint64_t logical = (*ex)[0].disk_offset + (*ex)[0].offset;
    auto cs = fs.stream();
    PartialRead clean = cs->read_partial(logical, 1 << 20);
    REQUIRE(!clean.recovered.empty());
    uint64_t target = clean.recovered[0].off; /* first rebuilt logical byte */
    const Chunk *c = cs->chunk_at(target);
    uint64_t rel = target - c->offset;
    uint64_t row = (rel / c->stripe_length) / c->data_stripes;
    int ps = (int)((row + c->data_stripes) % c->num_stripes);
    REQUIRE(c->stripes[ps].dev);
    uint64_t pphys = c->stripes[ps].offset + row * c->stripe_length + rel % c->stripe_length;
    ov[0]->patches.push_back({pphys + 100, {0x42}});
    PartialRead bad = cs->read_partial(logical, 1 << 20);
    REQUIRE(!bad.failures.empty());
    CHECK(bad.failures[0].off == target / 4096 * 4096);
    CHECK(bad.failures[0].len == 4096);
    CHECK(bad.failures[0].reason.rfind("rebuild_csum_mismatch: rebuilt data sector at logical 0x", 0) == 0);
    CHECK(std::all_of(bad.data.begin() + (bad.failures[0].off - logical),
                      bad.data.begin() + (bad.failures[0].off - logical + 4096), [](uint8_t x) { return x == 0; }));
}

TEST_CASE("btrfs: superblock of the highest generation is selected", "[btrfs]") {
    if (!have_fixtures()) return;
    std::vector<std::shared_ptr<OverlaySource>> ov;
    auto devs = fixture_devices({"raid1-1", "raid1-2"}, &ov);
    {
        Fs fs(devs);
        CHECK(fs.sb().devid == 1); /* a tie: the first in --images order */
    }
    /* bump member 2's generation: its superblock wins */
    std::vector<uint8_t> gen(8);
    {
        Fs fs(devs);
        uint64_t g = fs.sb().generation + 1;
        for (int i = 0; i < 8; i++) gen[i] = (uint8_t)(g >> (8 * i));
    }
    ov[1]->patches.push_back({0x10000 + 0x48, gen});
    Fs fs2(devs);
    CHECK(fs2.sb().devid == 2);
    CHECK(fs2.member_superblocks()[1].generation == fs2.sb().generation);
    Inode ino = fs2.get("large.txt");
    CHECK(ino.size == 5242881);
}

TEST_CASE("btrfs: metadata reads are strict (a gap in a tree node refuses, never placeholder)", "[btrfs]") {
    if (!have_fixtures()) return;
    std::vector<std::shared_ptr<OverlaySource>> ov;
    auto devs = fixture_devices({"raid5-1"}, &ov);
    uint64_t root, nodesize;
    std::vector<std::pair<int, uint64_t>> where;
    {
        Fs fs(devs);
        root = fs.sb().root;
        nodesize = fs.sb().nodesize;
        const Chunk *c = fs.stream()->chunk_at(root);
        REQUIRE(c);
        uint64_t rel = root - c->offset;
        uint64_t row = (rel / c->stripe_length) / c->data_stripes;
        for (int s = 0; s < c->num_stripes; s++)
            if (c->stripes[s].dev) where.push_back({s, c->stripes[s].offset + row * c->stripe_length + rel % c->stripe_length});
    }
    /* the only present copy of the root tree node (data or parity) is unreadable */
    for (auto &w : where) ov[0]->bad.push_back({w.second + 512, 512});
    try {
        Fs fs(devs);
        FAIL("opened over an unreadable root tree node");
    } catch (const MetadataError &e) {
        CHECK(e.off == root);
        CHECK(e.len == nodesize);
    }
}

TEST_CASE("btrfs: extents() (holes, inline, compressed, subvolumes)", "[btrfs]") {
    if (!have_fixtures()) return;
    {
        auto devs = fixture_devices({"sparse"});
        Fs fs(devs);
        auto e = fs.extents(fs.get("sparse_start"));
        REQUIRE(e);
        REQUIRE(e->size() == 2);
        CHECK(((*e)[0].disk_offset == 0 && (*e)[0].disk_length == 0 && (*e)[0].length == 40 * 4096));
        CHECK(((*e)[1].disk_offset == 0xD28000 && (*e)[1].disk_length == 20 * 4096 && (*e)[1].length == 20 * 4096));
        auto h = fs.extents(fs.get("snapshot/sparse_hole"));
        REQUIRE(h);
        REQUIRE(h->size() == 4);
        CHECK(((*h)[1].disk_offset == 0xD50000 && (*h)[1].length == 4096));
        CHECK(((*h)[2].disk_offset == 0 && (*h)[2].length == 39 * 4096));
        auto se = fs.extents(fs.get("snapshot/sparse_end"));
        REQUIRE(se);
        REQUIRE(se->size() == 4);
        CHECK(((*se)[2].disk_offset == 0xD3C000 && (*se)[2].offset == 2 * 4096 && (*se)[2].length == 18 * 4096));
    }
    /* file mode: holes are zeros, not gaps */
    FileResult a = btrfs_read_file(file_req({fx("sparse")}, "sparse_start"));
    CHECK(a.pr.failures.empty());
    std::vector<uint8_t> want(40 * 4096, 0);
    want.resize(60 * 4096, 1);
    CHECK(a.pr.data == want);
    FileResult b = btrfs_read_file(file_req({fx("sparse")}, "snapshot/sparse_end"));
    std::vector<uint8_t> w2(4096 + 123, 1);
    w2.push_back(2);
    w2.resize(4096 * 20, 1);
    w2.resize(4096 * 60, 0);
    CHECK(b.pr.data == w2);
    FileResult all = btrfs_read_file(file_req({fx("sparse")}, "sparse_all"));
    CHECK(all.pr.data == std::vector<uint8_t>(0x500000, 0));
    CHECK(all.pr.failures.empty());
    /* inline file: read through the inode (it has no extent list) */
    FileResult inl = btrfs_read_file(file_req({fx("default")}, "small.txt"));
    const std::string small = "small file content goes here\n";
    CHECK(std::string(inl.pr.data.begin(), inl.pr.data.end()) == small);
    CHECK(inl.pr.failures.empty());
    CHECK(inl.stats.at("extents").items().size() == 1);
    /* compressed extents: the file reader's own refusal */
    try {
        btrfs_read_file(file_req({fx("compression")}, "zlib.txt"));
        FAIL("compressed extent read");
    } catch (const std::runtime_error &e) {
        CHECK(std::string(e.what()) == "compressed/encrypted extent: not supported");
    }
    /* a path through a subvolume (DIR_ITEM -> ROOT_ITEM) */
    FileResult s = btrfs_read_file(file_req({fx("subvolume")}, "subvol/large.txt"));
    CHECK(s.pr.data == large_txt('b'));
    CHECK_THROWS_WITH(btrfs_read_file(file_req({fx("default")}, "nope.txt")), "File not found: nope.txt");
}

TEST_CASE("btrfs: iterdir, whole-inode reads, list_dir, the whole-tree walk, --opt checking", "[btrfs]") {
    /* --opt keys: an unknown key is a Refusal at "arguments", never ignored */
    for (bool vol : {false, true}) {
        Request r = file_req({"/nonexistent"}, vol ? "" : "x");
        r.volume_mode = vol;
        r.opts["walk_all"] = "1";
        try {
            if (vol) btrfs_open_volume(r);
            else btrfs_read_file(r);
            FAIL("unknown opt accepted");
        } catch (const Refusal &e) {
            CHECK(e.stage() == "arguments");
            CHECK(std::string(e.what()).find("'walk_all'") != std::string::npos);
        }
    }
    {
        Request r = file_req({"/nonexistent"}, "");
        r.opts["walk"] = "all_files";
        r.opts["walk_out"] = "/dev/null";
        CHECK_THROWS_AS(btrfs_read_file(r), Refusal); /* walk is a --volume call */
    }
    if (!have_fixtures()) return;
    {
        /* iterdir order (DIR_INDEX), as the fixture's own tests list them */
        auto devs = fixture_devices({"default"});
        Fs fs(devs);
        std::vector<std::string> names;
        for (auto &e : fs.iterdir(fs.root_inode())) names.push_back(e.name);
        CHECK(names == std::vector<std::string>{"path", "link.txt", "small.txt", "large.txt"});
        Inode sm = fs.get("small.txt");
        auto d = fs.read_inode(sm);
        CHECK(std::string(d.begin(), d.end()) == "small file content goes here\n");
        auto l = fs.read_inode(fs.get("large.txt"));
        CHECK(l == large_txt());
    }
    {
        auto devs = fixture_devices({"subvolume"});
        Fs fs(devs);
        std::vector<std::string> names;
        for (auto &e : fs.iterdir(fs.get("subvol"))) names.push_back(e.name);
        CHECK(names == std::vector<std::string>{"cross-volume-link.txt", "small.txt", "large.txt", "some"});
    }
    {
        /* compressed: zlib decoded (whole extents and inline); LZO / ZSTD not implemented -> NotImplemented */
        auto devs = fixture_devices({"compression"});
        Fs fs(devs);
        std::string want;
        for (int i = 0; i < 1024 * 1024 * 5; i++) want += "zlib";
        want += "\n";
        auto z = fs.read_inode(fs.get("zlib.txt"));
        CHECK(std::string(z.begin(), z.end()) == want);
        std::string wi;
        for (int i = 0; i < 256; i++) wi += "zlib";
        wi += "\n";
        auto zi = fs.read_inode(fs.get("zlib_inline.txt"));
        CHECK(std::string(zi.begin(), zi.end()) == wi);
        CHECK_THROWS_AS(fs.read_inode(fs.get("lzo.txt")), NotImplemented);
        CHECK_THROWS_AS(fs.read_inode(fs.get("zstd.txt")), NotImplemented);
    }
    {
        /* list_dir: the directory-listing call */
        Request r = file_req({fx("subvolume")}, "");
        r.opts["list_dir"] = "subvol";
        FileResult f = btrfs_read_file(r);
        CHECK(f.stats.at("open_ok").as_bool());
        CHECK(f.stats.at("list_ok").as_bool());
        std::vector<std::pair<std::string, bool>> got;
        for (auto &x : f.stats.at("listing").items()) got.emplace_back(x.at("name").as_string(), x.at("regular").as_bool());
        CHECK(got == std::vector<std::pair<std::string, bool>>{
                         {"cross-volume-link.txt", false}, {"large.txt", true}, {"small.txt", true}, {"some", false}});
        CHECK(f.stats.at("chunks").items().at(0).at("type").as_string().rfind("BTRFS_BLOCK_GROUP.", 0) == 0);
        r.opts["list_dir"] = "nope";
        FileResult g = btrfs_read_file(r);
        CHECK_FALSE(g.stats.at("list_ok").as_bool());
        CHECK(g.stats.at("listing").items().empty());
    }
    {
        /* the walk: one compact JSON line per regular file, depth first, h null for "extents" */
        const char *tmp = std::getenv("RAID_TEST_TMPDIR");
        if (!tmp) return;
        std::string out = std::string(tmp) + "/btrfs_walk.jsonl";
        Request r = file_req({fx("default")}, "");
        r.volume_mode = true;
        r.opts["walk"] = "all_files";
        r.opts["walk_out"] = out;
        VolumeHandle h = btrfs_open_volume(r);
        std::ifstream in(out);
        std::vector<Json> recs;
        for (std::string line; std::getline(in, line);) {
            CHECK(line.find(", ") == std::string::npos); /* separators=(",", ":") */
            recs.push_back(Json::parse(line));
        }
        CHECK(h.meta.at("n_files").as_uint() == recs.size());
        CHECK(h.meta.at("n_problems").as_uint() == 0);
        bool saw_small = false, saw_large = false;
        for (auto &x : recs) {
            CHECK(x.at("e").as_string().empty());
            if (x.at("p").as_string() == "small.txt") {
                saw_small = true;
                CHECK(x.at("kind").as_string() == "inline_or_empty");
                CHECK(x.at("h").as_string().size() == 64);
            }
            if (x.at("p").as_string() == "large.txt") {
                saw_large = true;
                CHECK(x.at("kind").as_string() == "extents");
                CHECK(x.at("h").is_null());
                CHECK(!x.at("segs").items().empty());
            }
            CHECK(x.at("p").as_string() != "link.txt"); /* a symlink is not a regular file */
        }
        CHECK(saw_small);
        CHECK(saw_large);
    }
}

TEST_CASE("btrfs: volume mode exposes the logical address space and its chunks", "[btrfs]") {
    if (!have_fixtures()) return;
    Request r = file_req({fx("raid6-1"), fx("raid6-3")}, "");
    r.volume_mode = true;
    VolumeHandle h = btrfs_open_volume(r);
    REQUIRE(h.volume);
    CHECK(h.meta.at("format").as_string() == "btrfs");
    CHECK(h.meta.at("stream_class").as_string() == "ChunkStream");
    bool raid6 = false;
    for (auto &c : h.meta.at("btrfs_chunks").items())
        if (c.at("profile").as_string() == "RAID6") raid6 = true;
    CHECK(raid6);
    CHECK(h.meta.at("btrfs_devices_missing").size() == 1);
    CHECK(h.volume->size() > 0);
    PartialRead pr = h.volume->read_partial(0, 4096);
    CHECK(pr.failures.empty());
}

/* ======================================================== Part 3: the TSK pool and fs layers */

#include "tsk/fs/btrfs/Examiners/Functions.h"
#include "tsk/pool/btrfs_pool_compat.hpp"
#include "tsk/raid/fsread.hpp"

namespace {

struct PoolSet {
    std::vector<TSK_IMG_INFO *> imgs;
    const TSK_POOL_INFO *pool = nullptr;
    std::vector<Json> mf;
    ~PoolSet() {
        if (pool) tsk_pool_close(pool);
        for (auto i : imgs) tsk_img_close(i);
    }
    const BtrfsPool *bp() const { return static_cast<const BtrfsPoolCompat *>(pool->impl); }
};

/* open member images (optionally through an OverlaySource, i.e. with injected unreadable ranges)
 * as TSK images and the Btrfs pool over them */
std::unique_ptr<PoolSet> open_pool(const std::vector<std::string> &names,
                                   std::vector<std::shared_ptr<OverlaySource>> *ov = nullptr) {
    auto ps = std::make_unique<PoolSet>();
    ps->mf.resize(names.size());
    std::vector<TSK_OFF_T> offs;
    for (size_t i = 0; i < names.size(); i++) {
        if (ov) {
            auto o = std::make_shared<OverlaySource>(std::make_shared<MemberSource>(fx(names[i])));
            ov->push_back(o);
            ps->imgs.push_back(source_as_img(o, &ps->mf[i]));
        } else {
            std::string p = fx(names[i]);
            ps->imgs.push_back(tsk_img_open_utf8_sing(p.c_str(), TSK_IMG_TYPE_DETECT, 0));
        }
        REQUIRE(ps->imgs.back());
        offs.push_back(0);
    }
    ps->pool = tsk_pool_open_img((int)ps->imgs.size(), ps->imgs.data(), offs.data(), TSK_POOL_TYPE_BTRFS);
    REQUIRE(ps->pool);
    return ps;
}

/* logical extent of large.txt (from the contract-side Fs) */
uint64_t large_txt_logical(const std::vector<std::string> &names) {
    auto devs = fixture_devices(names);
    Fs fs(devs);
    auto ex = fs.extents(fs.get("large.txt"));
    REQUIRE(ex);
    return (*ex)[0].disk_offset + (*ex)[0].offset;
}

std::vector<uint8_t> read_file_tsk(TSK_IMG_INFO *img, const char *path, ssize_t *got) {
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_BTRFS);
    REQUIRE(fs);
    TSK_FS_FILE *f = tsk_fs_file_open(fs, nullptr, path);
    REQUIRE(f);
    std::vector<uint8_t> buf((size_t)f->meta->size);
    *got = tsk_fs_file_read(f, 0, (char *)buf.data(), buf.size(), TSK_FS_FILE_READ_FLAG_NONE);
    tsk_fs_file_close(f);
    tsk_fs_close(fs);
    return buf;
}

} // namespace

TEST_CASE("btrfs: BtrfsPool::read_partial over the pool's logical address space", "[btrfs]") {
    if (!have_fixtures()) return;
    const uint64_t L = large_txt_logical({"raid5-1", "raid5-2"});
    {
        auto ps = open_pool({"raid5-1", "raid5-2"});
        PartialRead pr = ps->bp()->read_partial(L, 5242881);
        CHECK(pr.failures.empty());
        CHECK(pr.recovered.empty());
        CHECK(pr.data == large_txt());
        CHECK(ps->bp()->logicalSize() > L);
    }
    {
        /* one member: the rebuilt ranges carry the csum verdict, no placeholder anywhere */
        auto ps = open_pool({"raid5-1"});
        PartialRead pr = ps->bp()->read_partial(L, 5242881);
        CHECK(pr.failures.empty());
        CHECK(pr.data == large_txt());
        REQUIRE(!pr.recovered.empty());
        for (auto &r : pr.recovered) {
            CHECK(r.how == "stripe 1 missing; csum verified");
            CHECK(r.verdict == Verdict::BlockChecksumVerified);
        }
    }
    {
        /* unreadable member bytes with no redundancy left: Gaps (the old read() returned zeros) */
        std::vector<std::shared_ptr<OverlaySource>> ov;
        auto ps = open_pool({"raid5-1"}, &ov);
        const Chunk *c = nullptr;
        auto devs = fixture_devices({"raid5-1"});
        Fs fs(devs);
        c = fs.stream()->chunk_at(L);
        REQUIRE(c);
        uint64_t rel = L - c->offset;
        uint64_t row = (rel / c->stripe_length) / c->data_stripes;
        int s0 = (int)(row % c->num_stripes);
        int sp = (int)((row + 1) % c->num_stripes);
        int present = c->stripes[s0].dev ? s0 : sp; /* data or its parity copy, on raid5-1 */
        uint64_t phys = c->stripes[present].offset + row * c->stripe_length + rel % c->stripe_length;
        ov[0]->bad.push_back({phys + 4096, 512});
        PartialRead pr = ps->bp()->read_partial(L, 65536);
        REQUIRE(pr.failures.size() == 1);
        CHECK(pr.failures[0].off == L + 4096);
        CHECK(pr.failures[0].len == 512);
        /* the logical image is strict: the file read fails there instead of returning zeros */
        TSK_IMG_INFO *limg = ps->pool->get_img_info(ps->pool, 0);
        REQUIRE(limg);
        ssize_t got = 0;
        read_file_tsk(limg, "/large.txt", &got);
        CHECK(got == -1);
        tsk_img_close(limg);
    }
}

TEST_CASE("btrfs: logical mode - a multi-device Btrfs opened by TSK's btrfs code over the pool", "[btrfs]") {
    if (!have_fixtures()) return;
    for (auto set : std::vector<std::vector<std::string>>{{"raid5-1", "raid5-2"},
                                                          {"raid6-2"},
                                                          {"raid1c4-1", "raid1c4-2", "raid1c4-3", "raid1c4-4"},
                                                          {"raid1c3-2", "raid1c3-3"},
                                                          {"raid10-1", "raid10-2"},
                                                          {"raid0-1", "raid0-2"},
                                                          {"dup-1", "dup-2"}}) {
        INFO(set[0]);
        auto ps = open_pool(set);
        TSK_IMG_INFO *limg = ps->pool->get_img_info(ps->pool, 0);
        REQUIRE(limg);
        ssize_t got = 0;
        std::vector<uint8_t> d = read_file_tsk(limg, "/large.txt", &got);
        CHECK(got == 5242881);
        CHECK(d == large_txt());
        TSK_FS_INFO *fs = tsk_fs_open_img(limg, 0, TSK_FS_TYPE_BTRFS);
        REQUIRE(fs);
        TSK_FS_FILE *f = tsk_fs_file_open(fs, nullptr, "/path/to/a/file.txt");
        REQUIRE(f);
        char b[64] = {0};
        CHECK(tsk_fs_file_read(f, 0, b, 12, TSK_FS_FILE_READ_FLAG_NONE) == 12);
        CHECK(std::string(b) == "file in dir\n");
        tsk_fs_file_close(f);
        tsk_fs_close(fs);
        tsk_img_close(limg);
    }
    /* single-device use is untouched: the image's own superblock and chunk mapping */
    TSK_IMG_INFO *img = tsk_img_open_utf8_sing(fx("default").c_str(), TSK_IMG_TYPE_DETECT, 0);
    REQUIRE(img);
    ssize_t got = 0;
    CHECK(read_file_tsk(img, "/large.txt", &got) == large_txt());
    tsk_img_close(img);
}

TEST_CASE("btrfs: old pool API defects fixed (short read fallback, RAID10 availability, RAID1C3 label)", "[btrfs]") {
    if (!have_fixtures()) return;
    CHECK(std::string(btrForensics::getRAIDFromFlag(BLOCK_FLAG_DATA | BLOCK_FLAG_RAID1C3)) == "RAID1C3");
    CHECK(std::string(btrForensics::getRAIDFromFlag(BLOCK_FLAG_DATA | BLOCK_FLAG_RAID1C4)) == "RAID1C4");
    const uint64_t L = large_txt_logical({"raid1-1", "raid1-2"});
    for (auto set : std::vector<std::vector<std::string>>{{"raid1-1", "raid1-2"}, {"raid5-1", "raid5-2"}}) {
        INFO(set[0]);
        uint64_t l = large_txt_logical(set);
        std::vector<std::shared_ptr<OverlaySource>> ov;
        auto ps = open_pool(set, &ov);
        /* make the first copy / the data member unreadable under the first 64 KiB of large.txt */
        auto devs = fixture_devices(set);
        Fs fs(devs);
        const Chunk *c = fs.stream()->chunk_at(l);
        uint64_t rel = l - c->offset;
        uint64_t row = (c->type & BG_RAID56_MASK) ? (rel / c->stripe_length) / c->data_stripes : 0;
        int s = (c->type & BG_RAID56_MASK) ? (int)(row % c->num_stripes) : 0;
        uint64_t phys = c->stripes[s].offset + ((c->type & BG_RAID56_MASK) ? row * c->stripe_length + rel % c->stripe_length : rel);
        int member = (int)(c->stripes[s].devid - 1);
        ov[member]->bad.push_back({phys, 65536});
        std::vector<char> buf;
        REQUIRE_NOTHROW(ps->bp()->readData(l, 65536, buf));
        CHECK(std::memcmp(buf.data(), large_txt().data(), 65536) == 0);
        char rb[65536];
        CHECK(ps->bp()->read(l, rb, sizeof(rb)) == (ssize_t)sizeof(rb));
        CHECK(std::memcmp(rb, large_txt().data(), 65536) == 0);
    }
    (void)L;
    {
        auto ps = open_pool({"raid10-2"});
        std::ostringstream os;
        ps->bp()->printChunkInformation(os);
        CHECK(os.str().find("RAID10 (1/1)") != std::string::npos);
    }
    {
        auto ps = open_pool({"raid1c3-3"});
        std::ostringstream os;
        ps->bp()->printChunkInformation(os);
        CHECK(os.str().find("RAID1C3 (1/1)") != std::string::npos);
        /* a RAID1C3 whose stripe-0 device is missing reads its other copy (was: zeros) */
        std::vector<char> buf;
        ps->bp()->readData(large_txt_logical({"raid1c3-3"}), 4096, buf);
        CHECK(std::all_of(buf.begin(), buf.end(), [](char x) { return x == 'a'; }));
    }
}

/* Unreadable member metadata: a device whose primary superblock (64 KiB) is unreadable is read from its mirror copy
 * (64 MiB); a device with no readable copy is absent (member_metadata_unreadable); with no device
 * left the reader refuses at the metadata stage. */
TEST_CASE("btrfs: superblock mirror copy, absent device, refusal", "[btrfs][member_meta]") {
    const char *tmp = std::getenv("RAID_TEST_TMPDIR");
    if (!tmp || !have_fixtures()) {
        WARN("RAID_TEST_TMPDIR / BTRFS_FIXTURES not set: btrfs superblock mirror-copy test skipped");
        return;
    }
    auto mapfile = [&](const std::string &img, const std::vector<uint64_t> &bad4k, const std::string &name) {
        struct stat st;
        stat(img.c_str(), &st);
        const uint64_t size = (uint64_t)st.st_size;
        std::string mf = std::string(tmp) + "/" + name;
        std::ofstream m(mf);
        m << "# test mapfile\n0x0 +\n" << std::hex;
        uint64_t pos = 0;
        for (uint64_t b : bad4k) {
            if (b > pos) m << "0x" << pos << " 0x" << (b - pos) << " +\n";
            m << "0x" << b << " 0x1000 -\n";
            pos = b + 0x1000;
        }
        m << "0x" << pos << " 0x" << (size - pos) << " +\n";
        return mf;
    };
    const uint64_t PRIM = 0x10000, MIRR = uint64_t(64) << 20;
    Request r = file_req({fx("raid1-1"), fx("raid1-2")}, "large.txt");
    r.mapfiles[0] = mapfile(fx("raid1-1"), {PRIM}, "member_meta_b0.map");
    {
        FileResult fr = btrfs_read_file(r);
        CHECK(fr.pr.data == large_txt());
        CHECK(fr.pr.failures.empty());
    }
    r.mapfiles[0] = mapfile(fx("raid1-1"), {PRIM, MIRR}, "member_meta_b1.map");
    {
        FileResult fr = btrfs_read_file(r);
        CHECK(fr.pr.data == large_txt()); /* RAID1: the other device holds every byte */
        CHECK(fr.pr.failures.empty());
        const Json &ex = fr.stats.at("excluded_inputs");
        REQUIRE(ex.size() == 1);
        CHECK(ex[0][1].as_string() == "member_metadata_unreadable");
    }
    r.mapfiles[1] = mapfile(fx("raid1-2"), {PRIM, MIRR}, "member_meta_b2.map");
    try {
        btrfs_read_file(r);
        FAIL("no device has a readable superblock: expected a refusal");
    } catch (const Refusal &e) {
        CHECK(e.stage() == "metadata");
        CHECK(std::string(e.what()).find("superblock unreadable on every copy: OSError: simulated bad sector") !=
              std::string::npos);
    }
    for (auto n : {"member_meta_b0.map", "member_meta_b1.map", "member_meta_b2.map"})
        std::remove((std::string(tmp) + "/" + n).c_str());
}
