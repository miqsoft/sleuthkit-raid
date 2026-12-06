/* snapraid backend unit tests.
 *
 * Covers: the spooky2 vectors SnapRAID wrote into the corpus's
 * content files, content-file parsing through an INDEPENDENT encoder (ContentBuilder below,
 * not the parser's own machinery), and parity rebuilds of 1..3
 * missing data disks on synthetic in-memory sets (a disk left out of the array is missing), in the
 * three reader modes. A last case runs the backend over the c5_snapraid corpus images when they
 * are present (read-only), and is skipped (with a warning) when they are not.
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/snapraid_array.hpp"
#include "tsk/raid/snapraid_content.hpp"
#include "tsk/raid/snapraid_hash.hpp"

#include <cstdlib>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <vector>

using namespace tsk_raid;
using namespace tsk_raid::snapraid;

namespace {

std::vector<uint8_t> unhex(const std::string &h) {
    std::vector<uint8_t> v;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        v.push_back(static_cast<uint8_t>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return v;
}

std::string hex(const uint8_t *p, size_t n) {
    static const char *hx = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        s += hx[p[i] >> 4];
        s += hx[p[i] & 15];
    }
    return s;
}

std::vector<uint8_t> bytes(const std::string &s) { return std::vector<uint8_t>(s.begin(), s.end()); }

/* ---- independent encoder ---- */
std::vector<uint8_t> varint(uint64_t value) {
    std::vector<uint8_t> out;
    while (true) {
        uint8_t b = value & 0x7F;
        value >>= 7;
        if (value)
            out.push_back(b);
        else {
            out.push_back(b | 0x80);
            return out;
        }
    }
}

struct ContentBuilder {
    uint64_t block_size, hash_size;
    std::vector<uint8_t> body;
    uint64_t n_mappings = 0;
    explicit ContentBuilder(uint64_t bs = 262144, uint64_t hs = 16) : block_size(bs), hash_size(hs) {}
    void put(const std::vector<uint8_t> &v) { body.insert(body.end(), v.begin(), v.end()); }
    void str(const std::string &s) {
        put(varint(s.size()));
        put(bytes(s));
    }
    ContentBuilder &header(const std::string &magic = "SNAPCNT2") {
        put(bytes(magic + "\n\x03"));
        body.push_back(0);
        body.push_back(0);
        return *this;
    }
    ContentBuilder &block_size_tag() {
        body.push_back('z');
        put(varint(block_size));
        return *this;
    }
    ContentBuilder &hash_size_tag() {
        body.push_back('y');
        put(varint(hash_size));
        return *this;
    }
    ContentBuilder &hash_algo(char tag, const std::vector<uint8_t> &seed) {
        body.push_back('c');
        body.push_back(static_cast<uint8_t>(tag));
        std::vector<uint8_t> s = seed;
        s.resize(16, 0);
        put(s);
        return *this;
    }
    ContentBuilder &blockmax_tag(uint64_t bm) {
        body.push_back('x');
        put(varint(bm));
        return *this;
    }
    ContentBuilder &mapping(const std::string &name, const std::string &uuid, uint64_t total = 0, uint64_t free_ = 0) {
        body.push_back('M');
        str(name);
        put(varint(n_mappings++));
        put(varint(total));
        put(varint(free_));
        str(uuid);
        return *this;
    }
    ContentBuilder &file(uint64_t mapping_idx, const std::string &path, uint64_t size,
                         const std::vector<std::pair<uint64_t, std::string>> &blocks,
                         const std::vector<std::vector<uint8_t>> &hashes) {
        body.push_back('f');
        put(varint(mapping_idx));
        put(varint(size));
        put(varint(0)); /* mtime_sec */
        put(varint(0)); /* mtime_nsec (invalid) */
        put(varint(1)); /* inode */
        str(path);
        for (size_t i = 0; i < blocks.size(); ++i) {
            const std::string &st = blocks[i].second;
            body.push_back(st == "blk" ? 'b' : st == "chg" ? 'g' : st == "rep" ? 'p' : 'n');
            put(varint(blocks[i].first));
            put(varint(1));
            if (st != "new")
                put(hashes[i]);
        }
        return *this;
    }
    /* runs of (count, hashes) -- hashes given: DELETED ('o'), empty optional: EMPTY ('O') */
    ContentBuilder &hole(uint64_t mapping_idx,
                         const std::vector<std::pair<uint64_t, std::optional<std::vector<std::vector<uint8_t>>>>> &runs) {
        body.push_back('h');
        put(varint(mapping_idx));
        for (const auto &r : runs) {
            put(varint(r.first));
            if (!r.second)
                body.push_back('O');
            else {
                body.push_back('o');
                for (const auto &h : *r.second)
                    put(h);
            }
        }
        return *this;
    }
    ContentBuilder &parity(uint64_t level, uint64_t total, uint64_t free_, const std::string &uuid) {
        body.push_back('P');
        put(varint(level));
        put(varint(total));
        put(varint(free_));
        str(uuid);
        return *this;
    }
    std::vector<uint8_t> build() const {
        std::vector<uint8_t> b = body;
        b.push_back('N');
        uint32_t crc = crc32c_update(CRC_IV, b.data(), b.size()) ^ CRC_IV;
        for (int i = 0; i < 4; ++i)
            b.push_back(static_cast<uint8_t>(crc >> (8 * i)));
        return b;
    }
};

std::vector<uint8_t> fake_hash(int k) {
    std::vector<uint8_t> h(16);
    for (int i = 0; i < 16; ++i)
        h[i] = static_cast<uint8_t>(k * 37 + i * 11 + 1);
    return h;
}

/* ---- synthetic arrays ---- */
const uint64_t BS = 64;
const std::vector<uint8_t> SEED = [] {
    std::vector<uint8_t> s(16);
    for (int i = 0; i < 16; ++i)
        s[i] = static_cast<uint8_t>(i);
    return s;
}();

std::vector<uint8_t> pattern(size_t n, int salt) {
    std::vector<uint8_t> v(n);
    for (size_t i = 0; i < n; ++i)
        v[i] = static_cast<uint8_t>(((i * 7 + salt * 31) % 251) + 1); /* never 0: zero-fill is visible */
    return v;
}

class FakeDisk : public DiskReader {
  public:
    explicit FakeDisk(std::map<std::string, std::vector<uint8_t>> files) : m_files(std::move(files)) {}
    ReadOutcome read_block(const std::string &path, uint64_t idx, uint64_t bs, uint64_t fsize) override {
        auto it = m_files.find(path);
        if (it == m_files.end())
            return ReadOutcome::bad(path); /* FileNotFoundError(path) */
        uint64_t off = idx * bs;
        uint64_t want = fsize > off ? std::min(bs, fsize - off) : 0;
        std::vector<uint8_t> d;
        for (uint64_t i = off; i < off + want && i < it->second.size(); ++i)
            d.push_back(it->second[i]);
        d.resize(bs, 0);
        return ReadOutcome::good(d);
    }

  private:
    std::map<std::string, std::vector<uint8_t>> m_files;
};

class FakeParity : public ParityReader {
  public:
    FakeParity(std::vector<uint8_t> p, uint64_t bs) : m_p(std::move(p)), m_bs(bs) {}
    ReadOutcome read_block(uint64_t pos) override {
        std::vector<uint8_t> d(m_bs, 0);
        for (uint64_t i = 0; i < m_bs && pos * m_bs + i < m_p.size(); ++i)
            d[i] = m_p[pos * m_bs + i];
        return ReadOutcome::good(d);
    }

  private:
    std::vector<uint8_t> m_p;
    uint64_t m_bs;
};

struct Spec {
    std::string path;
    std::vector<uint8_t> data;
    std::vector<uint64_t> positions;
};

struct Synth {
    ContentFile cf;
    std::unique_ptr<SnapraidArray> arr;
};

/* files: disk -> spec; present: disks in the array; live: what a present disk holds NOW;
 * deleted: disk -> [(position, old bytes)] still folded into parity; algo: 'c' tag */
std::unique_ptr<Synth> build(const std::map<std::string, Spec> &files, const std::set<std::string> &present,
                             const std::map<std::string, std::vector<uint8_t>> &live = {},
                             const std::map<std::string, std::vector<std::pair<uint64_t, std::vector<uint8_t>>>> &deleted = {},
                             char algo = 'k', bool with_parity = true) {
    const std::vector<std::string> disks = {"d0", "d1", "d2"};
    uint64_t blockmax = 0;
    for (const auto &f : files)
        for (auto p : f.second.positions)
            blockmax = std::max(blockmax, p);
    for (const auto &d : deleted)
        for (const auto &x : d.second)
            blockmax = std::max(blockmax, x.first);
    blockmax += 1;
    std::vector<uint8_t> parity(BS * blockmax, 0);
    ContentBuilder b(BS);
    b.header().block_size_tag().hash_algo(algo, SEED).blockmax_tag(blockmax);
    for (const auto &n : disks)
        b.mapping(n, "uuid-" + n);
    for (size_t di = 0; di < disks.size(); ++di) {
        auto it = files.find(disks[di]);
        if (it == files.end())
            continue;
        const Spec &s = it->second;
        std::vector<std::vector<uint8_t>> hashes;
        std::vector<std::pair<uint64_t, std::string>> blocks;
        for (size_t i = 0; i < s.positions.size(); ++i) {
            size_t a = i * BS, e = std::min<size_t>(s.data.size(), (i + 1) * BS);
            std::vector<uint8_t> chunk(s.data.begin() + a, s.data.begin() + e);
            auto h = spooky2_128(chunk.data(), chunk.size(), SEED.data());
            hashes.emplace_back(h.begin(), h.end());
            for (size_t j = 0; j < chunk.size(); ++j)
                parity[s.positions[i] * BS + j] ^= chunk[j];
            blocks.emplace_back(s.positions[i], "blk");
        }
        b.file(di, s.path, s.data.size(), blocks, hashes);
    }
    for (const auto &d : deleted) {
        size_t di = std::find(disks.begin(), disks.end(), d.first) - disks.begin();
        std::vector<std::pair<uint64_t, std::optional<std::vector<std::vector<uint8_t>>>>> runs;
        uint64_t cur = 0;
        auto blocks = d.second;
        std::sort(blocks.begin(), blocks.end());
        for (const auto &x : blocks) {
            if (x.first > cur)
                runs.emplace_back(x.first - cur, std::nullopt);
            auto h = spooky2_128(x.second.data(), x.second.size(), SEED.data());
            runs.emplace_back(1, std::vector<std::vector<uint8_t>>{std::vector<uint8_t>(h.begin(), h.end())});
            for (size_t j = 0; j < x.second.size(); ++j)
                parity[x.first * BS + j] ^= x.second[j];
            cur = x.first + 1;
        }
        if (cur < blockmax)
            runs.emplace_back(blockmax - cur, std::nullopt);
        b.hole(di, runs);
    }
    b.parity(0, blockmax, 0, "uuid-parity");
    auto S = std::make_unique<Synth>();
    S->cf = parse_content(b.build());
    std::map<std::string, std::shared_ptr<DiskReader>> dm;
    for (const auto &n : present) {
        const Spec &s = files.at(n);
        auto lv = live.find(n);
        dm[n] = std::make_shared<FakeDisk>(
            std::map<std::string, std::vector<uint8_t>>{{s.path, lv != live.end() ? lv->second : s.data}});
    }
    ParityOpener op = [parity, with_parity](std::string &err) -> std::shared_ptr<ParityReader> {
        if (!with_parity) {
            err = "[Errno 2] No such file or directory: '/nonexistent/parity.raw'";
            return nullptr;
        }
        return std::make_shared<FakeParity>(parity, BS);
    };
    S->arr = std::make_unique<SnapraidArray>(S->cf, dm, op);
    return S;
}

/* c5_snapraid/clean at 1/4096 scale: three one-block files at parity position 0 */
std::map<std::string, Spec> e1b_shaped() {
    return {{"d0", {"fixture_0.bin", pattern(16, 0), {0}}},
            {"d1", {"fixture_1.bin", pattern(32, 1), {0}}},
            {"d2", {"fixture_2.txt", pattern(1, 2), {0}}}};
}

std::vector<uint8_t> slice(const std::vector<uint8_t> &v, size_t a, size_t b) {
    return std::vector<uint8_t>(v.begin() + a, v.begin() + b);
}

bool all_zero(const std::vector<uint8_t> &v, size_t a, size_t b) {
    for (size_t i = a; i < b; ++i)
        if (v[i])
            return false;
    return true;
}

} // namespace

/* ======================================================================= hash / CRC */

TEST_CASE("spooky2 matches the hashes SnapRAID wrote into the corpus content files", "[snapraid]") {
    const auto CLEAN_SEED = unhex("394ab4ff57f6b9c5be8511036b41cc37");
    const auto REALISTIC_SEED = unhex("804de40b23a63ffd8c1de7559d3165df");
    std::vector<uint8_t> v1;
    auto pat = unhex("c5ed27e9ddb53800d4e31f794bd6c84073623cd0c4caae5b7ab42ec967763fdd");
    for (int i = 0; i < 128; ++i)
        v1.insert(v1.end(), pat.begin(), pat.end());
    auto v3 = unhex("696e697469616c697a6564203d20547275650a0a646566206d61696e28293a0a202020207072696e7428224865"
                    "6c6c6f20776f726c642122290a0a6966205f5f6e616d655f5f203d3d20275f5f6d61696e5f5f273a0a20202020"
                    "6d61696e28290a");
    REQUIRE(v3.size() == 97);
    struct V {
        std::vector<uint8_t> seed, data;
        const char *expected;
    } vectors[] = {
        {CLEAN_SEED, v1, "139bbae890b238b4ea1d4d05915bacd4"},          /* clean d2:fixture_2.txt, 4096 B */
        {REALISTIC_SEED, bytes("\n"), "18bda2af2152078c7ca30372959e6bcd"}, /* 1 B: no short path */
        {REALISTIC_SEED, v3, "fe066f70512eae370d4f864564075312"},      /* __phello__/__init__.py, 97 B */
    };
    for (const auto &v : vectors) {
        auto d = spooky2_128(v.data.data(), v.data.size(), v.seed.data());
        CHECK(hex(d.data(), 16) == v.expected);
        auto bh = block_hash(std::string("spooky2"), v.seed, v.data.data(), v.data.size(), 16);
        REQUIRE(bh);
        CHECK(hex(bh->data(), bh->size()) == v.expected);
    }
}

TEST_CASE("spooky2: unimplemented algorithms give no hash, with a written reason", "[snapraid]") {
    const auto seed = unhex("394ab4ff57f6b9c5be8511036b41cc37");
    const uint8_t x = 'x';
    CHECK_FALSE(block_hash(std::string("murmur3"), seed, &x, 1));
    CHECK_FALSE(block_hash(std::string("metro"), seed, &x, 1));
    CHECK_FALSE(block_hash(std::string("spooky2"), std::nullopt, &x, 1));
    CHECK(hash_unavailable_reason(std::string("metro"), seed) == "hash algorithm 'metro' is not implemented here (only spooky2)");
    CHECK(hash_unavailable_reason(std::nullopt, seed) == "hash algorithm None is not implemented here (only spooky2)");
    CHECK(hash_unavailable_reason(std::string("spooky2"), std::nullopt) == "the content file carries no hash seed ('c' tag)");
    CHECK(hash_unavailable_reason(std::string("spooky2"), seed) == "");
}

TEST_CASE("CRC-32C/ISCSI check value", "[snapraid]") {
    const std::string s = "123456789";
    uint32_t c = crc32c_update(CRC_IV, reinterpret_cast<const uint8_t *>(s.data()), s.size()) ^ CRC_IV;
    CHECK(c == 0xE3069283u);
}

/* ======================================================================= content file */

TEST_CASE("content file: synthetic round trip through an independent encoder", "[snapraid]") {
    auto h0 = fake_hash(0), h1 = fake_hash(1);
    auto data = ContentBuilder(4096, 16)
                    .header()
                    .block_size_tag()
                    .hash_size_tag()
                    .hash_algo('u', std::vector<uint8_t>(16, 0))
                    .mapping("d0", "uuid-d0", 10, 9)
                    .mapping("d1", "uuid-d1", 10, 10)
                    .file(0, "example.bin", 4096, {{0, "blk"}}, {h0})
                    .file(1, "other.bin", 4096, {{0, "blk"}}, {h1})
                    .parity(0, 10, 9, "uuid-parity")
                    .build();
    ContentFile cf = parse_content(data);
    CHECK(cf.version == "SNAPCNT2");
    CHECK(cf.block_size == 4096);
    CHECK(cf.hash_size == 16);
    CHECK(cf.hash_algo == std::optional<std::string>("murmur3"));
    CHECK(cf.crc_ok);
    REQUIRE(cf.disks.size() == 2);
    CHECK(cf.disks[0].name == "d0");
    CHECK(cf.disks[1].name == "d1");
    CHECK(cf.disks[0].total_blocks == 10);
    CHECK(cf.disks[0].free_blocks == 9);
    const FileEntry *ex = cf.get_file("d0", "example.bin");
    REQUIRE(ex);
    CHECK(ex->size == 4096);
    REQUIRE(ex->blocks.size() == 1);
    CHECK(ex->blocks[0].position == 0);
    CHECK(ex->blocks[0].state == "blk");
    CHECK(*ex->blocks[0].hash == h0);
    CHECK_FALSE(ex->mtime_nsec.has_value());
    const FileEntry *ot = cf.get_file("d1", "other.bin");
    REQUIRE(ot);
    CHECK(*ot->blocks[0].hash == h1);
    CHECK(cf.get_file("d0", "other.bin") == nullptr);
    REQUIRE(cf.parity_levels.count(0));
    CHECK(cf.parity_levels.at(0).total_blocks == 10);
    CHECK(cf.parity_levels.at(0).splits.size() == 1);
    CHECK(cf.parity_levels.at(0).splits[0].uuid == "uuid-parity");
}

TEST_CASE("content file: every header magic SNAPCNT1..4 is accepted, others refused", "[snapraid]") {
    for (const char *m : {"SNAPCNT1", "SNAPCNT2", "SNAPCNT3", "SNAPCNT4"}) {
        auto d = ContentBuilder().header(m).block_size_tag().build();
        CHECK(parse_content(d).version == m);
    }
    auto d5 = ContentBuilder().header("SNAPCNT5").block_size_tag().build();
    CHECK_THROWS_WITH(parse_content(d5), "Unrecognized/newer content file version: b'SNAPCNT5\\n\\x03\\x00\\x00'");
    auto bad = bytes("NOTASNAPFILE");
    CHECK_THROWS_AS(parse_content(bad), InvalidContentFileError);
    CHECK_THROWS_WITH(parse_content(bad), "Invalid content file header: b'NOTASNAPFILE'");
    CHECK_THROWS_WITH(parse_content(bytes("SNAP")), "Unexpected EOF: wanted 12 bytes, got 4");
}

TEST_CASE("content file: truncation, CRC mismatch and unknown tags are errors", "[snapraid]") {
    auto data = ContentBuilder().header().block_size_tag().hash_size_tag().build();
    std::vector<uint8_t> truncated(data.begin(), data.end() - 4);
    CHECK_THROWS_AS(parse_content(truncated), InvalidContentFileError);
    CHECK_THROWS_WITH(parse_content(truncated), "Unexpected EOF: wanted 4 bytes, got 0");
    std::vector<uint8_t> no_n(data.begin(), data.end() - 5);
    CHECK_THROWS_WITH(parse_content(no_n), "Reached EOF without finding the trailing 'N' CRC tag -- truncated file");

    auto h0 = fake_hash(0);
    auto good = ContentBuilder()
                    .header()
                    .block_size_tag()
                    .hash_size_tag()
                    .mapping("d0", "u0")
                    .file(0, "a.bin", 4096, {{0, "blk"}}, {h0})
                    .parity(0, 1, 0, "up")
                    .build();
    auto flipped = good;
    flipped[20] ^= 0x01;
    CHECK_THROWS_AS(parse_content(flipped), ContentFileCrcMismatchError);

    auto unk = ContentBuilder().header().build();
    unk.insert(unk.begin() + 12, 'Z');
    CHECK_THROWS_WITH(parse_content(unk), "Unknown content file tag: 'Z' (0x5a)");
}

TEST_CASE("content file: strict record checks, fixed wording", "[snapraid]") {
    /* file before 'z' */
    ContentBuilder b0;
    b0.header().mapping("d0", "u0").file(0, "a", 10, {{0, "blk"}}, {fake_hash(1)});
    CHECK_THROWS_WITH(parse_content(b0.build()), "File entry before block size ('z' tag) was seen");
    /* mapping index out of range */
    ContentBuilder b1;
    b1.header().block_size_tag().mapping("d0", "u0").file(3, "a", 10, {{0, "blk"}}, {fake_hash(1)});
    CHECK_THROWS_WITH(parse_content(b1.build()), "File mapping index 3 out of range");
    /* invalid block state tag */
    ContentBuilder b2(64);
    b2.header().block_size_tag().mapping("d0", "u0");
    b2.body.push_back('f');
    b2.put(varint(0));
    b2.put(varint(10));
    b2.put(varint(0));
    b2.put(varint(0));
    b2.put(varint(1));
    b2.str("a");
    b2.body.push_back('q');
    CHECK_THROWS_WITH(parse_content(b2.build()), "Invalid block type tag in file 'a': 'q'");
    /* a block run that overruns the file */
    ContentBuilder b3(64);
    b3.header().block_size_tag().mapping("d0", "u0");
    b3.body.push_back('f');
    b3.put(varint(0));
    b3.put(varint(10));
    b3.put(varint(0));
    b3.put(varint(0));
    b3.put(varint(1));
    b3.str("a");
    b3.body.push_back('b');
    b3.put(varint(0));
    b3.put(varint(2)); /* 2 blocks for a 10-B file */
    CHECK_THROWS_WITH(parse_content(b3.build()), "Block run out of range in file 'a'");
    /* a "new" block carries no hash; chg/rep do */
    ContentBuilder b4(64);
    b4.header().block_size_tag().mapping("d0", "u0").file(0, "n", 130, {{4, "new"}, {5, "chg"}, {6, "rep"}},
                                                          {{}, fake_hash(2), fake_hash(3)});
    auto cf = parse_content(b4.build());
    const FileEntry *f = cf.get_file("d0", "n");
    REQUIRE(f);
    REQUIRE(f->blocks.size() == 3);
    CHECK_FALSE(f->blocks[0].hash.has_value());
    CHECK(f->blocks[1].state == "chg");
    CHECK(f->blocks[2].state == "rep");
    CHECK(f->blocks[2].position == 6);
}

TEST_CASE("content file: deleted blocks are parsed from hole records", "[snapraid]") {
    std::map<std::string, Spec> files = {{"d1", {"b", pattern(32, 1), {0}}}};
    auto S = build(files, {}, {}, {{"d0", {{2, pattern(4, 3)}, {3, pattern(4, 4)}}}});
    REQUIRE(S->cf.deleted_blocks.size() == 2);
    CHECK(S->cf.deleted_blocks[0] == std::make_pair<uint64_t, uint64_t>(0, 2));
    CHECK(S->cf.deleted_blocks[1] == std::make_pair<uint64_t, uint64_t>(0, 3));
}

TEST_CASE("content file: varint continuation bit is inverted", "[snapraid]") {
    std::vector<uint8_t> v = {0x01, 0x82}; /* 1 | (2 << 7) */
    ContentStream s(v.data(), v.size());
    CHECK(s.read_u64() == 1 + (2 << 7));
    std::vector<uint8_t> big = {0, 0, 0, 0, 0, 0x80};
    ContentStream s2(big.data(), big.size());
    CHECK_THROWS_WITH(s2.read_u32(), "Varint exceeds 32 bits");
}

/* ======================================================================= parity rebuild */

TEST_CASE("rebuild: every data disk present reads directly, no parity needed", "[snapraid]") {
    auto files = e1b_shaped();
    auto S = build(files, {"d0", "d1", "d2"}, {}, {}, 'k', /*with_parity=*/false);
    for (const auto &d : files) {
        auto res = S->arr->recover_file_partial(d.first, d.second.path, Mode::WithinLimit);
        CHECK(res.outcome() == "normal");
        CHECK(res.data == d.second.data);
        REQUIRE(res.recovered.size() == 1);
        CHECK(res.recovered[0].source == "direct");
        CHECK(res.recovered[0].detail == "read directly from " + d.first + ":" + d.second.path);
    }
}

TEST_CASE("rebuild: 1 missing data disk, whole block, hash-verified (every mode)", "[snapraid]") {
    auto files = e1b_shaped();
    for (const auto &missing : {"d0", "d1", "d2"}) {
        std::set<std::string> present = {"d0", "d1", "d2"};
        present.erase(missing);
        for (Mode m : {Mode::WithinLimit, Mode::PastLimit}) {
            auto S = build(files, present);
            auto res = S->arr->recover_file_partial(missing, files[missing].path, m);
            CHECK(res.failures.empty());
            CHECK(res.outcome() == "recovered");
            CHECK(res.data == files[missing].data);
            REQUIRE(res.recovered.size() == 1);
            CHECK(res.recovered[0].source == "reconstructed");
            CHECK(res.recovered[0].verified == std::optional<bool>(true));
            CHECK(res.recovered[0].detail ==
                  "XOR-reconstructed from parity + 2 other disk(s); hash-verified (spooky2 == the content file's block hash)");
        }
        auto S = build(files, present);
        auto res = S->arr->recover_file_partial(missing, files[missing].path, Mode::Legacy9d3f933);
        CHECK(res.data == files[missing].data);
        REQUIRE(res.recovered.size() == 1);
        CHECK_FALSE(res.recovered[0].verified.has_value());
        CHECK(res.recovered[0].detail == "XOR-reconstructed from parity + 2 other disk(s)");
    }
}

/* The four rebuildable spans of snapraid_parity_tail_check.csv, scaled (1/4096): data disks
 * present (parity always present) -> target -> (lo, end) or none */
TEST_CASE("rebuild: 2 and 3 missing data disks past the limit -- tail-check spans byte-exact", "[snapraid]") {
    using Span = std::optional<std::pair<uint64_t, uint64_t>>;
    std::vector<std::pair<std::set<std::string>, std::map<std::string, Span>>> tail = {
        {{"d2"}, {{"d0", std::nullopt}, {"d1", Span({16, 32})}}},
        {{"d1"}, {{"d0", Span({1, 16})}, {"d2", std::nullopt}}},
        {{"d0"}, {{"d1", Span({1, 32})}, {"d2", std::nullopt}}},
        {{}, {{"d0", std::nullopt}, {"d1", Span({16, 32})}, {"d2", std::nullopt}}},
    };
    auto files = e1b_shaped();
    uint64_t total = 0;
    for (const auto &t : tail) {
        auto S = build(files, t.first);
        for (const auto &tg : t.second) {
            const auto &truth = files[tg.first].data;
            auto res = S->arr->recover_file_partial(tg.first, files[tg.first].path, Mode::PastLimit);
            REQUIRE(res.data.size() == truth.size());
            CHECK(res.outcome() == "partial");
            if (!tg.second) {
                CHECK(res.recovered.empty());
                REQUIRE(res.failures.size() == 1);
                CHECK(res.failures[0].start == 0);
                CHECK_FALSE(res.failures[0].end.has_value());
                CHECK(all_zero(res.data, 0, truth.size()));
                continue;
            }
            uint64_t lo = tg.second->first, end = tg.second->second;
            CHECK(slice(res.data, lo, end) == slice(truth, lo, end));
            CHECK(all_zero(res.data, 0, lo));
            REQUIRE(res.failures.size() == 1);
            CHECK(res.failures[0].start == 0);
            CHECK(res.failures[0].end == std::optional<uint64_t>(lo));
            REQUIRE(res.recovered.size() == 1);
            const auto &r = res.recovered[0];
            CHECK(r.source == "reconstructed_partial");
            CHECK(r.start == lo);
            CHECK(r.end == std::optional<uint64_t>(end));
            CHECK_FALSE(r.verified.has_value());
            CHECK(r.detail.find("UNVERIFIED") != std::string::npos);
            total += end - lo;
        }
    }
    CHECK(total * 4096 == 319488); /* the tail check's measured total */

    /* one exact pair of strings (d2 present; d1 rebuilt over d0's end) */
    auto S = build(files, {"d2"});
    auto res = S->arr->recover_file_partial("d1", "fixture_1.bin", Mode::PastLimit);
    REQUIRE(res.failures.size() == 1);
    CHECK(res.failures[0].reason ==
          "bytes [0:16) of this block: two or more unknowns under single parity (co-owner(s) d0:fixture_0.bin "
          "unknown; first error: No disk image registered for disk 'd0')");
    CHECK(res.recovered[0].detail ==
          "bytes [16:32) of this block XOR-rebuilt from parity + 0 other disk(s): every unknown co-owner "
          "(d0:fixture_0.bin) ends at or before byte 16 of this block (zero padding beyond); co-owners reaching "
          "into the range hash-verified: 0 of 0; UNVERIFIED: a partial block cannot be checked against its block hash");
}

TEST_CASE("rebuild: past the limit is refused without --past-limit (whole block, first error)", "[snapraid]") {
    auto files = e1b_shaped();
    for (Mode m : {Mode::WithinLimit, Mode::Legacy9d3f933}) {
        for (const std::set<std::string> &present :
             {std::set<std::string>{"d2"}, std::set<std::string>{"d0"}, std::set<std::string>{}}) {
            auto S = build(files, present);
            for (const auto &d : files) {
                if (present.count(d.first))
                    continue;
                auto res = S->arr->recover_file_partial(d.first, d.second.path, m);
                CHECK(res.outcome() == "partial");
                CHECK(res.recovered.empty());
                REQUIRE(res.failures.size() == 1);
                CHECK(res.failures[0].start == 0);
                CHECK_FALSE(res.failures[0].end.has_value());
                CHECK(res.failures[0].reason.rfind("No disk image registered for disk '", 0) == 0);
                CHECK(all_zero(res.data, 0, res.data.size()));
            }
        }
    }
    /* and without the parity member at all: the parity opener's error */
    auto S = build(files, {"d0", "d1"}, {}, {}, 'k', false);
    auto res = S->arr->recover_file_partial("d2", "fixture_2.txt", Mode::PastLimit);
    REQUIRE(res.failures.size() == 1);
    CHECK(res.failures[0].reason == "[Errno 2] No such file or directory: '/nonexistent/parity.raw'");
}

TEST_CASE("rebuild: a changed co-owner makes the whole-block rebuild fail its hash, not return", "[snapraid]") {
    auto files = e1b_shaped();
    auto changed = files["d0"].data;
    changed[3] ^= 0xFF;
    for (Mode m : {Mode::WithinLimit, Mode::PastLimit}) {
        auto S = build(files, {"d0", "d2"}, {{"d0", changed}});
        auto res = S->arr->recover_file_partial("d1", "fixture_1.bin", m);
        CHECK(res.recovered.empty());
        REQUIRE(res.failures.size() == 1);
        CHECK(res.failures[0].reason ==
              "XOR rebuild from parity + 2 other disk(s) rejected: spooky2 does NOT match the content file's block "
              "hash (parity or a co-owner's live block is not the data SnapRAID synced)");
        CHECK(all_zero(res.data, 0, 32));
    }
    /* the control reader has no hash check: it returns the wrong bytes as a reconstruction */
    auto S = build(files, {"d0", "d2"}, {{"d0", changed}});
    auto res = S->arr->recover_file_partial("d1", "fixture_1.bin", Mode::Legacy9d3f933);
    CHECK(res.failures.empty());
    CHECK(res.data != files["d1"].data);
}

TEST_CASE("rebuild: a co-owner failing its own hash is an unknown for the partial rebuild", "[snapraid]") {
    std::map<std::string, Spec> files = {{"d0", {"a", pattern(16, 0), {0}}},
                                         {"d1", {"b", pattern(32, 1), {0}}},
                                         {"d2", {"c", pattern(24, 2), {0}}}};
    auto changed = files["d2"].data;
    changed[20] ^= 0x55;
    {
        auto S = build(files, {"d2"}, {{"d2", changed}});
        auto res = S->arr->recover_file_partial("d1", "b", Mode::PastLimit);
        const auto &truth = files["d1"].data;
        REQUIRE(res.recovered.size() == 1);
        CHECK(res.recovered[0].source == "reconstructed_partial");
        CHECK(res.recovered[0].start == 24);
        CHECK(res.recovered[0].end == std::optional<uint64_t>(32));
        CHECK(slice(res.data, 24, 32) == slice(truth, 24, 32));
        CHECK(all_zero(res.data, 0, 24));
        REQUIRE(res.failures.size() == 1);
        CHECK(res.failures[0].end == std::optional<uint64_t>(24));
        CHECK(res.failures[0].reason.find("rejected by their own hash") != std::string::npos);
    }
    {
        auto S = build(files, {"d2"});
        auto res = S->arr->recover_file_partial("d1", "b", Mode::PastLimit);
        REQUIRE(res.recovered.size() == 1);
        CHECK(res.recovered[0].start == 16);
        CHECK(slice(res.data, 16, 32) == slice(files["d1"].data, 16, 32));
        CHECK(res.recovered[0].detail.find("hash-verified: 1 of 1") != std::string::npos);
    }
}

TEST_CASE("rebuild: a multi-block target is decided per block", "[snapraid]") {
    std::map<std::string, Spec> files = {{"d0", {"a", pattern(100, 0), {0, 1}}},
                                         {"d1", {"b", pattern(160, 1), {0, 1, 2}}},
                                         {"d2", {"c", pattern(10, 2), {5}}}};
    const auto &truth = files["d1"].data;
    auto S = build(files, {"d2"});
    auto res = S->arr->recover_file_partial("d1", "b", Mode::PastLimit);
    REQUIRE(res.failures.size() == 2);
    CHECK(res.failures[0].position == 0);
    CHECK_FALSE(res.failures[0].end.has_value());
    CHECK(res.failures[1].position == 1);
    CHECK(res.failures[1].end == std::optional<uint64_t>(36));
    REQUIRE(res.recovered.size() == 2);
    CHECK(res.recovered[0].position == 1);
    CHECK(res.recovered[0].source == "reconstructed_partial");
    CHECK(res.recovered[0].start == 36);
    CHECK(res.recovered[1].position == 2);
    CHECK(res.recovered[1].source == "reconstructed");
    CHECK(res.recovered[1].verified == std::optional<bool>(true));
    CHECK(all_zero(res.data, 0, 100));
    CHECK(slice(res.data, 100, 160) == slice(truth, 100, 160));

    /* file-relative spans (spans_of) */
    std::vector<FailSpan> fails;
    std::vector<RecSpan> recs;
    spans_of(*S->cf.get_file("d1", "b"), res, BS, fails, recs);
    REQUIRE(fails.size() == 2);
    CHECK((fails[0].off == 0 && fails[0].len == 64));
    CHECK((fails[1].off == 64 && fails[1].len == 36));
    REQUIRE(recs.size() == 2);
    CHECK((recs[0].off == 100 && recs[0].len == 28));
    CHECK((recs[1].off == 128 && recs[1].len == 32)); /* the last block: 32 file bytes */

    /* within the limit the same target fails blocks 0 and 1 whole and still rebuilds block 2 */
    auto S2 = build(files, {"d2"});
    auto r2 = S2->arr->recover_file_partial("d1", "b", Mode::WithinLimit);
    REQUIRE(r2.failures.size() == 2);
    CHECK_FALSE(r2.failures[1].end.has_value());
    REQUIRE(r2.recovered.size() == 1);
    CHECK(r2.recovered[0].position == 2);
}

TEST_CASE("rebuild: a deleted block still in parity is an unknown", "[snapraid]") {
    std::map<std::string, Spec> files = {{"d1", {"b", pattern(32, 1), {0}}}, {"d2", {"c", pattern(8, 2), {0}}}};
    for (Mode m : {Mode::WithinLimit, Mode::PastLimit}) {
        auto S = build(files, {"d2"}, {}, {{"d0", {{0, pattern(40, 9)}}}});
        auto res = S->arr->recover_file_partial("d1", "b", m);
        CHECK(res.recovered.empty());
        REQUIRE(res.failures.size() == 1);
        CHECK(res.failures[0].reason == "disk d0 has a deleted block at position 0 whose old data parity still holds");
        CHECK(all_zero(res.data, 0, 32));
    }
    auto S = build(files, {"d2"});
    auto res = S->arr->recover_file_partial("d1", "b", Mode::PastLimit);
    CHECK(res.data == files["d1"].data);
    CHECK(res.recovered[0].verified == std::optional<bool>(true));
}

TEST_CASE("rebuild: an unimplemented hash algorithm leaves the rebuild unverified", "[snapraid]") {
    auto files = e1b_shaped();
    auto S = build(files, {"d0", "d2"}, {}, {}, 'm'); /* metro */
    auto res = S->arr->recover_file_partial("d1", "fixture_1.bin", Mode::PastLimit);
    CHECK(res.data == files["d1"].data);
    REQUIRE(res.recovered.size() == 1);
    CHECK_FALSE(res.recovered[0].verified.has_value());
    CHECK(res.recovered[0].detail ==
          "XOR-reconstructed from parity + 2 other disk(s); UNVERIFIED: hash algorithm 'metro' is not implemented "
          "here (only spooky2)");
}

TEST_CASE("rebuild: unknown target / no parity level 0 raise RecoveryError", "[snapraid]") {
    auto files = e1b_shaped();
    auto S = build(files, {"d0"});
    CHECK_THROWS_WITH(S->arr->recover_file_partial("d0", "nope", Mode::PastLimit),
                      "Content file has no record of 'd0:nope'");
    ContentBuilder b(64);
    b.header().block_size_tag().mapping("d0", "u0").file(0, "a", 10, {{0, "blk"}}, {fake_hash(1)});
    ContentFile cf = parse_content(b.build());
    SnapraidArray arr(cf, {}, nullptr);
    CHECK_THROWS_WITH(arr.recover_file_partial("d0", "a"), "Content file records no parity level 0 -- nothing to recover from");
}

/* ======================================================================= the backend on the corpus */

namespace {
bool exists(const std::string &p) {
    struct stat st;
    return ::stat(p.c_str(), &st) == 0;
}
} // namespace

TEST_CASE("backend over c5_snapraid/clean (read-only; skipped when the corpus is absent)", "[snapraid]") {
    const std::string tier = std::string(getenv("RAID_CORPUS") ? getenv("RAID_CORPUS") : "corpus") + "/c5_snapraid/clean/";
    if (!exists(tier + "disk3.raw")) {
        WARN("c5_snapraid corpus not present at " << tier << ": backend corpus case skipped");
        return;
    }
    /* survivors 0 and 3 (d0 + parity): d1 and d2 lost; d1's tail past d2's 4096 B is determined */
    Request req;
    req.format = "snapraid";
    req.images = {tier + "disk0.raw", tier + "disk3.raw"};
    req.mapfiles = {"-", "-"};
    req.opts["image_indices"] = "0,3";
    req.target_path = "d1:fixture_1.bin";
    req.past_limit = true;
    FileResult r = snapraid_read_file(req);
    CHECK(r.pr.data.size() == 131072);
    REQUIRE(r.pr.failures.size() == 1);
    CHECK(r.pr.failures[0].off == 0);
    CHECK(r.pr.failures[0].len == 4096);
    REQUIRE(r.pr.recovered.size() == 1);
    CHECK(r.pr.recovered[0].off == 4096);
    CHECK(r.pr.recovered[0].len == 126976);
    CHECK(r.stats.at("content_source").as_string() == "survivor image 0 (in-set)");
    CHECK(r.stats.at("parity_image").as_int() == 3);

    req.past_limit = false;
    FileResult w = snapraid_read_file(req);
    REQUIRE(w.pr.failures.size() == 1);
    CHECK(w.pr.failures[0].len == 131072);
    CHECK(w.pr.recovered.empty());

    /* survivors 2 and 3 carry no content file: the content_file_absent refusal, word for word */
    Request rq;
    rq.format = "snapraid";
    rq.images = {tier + "disk2.raw", tier + "disk3.raw"};
    rq.mapfiles = {"-", "-"};
    rq.opts["image_indices"] = "2,3";
    rq.target_path = "d2:fixture_2.txt";
    try {
        snapraid_read_file(rq);
        FAIL("expected a refusal");
    } catch (const Refusal &e) {
        CHECK(e.stage() == "content_file_absent");
        CHECK(std::string(e.what()) ==
              "no surviving member carries .snapraid.content (probed the ext4 root of survivors [2, 3]); without a "
              "content file there is no file-to-block map and recover_file_partial cannot be called");
    }
}

/* ---- per-sector rebuild ------------------------------------------------------------------------ */

namespace {

using BadR = std::vector<std::pair<uint64_t, uint64_t>>;

/* FakeDisk with unreadable FILE byte ranges: read_block fails on any overlap (the extfs stream);
 * read_block_ranges returns the block with the granules that overlap a bad range zeroed and listed */
class FlakyDisk : public DiskReader {
  public:
    FlakyDisk(std::string path, std::vector<uint8_t> data, BadR bad)
        : m_path(std::move(path)), m_data(std::move(data)), m_bad(std::move(bad)) {}
    ReadOutcome read_block(const std::string &path, uint64_t idx, uint64_t bs, uint64_t fsize) override {
        if (path != m_path)
            return ReadOutcome::bad(path);
        uint64_t off = idx * bs, want = fsize > off ? std::min(bs, fsize - off) : 0;
        for (const auto &b : m_bad)
            if (off < b.second && off + want > b.first)
                return ReadOutcome::bad("simulated bad sector in " + path);
        std::vector<uint8_t> d(m_data.begin() + long(off), m_data.begin() + long(off + want));
        d.resize(bs, 0);
        return ReadOutcome::good(d);
    }
    ReadOutcome read_block_ranges(const std::string &path, uint64_t idx, uint64_t bs, uint64_t fsize, uint64_t g,
                                  Ranges &bad) override {
        bad.clear();
        if (path != m_path)
            return ReadOutcome::bad(path);
        uint64_t off = idx * bs, want = fsize > off ? std::min(bs, fsize - off) : 0;
        std::vector<uint8_t> d(bs, 0);
        for (uint64_t p = 0; p < want; p += g) {
            const uint64_t e = std::min(want, p + g);
            bool b = false;
            for (const auto &x : m_bad)
                b = b || (off + p < x.second && off + e > x.first);
            if (b) {
                if (!bad.empty() && bad.back().second == p)
                    bad.back().second = e;
                else
                    bad.emplace_back(p, e);
            } else {
                std::copy(m_data.begin() + long(off + p), m_data.begin() + long(off + e), d.begin() + long(p));
            }
        }
        return ReadOutcome::good(d);
    }

  private:
    std::string m_path;
    std::vector<uint8_t> m_data;
    BadR m_bad;
};

class FlakyParity : public ParityReader {
  public:
    FlakyParity(std::vector<uint8_t> p, uint64_t bs, BadR bad) : m_p(std::move(p)), m_bs(bs), m_bad(std::move(bad)) {}
    ReadOutcome read_block(uint64_t pos) override {
        for (const auto &b : m_bad)
            if (pos * m_bs < b.second && pos * m_bs + m_bs > b.first)
                return ReadOutcome::bad("simulated bad sector in the parity file");
        std::vector<uint8_t> d(m_bs, 0);
        for (uint64_t i = 0; i < m_bs && pos * m_bs + i < m_p.size(); ++i)
            d[i] = m_p[pos * m_bs + i];
        return ReadOutcome::good(d);
    }
    ReadOutcome read_block_ranges(uint64_t pos, uint64_t g, Ranges &bad) override {
        bad.clear();
        std::vector<uint8_t> d(m_bs, 0);
        for (uint64_t p = 0; p < m_bs; p += g) {
            const uint64_t a = pos * m_bs + p, e = a + g;
            bool b = false;
            for (const auto &x : m_bad)
                b = b || (a < x.second && e > x.first);
            if (b)
                bad.emplace_back(p, p + g);
            else
                for (uint64_t i = 0; i < g && a + i < m_p.size(); ++i)
                    d[p + i] = m_p[a + i];
        }
        return ReadOutcome::good(d);
    }

  private:
    std::vector<uint8_t> m_p;
    uint64_t m_bs;
    BadR m_bad;
};

/* three one-block (64-byte) files at position 0, parity = their XOR; bad ranges per disk / parity */
struct Flaky3 {
    std::unique_ptr<Synth> base; /* owns the content file */
    std::unique_ptr<SnapraidArray> arr;
    std::map<std::string, Spec> files;
};
std::unique_ptr<Flaky3> flaky3(const std::map<std::string, BadR> &bad, const BadR &pbad,
                               const std::map<std::string, std::vector<uint8_t>> &live = {}) {
    auto F = std::make_unique<Flaky3>();
    F->files = {{"d0", {"a.bin", pattern(64, 0), {0}}}, {"d1", {"b.bin", pattern(64, 1), {0}}},
                {"d2", {"c.bin", pattern(64, 2), {0}}}};
    F->base = build(F->files, {"d0", "d1", "d2"});
    std::vector<uint8_t> parity(BS, 0);
    for (const auto &f : F->files)
        for (size_t j = 0; j < BS; ++j)
            parity[j] ^= f.second.data[j];
    std::map<std::string, std::shared_ptr<DiskReader>> dm;
    for (const auto &f : F->files) {
        auto b = bad.find(f.first);
        auto lv = live.find(f.first);
        dm[f.first] = std::make_shared<FlakyDisk>(f.second.path, lv != live.end() ? lv->second : f.second.data,
                                                  b != bad.end() ? b->second : BadR{});
    }
    ParityOpener op = [parity, pbad](std::string &) -> std::shared_ptr<ParityReader> {
        return std::make_shared<FlakyParity>(parity, BS, pbad);
    };
    F->arr = std::make_unique<SnapraidArray>(F->base->cf, dm, op);
    return F;
}

} // namespace

TEST_CASE("snapraid: target and parity unreadable at different sectors -> the whole block, verified", "[snapraid][per_sector]") {
    auto F = flaky3({{"d0", {{8, 16}}}}, {{32, 40}});
    auto res = F->arr->recover_file_partial("d0", "a.bin", Mode::PastLimit, 8);
    CHECK(res.failures.empty());
    CHECK(res.data == F->files["d0"].data);
    REQUIRE(res.recovered.size() == 3);
    CHECK(res.recovered[0].source == "direct");
    CHECK(res.recovered[0].detail == "bytes [0:8) read directly from d0:a.bin (sector-granular)");
    CHECK(res.recovered[1].source == "reconstructed");
    CHECK(res.recovered[1].start == 8);
    CHECK(res.recovered[1].end == std::optional<uint64_t>(16));
    CHECK(res.recovered[1].verified == std::optional<bool>(true));
    CHECK(res.recovered[1].detail.find("bytes [8:16) XOR-rebuilt from parity + 2 other disk(s), sector-granular") == 0);
    /* 1c2cd45 (granule 0): the whole block fails on the parity read */
    auto old = F->arr->recover_file_partial("d0", "a.bin", Mode::PastLimit, 0);
    REQUIRE(old.failures.size() == 1);
    CHECK(old.failures[0].reason == "simulated bad sector in the parity file");
    /* within the limit (no --past-limit): unchanged, whole block */
    auto wl = F->arr->recover_file_partial("d0", "a.bin", Mode::WithinLimit, 8);
    REQUIRE(wl.failures.size() == 1);
}

TEST_CASE("snapraid: target and a co-owner unreadable at different sectors -> the whole block, verified", "[snapraid][per_sector]") {
    auto F = flaky3({{"d0", {{0, 8}}}, {"d1", {{48, 64}}}}, {});
    auto res = F->arr->recover_file_partial("d0", "a.bin", Mode::PastLimit, 8);
    CHECK(res.failures.empty());
    CHECK(res.data == F->files["d0"].data);
    CHECK(res.outcome() == "recovered");
}

TEST_CASE("snapraid: two unknowns at one sector lose exactly that sector", "[snapraid][per_sector]") {
    auto F = flaky3({{"d0", {{16, 32}}}, {"d2", {{24, 40}}}}, {});
    auto res = F->arr->recover_file_partial("d0", "a.bin", Mode::PastLimit, 8);
    REQUIRE(res.failures.size() == 1);
    CHECK(res.failures[0].start == 24);
    CHECK(res.failures[0].end == std::optional<uint64_t>(32));
    CHECK(res.failures[0].reason.find("bytes [24:32) of this block: two or more unknowns under single parity (the target "
                                      "and d2:c.bin unreadable there") == 0);
    std::vector<uint8_t> want = F->files["d0"].data;
    std::fill(want.begin() + 24, want.begin() + 32, 0);
    CHECK(res.data == want);
    /* bytes [16:24) rebuilt, unverified (an incomplete block) */
    bool found = false;
    for (const auto &r : res.recovered)
        if (r.source == "reconstructed_partial" && r.start == 16 && r.end == std::optional<uint64_t>(24)) {
            found = true;
            CHECK_FALSE(r.verified.has_value());
        }
    CHECK(found);
}

TEST_CASE("snapraid: a stale co-owner is still rejected by the block hash", "[snapraid][per_sector]") {
    auto stale = pattern(64, 1);
    stale[2] ^= 0x55;
    /* complete per-sector rebuild with a changed co-owner: the whole block fails its hash */
    auto F = flaky3({{"d0", {{0, 8}}}}, {}, {{"d1", stale}});
    auto res = F->arr->recover_file_partial("d0", "a.bin", Mode::PastLimit, 8);
    REQUIRE(res.failures.size() == 1);
    CHECK(res.failures[0].reason.find("XOR rebuild from parity + 2 other disk(s) rejected:") == 0);
    CHECK(all_zero(res.data, 0, res.data.size()));
}

/* the bundled ddrescue mapfiles of the corpus-gated bad-sector cells: test/raid/data/mapfiles/<variant>/<tier>/<pattern>/diskN.map */
static std::string mapfiles_dir() {
    if (const char *e = std::getenv("TSK_RAID_TEST_DATA"))
        return std::string(e) + "/mapfiles";
    for (const char *c : {"test/raid/data", "../test/raid/data", "../../test/raid/data", "data"}) {
        std::ifstream f(std::string(c) + "/mapfiles/c1_mdadm_raid0/clean_realistic/single/disk0.map");
        if (f)
            return std::string(c) + "/mapfiles";
    }
    return "test/raid/data/mapfiles";
}

TEST_CASE("snapraid: one unreadable content-file copy does not abort the call (corpus-gated)", "[snapraid][per_sector]") {
    const std::string tier = std::string(getenv("RAID_CORPUS") ? getenv("RAID_CORPUS") : "corpus") + "/c5_snapraid/clean_realistic/";
    const std::string map = mapfiles_dir() + "/c5_snapraid/clean_realistic/content_copy_unreadable/disk0.map";
    if (!exists(tier + "disk3.raw") || !exists(map)) {
        WARN("c5_snapraid/clean_realistic or the bad-sector mapfile absent: skipped");
        return;
    }
    /* 512 B of disk0's /.snapraid.content unreadable */
    Request req;
    req.format = "snapraid";
    req.images = {tier + "disk0.raw", tier + "disk1.raw", tier + "disk2.raw", tier + "disk3.raw"};
    req.mapfiles = {map, "-", "-", "-"};
    req.target_path = "/fixtures/realistic/bin/x86_64-linux-gnu-lto-dump-12";
    req.past_limit = true;
    req.opts["content_name"] = ".snapraid.content";
    req.opts["parity_name"] = "snapraid.parity";
    FileResult r = snapraid_read_file(req);
    CHECK(r.pr.failures.empty());
    CHECK(r.pr.data.size() == 31945032);
    CHECK(r.stats.at("content_source").as_string() == "survivor image 1 (in-set)");
    REQUIRE(r.stats.at("snapraid_content_read_errors").size() == 1);
    CHECK(r.stats.at("snapraid_content_read_errors")[0][0].as_int() == 0);
    CHECK(r.stats.at("snapraid_content_read_errors")[0][1].as_string().find(
              "/.snapraid.content: img0: /.snapraid.content has unreadable bytes at file offset 4096") == 0);
}

/* the read-level result: outcome() is the value, verdict() only a deprecated alias (and not a per-block verdict) */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
TEST_CASE("snapraid: PartialRecovery outcome() and the deprecated verdict() alias", "[snapraid][outcome]") {
    PartialRecovery res;
    CHECK(res.outcome() == "normal");
    CHECK(res.verdict() == res.outcome());
    RecoveredBlock direct{};
    direct.source = "direct";
    res.recovered.push_back(direct);
    CHECK(res.outcome() == "normal");
    RecoveredBlock rebuilt{};
    rebuilt.source = "reconstructed";
    res.recovered.push_back(rebuilt);
    CHECK(res.outcome() == "recovered");
    CHECK(res.verdict() == "recovered");
    res.failures.push_back(UnrecoverableBlock{});
    CHECK(res.outcome() == "partial");
    CHECK(res.verdict() == "partial");
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* ---- no content file -> the surviving data disks' own files ---------------------------------- */

TEST_CASE("snapraid: no content file + --opt no_content=own_files reads the survivors' own files (corpus-gated)",
          "[snapraid][own_files]") {
    const std::string tier = std::string(getenv("RAID_CORPUS") ? getenv("RAID_CORPUS") : "corpus") + "/c5_snapraid/clean/";
    if (!exists(tier + "disk3.raw")) {
        WARN("c5_snapraid corpus not present at " << tier << ": own-files case skipped");
        return;
    }
    auto vol = [&](std::vector<int> idx, const std::string &nc) {
        Request rq;
        rq.format = "snapraid";
        std::string ii;
        for (int i : idx) {
            rq.images.push_back(tier + "disk" + std::to_string(i) + ".raw");
            rq.mapfiles.push_back("-");
            ii += (ii.empty() ? "" : ",") + std::to_string(i);
        }
        rq.opts["image_indices"] = ii;
        rq.past_limit = true;
        if (!nc.empty())
            rq.opts["no_content"] = nc;
        return snapraid_open_volume(rq);
    };
    /* survivors 2 (d2) + 3 (parity): d2's fixture_2.txt, whole, direct; parity contributes nothing */
    VolumeHandle h = vol({2, 3}, "own_files");
    CHECK(h.meta.at("no_content").as_string() == "own_files");
    CHECK(h.meta.at("estimator_invoked").as_bool() == false);
    const Json &mm = h.meta.at("own_files_members");
    REQUIRE(mm.size() == 2);
    CHECK(mm[0].at("image").as_int() == 2);
    CHECK(mm[0].at("role").as_string() == "data");
    CHECK(mm[1].at("role").as_string() == "parity");
    const Json &fl = h.meta.at("own_files");
    REQUIRE(fl.size() == 1);
    CHECK(fl[0].at("path").as_string() == "fixture_2.txt");
    CHECK(fl[0].at("size").as_int() == 4096);
    CHECK(fl[0].at("failed_bytes").as_int() == 0);
    CHECK(fl[0].at("sha256").as_string() == "f097363ec2269dda307557341ee7da9fd987e429a7b94a17a972e544cf3ef478");
    CHECK(h.volume->size() == 4096);
    CHECK(h.meta.at("own_files_skipped").size() == 0);
    CHECK(h.meta.at("own_files_absent").as_string().find("unknown") != std::string::npos);

    /* parity alone: no data disk, no files */
    VolumeHandle p = vol({3}, "own_files");
    CHECK(p.meta.at("own_files").size() == 0);
    CHECK(p.meta.at("own_files_members")[0].at("role").as_string() == "parity");

    /* without the option: the content_file_absent refusal, unchanged */
    try {
        vol({2, 3}, "");
        FAIL("expected a refusal");
    } catch (const Refusal &e) {
        CHECK(e.stage() == "content_file_absent");
    }
    /* an unknown value is an argument error */
    CHECK_THROWS_AS(vol({2, 3}, "parity"), std::runtime_error);

    /* a set WITH a content file is read exactly as without the option */
    VolumeHandle a = vol({0, 3}, "own_files"), b = vol({0, 3}, "");
    CHECK(!a.meta.has("no_content"));
    CHECK(a.meta.dump() == b.meta.dump());
    PartialRead ra = a.volume->read_partial(0, a.volume->size()), rb = b.volume->read_partial(0, b.volume->size());
    CHECK(ra.data == rb.data);
    CHECK(ra.failures.size() == rb.failures.size());
}

TEST_CASE("snapraid: own files walk nested directories as dissect.snapraid does (clean_realistic, corpus-gated)",
          "[snapraid][own_files]") {
    const std::string tier = std::string(getenv("RAID_CORPUS") ? getenv("RAID_CORPUS") : "corpus") + "/c5_snapraid/clean_realistic/";
    if (!exists(tier + "disk3.raw")) {
        WARN("c5_snapraid/clean_realistic not present: skipped");
        return;
    }
    Request rq;
    rq.format = "snapraid";
    rq.images = {tier + "disk2.raw", tier + "disk3.raw"};
    rq.mapfiles = {"-", "-"};
    rq.opts["image_indices"] = "2,3";
    rq.opts["no_content"] = "own_files";
    VolumeHandle h = snapraid_open_volume(rq);
    /* the Dissect extension's own-files read on the same members (a local corpus copy) gives:
     * 5411 files, 250254929 B, first fixture_2.txt then fixtures/realistic/bin/[ (raw-byte order), none skipped */
    const Json &fl = h.meta.at("own_files");
    REQUIRE(fl.size() == 5411);
    CHECK(h.volume->size() == 250254929u);
    CHECK(fl[0].at("path").as_string() == "fixture_2.txt");
    CHECK(fl[1].at("path").as_string() == "fixtures/realistic/bin/[");
    CHECK(fl[1].at("size").as_int() == 68496);
    CHECK(h.meta.at("own_files_skipped").size() == 0);
    CHECK(h.meta.at("own_files_errors").size() == 0);
}
