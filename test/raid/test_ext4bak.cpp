/* The verified backup superblock / group-descriptor fallback of tsk/fs/ext2fs.cpp, through read_file_runs
 * (the reader contract's ext4 path). The twin of the extension's dissect.extfs tests tests/test_backup.py,
 * case for case where both readers have the case.
 *
 * Fixtures (test/raid/data/ext4bak_*.chunks, "S3CHUNK1": le64 size, then (le64 off, le32 len, bytes) runs of the
 * non-zero 1 KiB blocks; every other byte is ZERO, a sparse image, not a gap): the dissect.extfs tests' mke2fs 1.47.0
 * images, each holding /hello.txt and /dir/payload.bin (40,960 B):
 *   ext4_csum_1k    48 MiB, 1 KiB blocks, 6 groups (backups 1, 3, 5), metadata_csum
 *   ext2_nocsum_1k  48 MiB, 1 KiB blocks, 6 groups (backups 1, 3, 5), no metadata_csum, no gdt_csum
 * Unreadable ranges are Gaps of the test Source ("mapfile: - bad-sector"), as a ddrescue mapfile makes them.
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/fsread.hpp"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <stdexcept>

using namespace tsk_raid;

namespace {

uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i)
        v = (v << 8) | p[i];
    return v;
}
uint32_t le32(const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }

std::string ext4bak_data_dir() {
    if (const char *e = std::getenv("TSK_RAID_TEST_DATA"))
        return e;
    for (const char *c : {"test/raid/data", "../test/raid/data", "../../test/raid/data", "data"}) {
        std::ifstream f(std::string(c) + "/ext4bak_ext4_csum_1k.chunks");
        if (f)
            return c;
    }
    return "test/raid/data";
}

/* the whole image in memory (48 MiB) + unreadable ranges */
class SparseImg : public Source {
  public:
    explicit SparseImg(const std::string &name) : m_name(name) {
        const std::string path = ext4bak_data_dir() + "/ext4bak_" + name + ".chunks";
        std::ifstream f(path, std::ios::binary);
        if (!f)
            throw std::runtime_error("fixture missing: " + path);
        std::vector<uint8_t> all((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (all.size() < 16 || std::memcmp(all.data(), "S3CHUNK1", 8))
            throw std::runtime_error("bad fixture " + path);
        b.assign(le64(all.data() + 8), 0);
        size_t p = 16;
        while (p + 12 <= all.size()) {
            uint64_t off = le64(all.data() + p);
            uint32_t len = le32(all.data() + p + 8);
            p += 12;
            std::memcpy(b.data() + off, all.data() + p, len);
            p += len;
        }
    }
    uint64_t size() const override { return b.size(); }
    std::string describe() const override { return "ext4bak:" + m_name; }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr;
        pr.data.assign(len, 0);
        for (size_t i = 0; i < len && off + i < b.size(); ++i)
            pr.data[i] = b[off + i];
        for (auto &h : holes)
            if (off < h.first + h.second && h.first < off + len) {
                uint64_t a = std::max<uint64_t>(off, h.first), e = std::min<uint64_t>(off + len, h.first + h.second);
                pr.failures.push_back({a, e - a, "mapfile: - bad-sector"});
            }
        if (off + len > b.size()) {
            uint64_t a = std::max<uint64_t>(off, b.size());
            pr.failures.push_back({a, off + len - a, "read past end of source"});
        }
        return pr;
    }
    /* geometry of the image's own primary superblock */
    uint32_t bs() const { return 1024u << le32(b.data() + 1024 + 0x18); }
    uint32_t bpg() const { return le32(b.data() + 1024 + 0x20); }
    uint32_t fdb() const { return le32(b.data() + 1024 + 0x14); }
    uint64_t sb_off(uint32_t g) const { return g == 0 ? 1024 : (uint64_t(g) * bpg() + fdb()) * bs(); }
    uint64_t gdt_off(uint32_t g) const { return (uint64_t(g) * bpg() + fdb() + 1) * bs(); }
    std::vector<std::pair<uint64_t, uint64_t>> holes;
    std::vector<uint8_t> b;

  private:
    std::string m_name;
};

uint32_t crc32c_raw(uint32_t crc, const uint8_t *p, size_t n) {
    while (n--) {
        crc ^= *p++;
        for (int k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    }
    return crc;
}

std::shared_ptr<SparseImg> img(const std::string &name) { return std::make_shared<SparseImg>(name); }

FileResult read(std::shared_ptr<SparseImg> s, const std::string &path) {
    FileResult r;
    read_file_runs(s, path, 0, r);
    return r;
}

std::string text(const FileResult &r) { return std::string(r.pr.data.begin(), r.pr.data.end()); }

const char *HELLO = "hello backup superblock\n";

} // namespace

TEST_CASE("ext4bak: no unreadable primary -> no fallback, no stats key", "[ext4bak]") {
    for (const char *name : {"ext4_csum_1k", "ext2_nocsum_1k"}) {
        auto s = img(name);
        FileResult r = read(s, "/hello.txt");
        CHECK(text(r) == HELLO);
        CHECK(r.pr.failures.empty());
        CHECK(r.metadata_failures.size() == 0);
        CHECK_FALSE(r.stats.has("ext4_backup_used"));
        FileResult p = read(s, "/dir/payload.bin");
        CHECK(p.pr.data.size() == 40960);
    }
}

TEST_CASE("ext4bak: unreadable primary superblock -> verified backup of group 1", "[ext4bak]") {
    for (const char *name : {"ext4_csum_1k", "ext2_nocsum_1k"}) {
        auto ref = img(name);
        const std::vector<uint8_t> payload = read(ref, "/dir/payload.bin").pr.data;
        auto s = img(name);
        s->holes = {{1024, 1024}};
        FileResult r = read(s, "/hello.txt");
        CHECK(text(r) == HELLO);
        REQUIRE(r.stats.has("ext4_backup_used"));
        const Json &u = r.stats.at("ext4_backup_used");
        REQUIRE(u.size() == 1);
        CHECK(u[0].at("structure").as_string() == "superblock");
        CHECK(u[0].at("backup_group").as_uint() == 1);
        CHECK(u[0].at("block_size").as_uint() == 1024);
        CHECK(u[0].at("seed_probes").as_uint() == 31); /* 1 KiB: found at group 1; 2..64 KiB: 5 probes each */
        CHECK(u[0].at("verified_by").as_string() ==
              (std::string(name) == "ext4_csum_1k" ? "metadata_csum crc32c" : "3 agreeing copies (no metadata_csum)"));
        CHECK(r.metadata_failures.size() == 1); /* the primary read only */
        CHECK(read(s, "/dir/payload.bin").pr.data == payload);
    }
}

TEST_CASE("ext4bak: metadata_csum skips a copy whose checksum fails", "[ext4bak]") {
    auto s = img("ext4_csum_1k");
    s->b[s->sb_off(1) + 0x100] ^= 0xFF;
    s->holes = {{1024, 1024}};
    FileResult r = read(s, "/hello.txt");
    CHECK(text(r) == HELLO);
    CHECK(r.stats.at("ext4_backup_used")[0].at("backup_group").as_uint() == 3);
    CHECK(r.stats.at("ext4_backup_used")[0].at("copies_used").as_uint() == 2);
}

TEST_CASE("ext4bak: metadata_csum, every copy bad -> refused with the primary's own error", "[ext4bak]") {
    auto s = img("ext4_csum_1k");
    for (uint32_t g : {1u, 3u, 5u})
        s->b[s->sb_off(g) + 0x100] ^= 0xFF;
    s->holes = {{1024, 1024}};
    FileResult r;
    try {
        read_file_runs(s, "/hello.txt", 0, r);
        FAIL("expected a refusal");
    } catch (const std::runtime_error &e) {
        const std::string m = e.what();
        CHECK(m.find("metadata read [1024:2048) unrecoverable") != std::string::npos);
    }
    /* first and last recorded metadata failure: the primary superblock */
    REQUIRE(r.metadata_failures.size() == 2);
    CHECK(r.metadata_failures[1][0].as_uint() == 1024);
}

TEST_CASE("ext4bak: metadata_csum, verified copies that disagree -> refused", "[ext4bak]") {
    auto s = img("ext4_csum_1k");
    const uint64_t o = s->sb_off(3);
    s->b[o + 0x78] ^= 0x01;
    const uint32_t c = crc32c_raw(0xFFFFFFFFu, s->b.data() + o, 0x3FC);
    for (int i = 0; i < 4; ++i)
        s->b[o + 0x3FC + i] = uint8_t(c >> (8 * i));
    s->holes = {{1024, 1024}};
    CHECK_THROWS(read(s, "/hello.txt"));
}

TEST_CASE("ext4bak: no metadata_csum needs two agreeing copies", "[ext4bak]") {
    auto s = img("ext2_nocsum_1k");
    s->holes = {{1024, 1024}, {s->sb_off(3), 1024}, {s->sb_off(5), 1024}};
    CHECK_THROWS(read(s, "/hello.txt"));
    s->holes.pop_back();
    FileResult r = read(s, "/hello.txt");
    CHECK(text(r) == HELLO);
    CHECK(r.stats.at("ext4_backup_used")[0].at("verified_by").as_string() == "2 agreeing copies (no metadata_csum)");
}

TEST_CASE("ext4bak: no metadata_csum, disagreeing copies -> refused", "[ext4bak]") {
    auto s = img("ext2_nocsum_1k");
    s->b[s->sb_off(5) + 0x78] ^= 0x01;
    s->holes = {{1024, 1024}};
    CHECK_THROWS(read(s, "/hello.txt"));
}

TEST_CASE("ext4bak: a readable primary with a wrong magic is not a trigger", "[ext4bak]") {
    auto s = img("ext4_csum_1k");
    s->b[1024 + 0x38] ^= 0xFF;
    FileResult r;
    CHECK_THROWS(read_file_runs(s, "/hello.txt", 0, r));
    CHECK(r.metadata_failures.size() == 0);
    CHECK_FALSE(r.stats.has("ext4_backup_used"));
}

TEST_CASE("ext4bak: unreadable primary group-descriptor table -> verified backup descriptors", "[ext4bak]") {
    for (const char *name : {"ext4_csum_1k", "ext2_nocsum_1k"}) {
        auto ref = img(name);
        const std::vector<uint8_t> payload = read(ref, "/dir/payload.bin").pr.data;
        auto s = img(name);
        s->holes = {{uint64_t(s->fdb() + 1) * s->bs(), s->bs()}};
        FileResult r = read(s, "/dir/payload.bin");
        CHECK(r.pr.data == payload);
        REQUIRE(r.stats.has("ext4_backup_used"));
        const Json &u = r.stats.at("ext4_backup_used");
        REQUIRE(u.size() >= 1);
        for (size_t i = 0; i < u.size(); ++i) {
            CHECK(u[i].at("structure").as_string() == "group_descriptor");
            CHECK(u[i].at("backup_group").as_uint() == 1);
        }
        /* one failed primary read per distinct group (the per-group backup cache) */
        CHECK(r.metadata_failures.size() == u.size());
    }
}

TEST_CASE("ext4bak: metadata_csum, every backup descriptor bad -> refused", "[ext4bak]") {
    auto s = img("ext4_csum_1k");
    for (uint32_t g : {1u, 3u, 5u})
        s->b[s->gdt_off(g)] ^= 0x01; /* group 0's descriptor in every backup table */
    s->holes = {{uint64_t(s->fdb() + 1) * s->bs(), s->bs()}};
    CHECK_THROWS(read(s, "/hello.txt"));
}

TEST_CASE("ext4bak: no metadata_csum, descriptors need two agreeing copies", "[ext4bak]") {
    auto s = img("ext2_nocsum_1k");
    const std::pair<uint64_t, uint64_t> primary{uint64_t(s->fdb() + 1) * s->bs(), s->bs()};
    s->holes = {primary, {s->gdt_off(3), s->bs()}, {s->gdt_off(5), s->bs()}};
    CHECK_THROWS(read(s, "/hello.txt"));
    auto t = img("ext2_nocsum_1k");
    t->b[t->gdt_off(5)] ^= 0x01;
    t->holes = {primary};
    CHECK_THROWS(read(t, "/hello.txt"));
}

TEST_CASE("ext4bak: superblock and descriptor table both unreadable", "[ext4bak]") {
    auto s = img("ext4_csum_1k");
    s->holes = {{1024, 2048}};
    FileResult r = read(s, "/hello.txt");
    CHECK(text(r) == HELLO);
    const Json &u = r.stats.at("ext4_backup_used");
    REQUIRE(u.size() >= 2);
    CHECK(u[0].at("structure").as_string() == "superblock");
    for (size_t i = 1; i < u.size(); ++i)
        CHECK(u[i].at("structure").as_string() == "group_descriptor");
}
