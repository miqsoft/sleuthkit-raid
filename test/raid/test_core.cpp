/* contract core / mapfile / GF / JSON unit tests.
 *
 * Temporary files go to $RAID_TEST_TMPDIR (default: the current directory), never /tmp.
 * The [core] mapfile cases use the same mapfile fixtures as the evaluation repository's mapfile
 * tests, case for case.
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/gf256.hpp"
#include "tsk/raid/json.hpp"
#include "tsk/raid/mapfile.hpp"
#include "tsk/raid/mapfile_blocks.hpp"
#include "tsk/raid/member.hpp"
#include "tsk/raid/partial.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <unistd.h>
#include <utility>

using namespace tsk_raid;

namespace {

std::string tmpdir() {
    const char *d = std::getenv("RAID_TEST_TMPDIR");
    return d && *d ? std::string(d) : std::string(".");
}

std::string tmp_path(const std::string &name) {
    return tmpdir() + "/raid_core_" + std::to_string(::getpid()) + "_" + name;
}

void write_file(const std::string &path, const std::string &content) {
    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    o << content;
}

void write_file(const std::string &path, const std::vector<uint8_t> &content) {
    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    o.write(reinterpret_cast<const char *>(content.data()), static_cast<std::streamsize>(content.size()));
}

struct TmpFile {
    std::string path;
    explicit TmpFile(const std::string &name) : path(tmp_path(name)) {}
    ~TmpFile() { std::remove(path.c_str()); }
};

const char *MAPFILE = "# Mapfile. Created by GNU ddrescue version 1.27\n"
                      "# Command line: ddrescue --sparse /dev/mapper/x out.raw out.map\n"
                      "# current_pos  current_status  current_pass\n"
                      "0x00002000     +               1\n"
                      "#      pos        size  status\n"
                      "0x00000000  0x00001000  +\n"
                      "0x00001000  0x00000200  -\n"
                      "0x00001200  0x00000E00  +\n"
                      "0x00002000  0x00000400  *\n"
                      "0x00002400  0x00000200  /\n"
                      "0x00002600  0x00000A00  +\n"
                      "0x00003000  0x00001000  ?\n";

std::vector<uint8_t> pattern16k() {
    std::vector<uint8_t> v;
    for (int k = 0; k < 64; ++k)
        for (int b = 0; b < 256; ++b)
            v.push_back(static_cast<uint8_t>(b));
    return v;
}

std::vector<std::pair<uint64_t, uint64_t>> spans(const std::vector<MapRange> &v) {
    std::vector<std::pair<uint64_t, uint64_t>> out;
    for (const auto &r : v)
        out.emplace_back(r.off, r.off + r.len);
    return out;
}

using Span = std::pair<uint64_t, uint64_t>;

} // namespace

/* ---------------- partial.hpp ---------------- */

TEST_CASE("verdict strings are the contract's explicit verdicts", "[core]") {
    CHECK(std::string(verdict_str(Verdict::BlockChecksumVerified)) == "block checksum verified");
    CHECK(std::string(verdict_str(Verdict::ParityCrossCheckAgrees)) == "parity cross-check agrees");
    CHECK(std::string(verdict_str(Verdict::UnverifiableRebuild)) == "unverifiable rebuild");
    CHECK(std::string(verdict_str(Verdict::UnverifiedCopy)) == "unverified copy");
    for (Verdict v : {Verdict::BlockChecksumVerified, Verdict::ParityCrossCheckAgrees, Verdict::UnverifiableRebuild,
                      Verdict::UnverifiedCopy})
        CHECK(verdict_str(v) != nullptr);
}

TEST_CASE("the recovered list of the output contract always carries a verdict string", "[core]") {
    std::vector<Rebuilt> rb{{0, 10, Verdict::BlockChecksumVerified, "a"},
                            {10, 10, Verdict::ParityCrossCheckAgrees, "a"},
                            {20, 10, Verdict::UnverifiableRebuild, "a"},
                            {30, 10, Verdict::UnverifiedCopy, "a"}};
    const Json j = recovered_to_json(rb);
    REQUIRE(j.size() == 4);
    const char *want[] = {"block checksum verified", "parity cross-check agrees", "unverifiable rebuild", "unverified copy"};
    for (size_t i = 0; i < 4; i++) {
        REQUIRE(j[i].size() == 4);
        CHECK(j[i][2].type() == Json::Type::String);
        CHECK(j[i][2].as_string() == want[i]);
        CHECK(j[i][3].as_string() == "a");
    }
}

TEST_CASE("PartialRead outcome and byte counts", "[core]") {
    PartialRead pr;
    CHECK(std::string(pr.outcome()) == "normal");
    pr.recovered.push_back(Rebuilt{0, 10, Verdict::UnverifiableRebuild, "x"});
    CHECK(std::string(pr.outcome()) == "recovered");
    pr.failures.push_back(Gap{20, 5, "y"});
    pr.failures.push_back(Gap{40, 7, "y"});
    CHECK(std::string(pr.outcome()) == "partial");
    CHECK(pr.failed_bytes() == 12);
    CHECK(pr.recovered_bytes() == 10);
}

/* the deprecated verdict() of the whole read still answers, with the outcome's value */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
TEST_CASE("PartialRead::verdict() is a deprecated alias of outcome()", "[core]") {
    PartialRead pr;
    CHECK(std::string(pr.verdict()) == std::string(pr.outcome()));
    pr.recovered.push_back(Rebuilt{0, 10, Verdict::UnverifiableRebuild, "x"});
    CHECK(std::string(pr.verdict()) == "recovered");
    pr.failures.push_back(Gap{20, 5, "y"});
    CHECK(std::string(pr.verdict()) == "partial");
    CHECK(std::string(pr.verdict()) == std::string(pr.outcome()));
    /* the per-range verdict of a Rebuilt is a different thing and is unchanged */
    CHECK(std::string(verdict_str(pr.recovered[0].verdict)) == "unverifiable rebuild");
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

TEST_CASE("set_read_outcome writes outcome and the deprecated verdict duplicate", "[core]") {
    for (const char *want : {"normal", "recovered", "partial"}) {
        Json o = Json::object();
        set_read_outcome(o, want);
        REQUIRE(o.has("outcome"));
        REQUIRE(o.has("verdict"));
        CHECK(o.at("outcome").as_string() == want);
        CHECK(o.at("verdict").as_string() == o.at("outcome").as_string());
    }
}

TEST_CASE("merge(Gap) merges touching and overlapping ranges", "[core]") {
    /* unsorted input; touching and overlapping merge regardless of reason; reasons joined
     * with "; ", deduplicated in first-seen order; a gap of one byte stays separate */
    auto m = merge({Gap{100, 10, "b"}, Gap{0, 10, "a"}, Gap{10, 5, "b"}, Gap{12, 10, "a"}, Gap{23, 1, "c"},
                    Gap{105, 20, "b"}});
    REQUIRE(m.size() == 3);
    CHECK(m[0].off == 0);
    CHECK(m[0].len == 22);
    CHECK(m[0].reason == "a; b");
    CHECK(m[1].off == 23);
    CHECK(m[1].len == 1);
    CHECK(m[1].reason == "c");
    CHECK(m[2].off == 100);
    CHECK(m[2].len == 25);
    CHECK(m[2].reason == "b");
    /* stable on equal offsets: the first in input order supplies the first reason */
    auto s = merge({Gap{0, 4, "second"}, Gap{0, 8, "first"}});
    REQUIRE(s.size() == 1);
    CHECK(s[0].len == 8);
    CHECK(s[0].reason == "second; first");
    /* a contained range does not shrink the merged one */
    auto c = merge({Gap{0, 100, "x"}, Gap{10, 5, "x"}});
    REQUIRE(c.size() == 1);
    CHECK(c[0].len == 100);
    CHECK(merge(std::vector<Gap>{}).empty());
}

TEST_CASE("merge(Rebuilt) merges only equal verdict and how", "[core]") {
    auto m = merge({Rebuilt{0, 10, Verdict::UnverifiableRebuild, "P"}, Rebuilt{10, 10, Verdict::UnverifiableRebuild, "P"},
                    Rebuilt{20, 10, Verdict::UnverifiableRebuild, "Q"}, Rebuilt{30, 10, Verdict::BlockChecksumVerified, "Q"},
                    Rebuilt{35, 10, Verdict::BlockChecksumVerified, "Q"}});
    REQUIRE(m.size() == 3);
    CHECK((m[0].off == 0 && m[0].len == 20 && m[0].how == "P"));
    CHECK((m[1].off == 20 && m[1].len == 10 && m[1].how == "Q" && m[1].verdict == Verdict::UnverifiableRebuild));
    CHECK((m[2].off == 30 && m[2].len == 15 && m[2].verdict == Verdict::BlockChecksumVerified));

    /* the same detail with different verdicts never merges, whatever the order or the adjacency */
    auto d = merge({Rebuilt{0, 10, Verdict::UnverifiableRebuild, "same"}, Rebuilt{10, 10, Verdict::UnverifiedCopy, "same"},
                    Rebuilt{20, 10, Verdict::ParityCrossCheckAgrees, "same"},
                    Rebuilt{30, 10, Verdict::BlockChecksumVerified, "same"}});
    REQUIRE(d.size() == 4);
    CHECK((d[0].verdict == Verdict::UnverifiableRebuild && d[1].verdict == Verdict::UnverifiedCopy &&
           d[2].verdict == Verdict::ParityCrossCheckAgrees && d[3].verdict == Verdict::BlockChecksumVerified));
}

TEST_CASE("merge_any is the final merge of a file's ranges", "[core]") {
    /* sorted by (off, len, reason); only EXACT adjacency merges (overlaps do not); the
     * first reason is kept */
    auto m = merge_any({Gap{10, 5, "b"}, Gap{0, 10, "z"}, Gap{15, 5, "a"}, Gap{18, 4, "c"}, Gap{0, 3, "y"}});
    REQUIRE(m.size() == 3);
    CHECK((m[0].off == 0 && m[0].len == 3 && m[0].reason == "y"));
    CHECK((m[1].off == 0 && m[1].len == 20 && m[1].reason == "z"));
    CHECK((m[2].off == 18 && m[2].len == 4 && m[2].reason == "c"));
    /* same offset and length: the reason decides the order */
    auto r = merge_any({Gap{0, 4, "b"}, Gap{0, 4, "a"}, Gap{4, 4, "c"}});
    REQUIRE(r.size() == 2);
    CHECK((r[0].reason == "a" && r[0].len == 4));
    CHECK((r[1].off == 0 && r[1].reason == "b" && r[1].len == 8));
}

TEST_CASE("rebase and splice", "[core]") {
    std::vector<Gap> g{{1000, 5, "x"}};
    rebase(g, 1000, 7);
    CHECK(g[0].off == 7);
    std::vector<Rebuilt> rb{{2000, 5, Verdict::UnverifiableRebuild, "h"}};
    rebase(rb, 2000, 0);
    CHECK(rb[0].off == 0);

    PartialRead dst;
    dst.data.assign(10, 0xEE);
    PartialRead src;
    src.data = {1, 2, 3};
    src.failures.push_back(Gap{501, 1, "f"});
    src.recovered.push_back(Rebuilt{500, 1, Verdict::UnverifiableRebuild, "r"});
    splice(dst, 4, src, 500, 104); /* src absolute 500 -> dst absolute 104 (dst_pos 4 of base 100) */
    CHECK(dst.data == std::vector<uint8_t>({0xEE, 0xEE, 0xEE, 0xEE, 1, 2, 3, 0xEE, 0xEE, 0xEE}));
    REQUIRE(dst.failures.size() == 1);
    CHECK(dst.failures[0].off == 105);
    REQUIRE(dst.recovered.size() == 1);
    CHECK(dst.recovered[0].off == 104);
    CHECK(dst.recovered[0].verdict == Verdict::UnverifiableRebuild);
}

TEST_CASE("BufferSource: data, and the tail past size is a Gap", "[core]") {
    BufferSource b({1, 2, 3, 4, 5});
    auto r = b.read_partial(1, 3);
    CHECK(r.data == std::vector<uint8_t>({2, 3, 4}));
    CHECK(r.failures.empty());
    auto t = b.read_partial(3, 5);
    CHECK(t.data == std::vector<uint8_t>({4, 5, 0, 0, 0}));
    REQUIRE(t.failures.size() == 1);
    CHECK((t.failures[0].off == 5 && t.failures[0].len == 3));
    CHECK(t.failures[0].reason == "read past end of source");
    auto p = b.read_partial(9, 2);
    REQUIRE(p.failures.size() == 1);
    CHECK((p.failures[0].off == 9 && p.failures[0].len == 2));
}

namespace {
/* a Source that reports a fixed absolute Gap, to check rebasing through compositions */
class GapAt : public Source {
  public:
    GapAt(uint64_t size, uint64_t goff, uint64_t glen) : m_size(size), m_goff(goff), m_glen(glen) {}
    uint64_t size() const override { return m_size; }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr;
        pr.data.assign(len, 0xAB);
        uint64_t s = std::max(off, m_goff), e = std::min(off + len, m_goff + m_glen);
        if (e > s) {
            pr.failures.push_back(Gap{s, e - s, "inner"});
            std::memset(pr.data.data() + (s - off), 0, e - s);
        }
        pr.recovered.push_back(Rebuilt{off, 1, Verdict::UnverifiableRebuild, "first byte"});
        return pr;
    }

  private:
    uint64_t m_size, m_goff, m_glen;
};
} // namespace

TEST_CASE("OffsetSource rebases inner offsets to its own", "[core]") {
    auto inner = std::make_shared<GapAt>(1000, 300, 10);
    OffsetSource o(inner, 250, 100);
    CHECK(o.size() == 100);
    auto r = o.read_partial(40, 80);
    REQUIRE(r.failures.size() == 2);
    CHECK((r.failures[0].off == 50 && r.failures[0].len == 10 && r.failures[0].reason == "inner"));
    CHECK((r.failures[1].off == 100 && r.failures[1].len == 20));
    CHECK(r.failures[1].reason == "read past end of source");
    REQUIRE(r.recovered.size() == 1);
    CHECK(r.recovered[0].off == 40);
    CHECK(r.data[0] == 0xAB);
    CHECK(r.data[10] == 0);
    CHECK(r.data[70] == 0);
}

TEST_CASE("ConcatSource splits reads across parts", "[core]") {
    std::vector<uint8_t> a(10), b(5), c(7);
    for (int i = 0; i < 10; ++i)
        a[i] = static_cast<uint8_t>(i);
    for (int i = 0; i < 5; ++i)
        b[i] = static_cast<uint8_t>(100 + i);
    for (int i = 0; i < 7; ++i)
        c[i] = static_cast<uint8_t>(200 + i);
    auto g = std::make_shared<GapAt>(6, 2, 2);
    ConcatSource cs({std::make_shared<BufferSource>(a), std::make_shared<BufferSource>(std::vector<uint8_t>{}),
                     std::make_shared<BufferSource>(b), g, std::make_shared<BufferSource>(c)});
    CHECK(cs.size() == 28);
    auto r = cs.read_partial(8, 20);
    CHECK(r.data[0] == 8);
    CHECK(r.data[2] == 100);
    CHECK(r.data[6] == 104);
    CHECK(r.data[7] == 0xAB);
    CHECK(r.data[9] == 0);
    CHECK(r.data[13] == 200);
    REQUIRE(r.failures.size() == 1);
    CHECK((r.failures[0].off == 17 && r.failures[0].len == 2)); /* GapAt part starts at 15 */
    REQUIRE(r.recovered.size() == 1);
    CHECK(r.recovered[0].off == 15);
    auto t = cs.read_partial(25, 10);
    REQUIRE(t.failures.size() == 1);
    CHECK((t.failures[0].off == 28 && t.failures[0].len == 7));
}

/* ---------------- mapfile ---------------- */

TEST_CASE("mapfile: parse skips status line and comments", "[core]") {
    TmpFile f("disk.map");
    write_file(f.path, MAPFILE);
    auto blocks = parse_ddrescue_mapfile(f.path);
    REQUIRE(blocks.size() == 7);
    CHECK((blocks[0].pos == 0 && blocks[0].size == 0x1000 && blocks[0].status == '+'));
    CHECK((blocks[1].pos == 0x1000 && blocks[1].size == 0x200 && blocks[1].status == '-'));
}

TEST_CASE("mapfile: unreadable ranges merge failed statuses and untried", "[core]") {
    TmpFile f("disk.map");
    write_file(f.path, MAPFILE);
    CHECK(spans(parse_mapfile(f.path)) == std::vector<Span>({{0x1000, 0x1200}, {0x2000, 0x2600}, {0x3000, 0x4000}}));
    CHECK(spans(mapfile_unreadable_ranges(parse_ddrescue_mapfile(f.path), false)) ==
          std::vector<Span>({{0x1000, 0x1200}, {0x2000, 0x2600}}));
    auto r = parse_mapfile(f.path);
    CHECK(r[0].status == '-');
    CHECK(r[1].status == '*'); /* merged '*' + '/' keeps the first block's status */
    CHECK(r[2].status == '?');
    CHECK(spans(parse_mapfile_text(MAPFILE)) == spans(r));
}

TEST_CASE("mapfile: summary counts", "[core]") {
    auto s = mapfile_summary(parse_ddrescue_mapfile_text(MAPFILE));
    CHECK(s.finished_bytes == 0x1000 + 0xE00 + 0xA00);
    CHECK(s.failed_bytes == 0x200 + 0x400 + 0x200);
    CHECK(s.untried_bytes == 0x1000);
    CHECK(s.n_failed_blocks == 3);
}

TEST_CASE("mapfile: MemberSource fails exactly where the mapfile is unfinished", "[core]") {
    /* a read that overlaps an unfinished range is a read_partial with a non-empty Gap list,
     * and the Gaps are exactly the unfinished bytes inside the read */
    TmpFile m("disk.map"), img("disk.raw");
    write_file(m.path, MAPFILE);
    auto pat = pattern16k();
    write_file(img.path, pat);
    MemberSource ms(img.path, 0, 0, m.path);
    CHECK(ms.size() == 0x4000);
    CHECK(ms.image_size() == 0x4000);
    CHECK(ms.bad_ranges().size() == 3);

    auto r = ms.read_partial(0, 0x1000); /* finished */
    CHECK(r.failures.empty());
    CHECK(r.data == std::vector<uint8_t>(pat.begin(), pat.begin() + 0x1000));

    auto s = ms.read_partial(0x0F00, 0x200); /* straddles into the '-' block */
    REQUIRE(s.failures.size() == 1);
    CHECK((s.failures[0].off == 0x1000 && s.failures[0].len == 0x100));
    CHECK(s.failures[0].reason == "mapfile: '-' bad-sector at member offset 4096");
    CHECK(std::equal(s.data.begin(), s.data.begin() + 0x100, pat.begin() + 0xF00));
    CHECK(std::all_of(s.data.begin() + 0x100, s.data.end(), [](uint8_t b) { return b == 0; }));

    auto t = ms.read_partial(0x1200, 0x0E00); /* finished block right after the bad one */
    CHECK(t.failures.empty());

    auto u = ms.read_partial(0x3000, 1); /* untried counts as unreadable */
    REQUIRE(u.failures.size() == 1);
    CHECK(u.failures[0].reason == "mapfile: '?' non-tried at member offset 12288");

    auto v = ms.read_partial(0x2600, 0x4000 - 0x2600); /* read to EOF */
    REQUIRE(v.failures.size() == 1);
    CHECK((v.failures[0].off == 0x3000 && v.failures[0].len == 0x1000));

    auto w = ms.read_partial(0x1F00, 0x800); /* '*' and '/' merged: one Gap, first status */
    REQUIRE(w.failures.size() == 1);
    CHECK((w.failures[0].off == 0x2000 && w.failures[0].len == 0x600));
    CHECK(w.failures[0].reason == "mapfile: '*' non-trimmed at member offset 8192");

    auto x = ms.read_partial(0x3F00, 0x200); /* past the image end */
    REQUIRE(x.failures.size() == 2);
    CHECK((x.failures[0].off == 0x3F00 && x.failures[0].len == 0x100));
    CHECK((x.failures[1].off == 0x4000 && x.failures[1].len == 0x100));
    CHECK(x.failures[1].reason == "read past end of member image");

    /* a window: base 0x1000, size 0x800; offsets are window offsets */
    MemberSource win(img.path, 0x1000, 0x800, m.path);
    auto y = win.read_partial(0, 0x900);
    REQUIRE(y.failures.size() == 2);
    CHECK((y.failures[0].off == 0 && y.failures[0].len == 0x200));
    CHECK((y.failures[1].off == 0x800 && y.failures[1].len == 0x100));
    CHECK(y.failures[1].reason == "read past end of source");
    CHECK(std::equal(y.data.begin() + 0x200, y.data.begin() + 0x800, pat.begin() + 0x1200));

    /* no mapfile: every byte readable */
    MemberSource plain(img.path, 0, 0, "-");
    CHECK(plain.read_partial(0x1000, 0x3000).failures.empty());
    /* a window that extends past the image end */
    MemberSource over(img.path, 0x3000, 0x2000, "-");
    auto z = over.read_partial(0x800, 0x1000);
    REQUIRE(z.failures.size() == 1);
    CHECK((z.failures[0].off == 0x1000 && z.failures[0].len == 0x800));
    CHECK(z.failures[0].reason == "read past end of member image");
}

TEST_CASE("mapfile: unknown status raises", "[core]") {
    TmpFile f("bad.map");
    write_file(f.path, "0 +\n0x0 0x10 X\n");
    CHECK_THROWS_AS(parse_ddrescue_mapfile(f.path), MapfileError);
    CHECK_THROWS_AS(parse_mapfile(f.path), MapfileError);
    CHECK_THROWS_AS(MemberSource(f.path, 0, 0, f.path), MapfileError);
}

TEST_CASE("mapfile: parse corner cases", "[core]") {
    /* comment anywhere on the line; <3 fields skipped; the FIRST non-comment line is the
     * status line whatever it holds; CRLF, form feed and \x1c are line breaks */
    auto b = parse_ddrescue_mapfile_text("  # lead\n0x10 0x20 - 1\n10 20 -#c\n30 40\n50 60 / extra\r\n"
                                         "70 1 *\f80 1 ?\x1c" "90 1 +");
    REQUIRE(b.size() == 5);
    CHECK((b[0].pos == 10 && b[0].size == 20 && b[0].status == '-'));
    CHECK((b[1].pos == 50 && b[1].size == 60 && b[1].status == '/'));
    CHECK((b[2].pos == 70 && b[2].status == '*'));
    CHECK((b[3].pos == 80 && b[3].status == '?'));
    CHECK((b[4].pos == 90 && b[4].status == '+'));
    /* '#' glued to a number cuts it: "0x10#x 0x20 -" leaves one field -> skipped */
    CHECK(parse_ddrescue_mapfile_text("s\n0x10#x 0x20 -\n").empty());
    /* a status that is more than one character is unknown */
    CHECK_THROWS_AS(parse_ddrescue_mapfile_text("s\n0 1 +-\n"), MapfileError);
    /* the status line itself is never parsed: garbage there is fine */
    CHECK(parse_ddrescue_mapfile_text("zz yy XX\n0 1 -\n").size() == 1);
    /* empty / comment-only */
    CHECK(parse_ddrescue_mapfile_text("").empty());
    CHECK(parse_ddrescue_mapfile_text("# only\n\n").empty());
    /* adjacent ranges merge across statuses; '+' between keeps them apart */
    auto r = parse_mapfile_text("s\n0 10 -\n10 10 ?\n20 1 +\n21 4 /\n");
    CHECK(spans(r) == std::vector<Span>({{0, 20}, {21, 25}}));
    /* unsorted input and overlap */
    auto o = parse_mapfile_text("s\n100 10 -\n0 10 -\n5 10 *\n");
    CHECK(spans(o) == std::vector<Span>({{0, 15}, {100, 110}}));
    CHECK_THROWS_AS(parse_ddrescue_mapfile_text("s\n\xff 1 -\n"), MapfileError);
}

TEST_CASE("mapfile: number syntax with base auto-detection", "[core]") {
    CHECK(python_int0("0") == 0);
    CHECK(python_int0("00") == 0);
    CHECK(python_int0("0_0") == 0);
    CHECK(python_int0("123") == 123);
    CHECK(python_int0("1_000") == 1000);
    CHECK(python_int0("+7") == 7);
    CHECK(python_int0("-0") == 0);
    CHECK(python_int0("0x1F") == 31);
    CHECK(python_int0("0X1f") == 31);
    CHECK(python_int0("0x_1f") == 31);
    CHECK(python_int0("0x1_f") == 31);
    CHECK(python_int0("0o17") == 15);
    CHECK(python_int0("0O17") == 15);
    CHECK(python_int0("0b101") == 5);
    CHECK(python_int0("0xFFFFFFFFFFFFFFFF") == UINT64_MAX);
    for (const char *badlit : {"010", "08", "0_1", "", "_1", "1_", "1__0", "0x", "0x_", "0x__1", "0b2", "0o8", "1a",
                               "0x1g", "1.0", "1e3", "0_x1", "+", "-", "++1", "0xx1"})
        CHECK_THROWS_AS(python_int0(badlit), MapfileError);
    CHECK_THROWS_AS(python_int0("-1"), MapfileError);                 /* negative: rejected */
    CHECK_THROWS_AS(python_int0("0x10000000000000000"), MapfileError); /* >= 2^64 */
    CHECK_THROWS_AS(parse_ddrescue_mapfile_text("s\n010 1 -\n"), MapfileError);
}

TEST_CASE("mapfile status names", "[core]") {
    CHECK(std::string(mapfile_status_name('?')) == "non-tried");
    CHECK(std::string(mapfile_status_name('*')) == "non-trimmed");
    CHECK(std::string(mapfile_status_name('/')) == "non-scraped");
    CHECK(std::string(mapfile_status_name('-')) == "bad-sector");
    CHECK(std::string(mapfile_status_name('+')) == "finished");
}

TEST_CASE("open_members pairs images with mapfiles", "[core]") {
    TmpFile img("m.raw");
    write_file(img.path, std::vector<uint8_t>(4096, 7));
    auto ms = open_members({img.path, img.path}, {"-", ""});
    REQUIRE(ms.size() == 2);
    CHECK(ms[0]->size() == 4096);
    CHECK(ms[1]->bad_ranges().empty());
    CHECK_THROWS(open_members({img.path}, {}));
    CHECK_THROWS(MemberSource(tmp_path("does-not-exist")));
}

TEST_CASE("gpt_largest_partition", "[core]") {
    TmpFile img("gpt.raw");
    std::vector<uint8_t> d(64 * 1024, 0);
    auto put64 = [&](size_t o, uint64_t v) {
        for (int i = 0; i < 8; ++i)
            d[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    auto put32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i)
            d[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    std::memcpy(&d[512], "EFI PART", 8);
    put64(512 + 72, 2);  /* entries at LBA 2 */
    put32(512 + 80, 4);  /* 4 entries */
    put32(512 + 84, 128);
    auto entry = [&](int i, uint64_t first, uint64_t last) {
        size_t o = 1024 + i * 128;
        d[o] = 0xAF; /* non-zero type GUID */
        put64(o + 32, first);
        put64(o + 40, last);
    };
    entry(0, 34, 99);   /* 66 sectors */
    entry(2, 100, 119); /* 20 */
    entry(3, 2048, 2048 + 65); /* 66: equal size does not replace */
    write_file(img.path, d);
    auto p = gpt_largest_partition(img.path);
    CHECK(p.first == 34 * 512);
    CHECK(p.second == 66 * 512);

    TmpFile none("nogpt.raw");
    write_file(none.path, std::vector<uint8_t>(4096, 0));
    CHECK_THROWS_WITH(gpt_largest_partition(none.path), Catch::Contains("no GPT header at LBA1"));
    d[1024] = 0;
    d[1024 + 2 * 128] = 0;
    d[1024 + 3 * 128] = 0;
    write_file(img.path, d);
    CHECK_THROWS_WITH(gpt_largest_partition(img.path), Catch::Contains("no GPT partitions"));
}

/* ---------------- GF(2^8) ---------------- */

TEST_CASE("GF(2^8) 0x11d tables", "[core]") {
    CHECK(gf::exp(0) == 1);
    CHECK(gf::exp(1) == 2);
    CHECK(gf::exp(8) == 0x1d);
    CHECK(gf::exp(255) == 1);
    CHECK(gf::exp(510) == gf::exp(0));
    CHECK(gf::mul(0x80, 2) == 0x1d);
    CHECK(gf::mul(0, 77) == 0);
    CHECK(gf::mul(1, 77) == 77);
    CHECK(gf::log(1) == 0);
    CHECK(gf::log(2) == 1);
    CHECK(gf::log(0) == 0);
    /* ZFS vdev_raidz_pow2 / vdev_raidz_log2 spot values */
    CHECK(gf::exp(254) == 142);
    CHECK(gf::log(3) == 25);
    CHECK(gf::log(255) == 175);
    for (int a = 1; a < 256; ++a) {
        uint8_t x = static_cast<uint8_t>(a);
        REQUIRE(gf::mul(x, gf::inv(x)) == 1);
        REQUIRE(gf::exp(gf::log(x)) == x);
        REQUIRE(gf::div(gf::mul(x, 0x53), 0x53) == x);
    }
    CHECK(gf::pow_g(-1) == gf::inv(2));
    CHECK(gf::pow_g(256) == 2);
    CHECK(gf::pow_g(-255) == 1);
    CHECK_THROWS(gf::inv(0));
    CHECK_THROWS(gf::div(1, 0));
    CHECK(gf::div(0, 5) == 0);
}

TEST_CASE("GF(2^8) buffer ops", "[core]") {
    std::vector<uint8_t> src{1, 2, 3, 0x80, 0, 255, 9, 10, 11, 12};
    std::vector<uint8_t> dst(src.size(), 0);
    gf::mul_buf(dst.data(), src.data(), src.size(), 2);
    for (size_t i = 0; i < src.size(); ++i)
        CHECK(dst[i] == gf::mul(src[i], 2));
    std::vector<uint8_t> acc(src.size(), 0x5A);
    gf::mul_acc(acc.data(), src.data(), src.size(), 7);
    for (size_t i = 0; i < src.size(); ++i)
        CHECK(acc[i] == (0x5A ^ gf::mul(src[i], 7)));
    std::vector<uint8_t> x(src.size(), 0xFF);
    gf::xor_acc(x.data(), src.data(), src.size());
    for (size_t i = 0; i < src.size(); ++i)
        CHECK(x[i] == (0xFF ^ src[i]));
    gf::mul_buf(dst.data(), src.data(), src.size(), 0);
    CHECK(std::all_of(dst.begin(), dst.end(), [](uint8_t b) { return b == 0; }));
}

TEST_CASE("GF(2^8) matrix inverse", "[core]") {
    /* the RAID-Z Vandermonde rows: (2^(p*x)) for powers p in {0,1,2}, abscissas x in {1,3,4} */
    const size_t n = 3;
    std::vector<uint8_t> m(n * n);
    int xs[3] = {1, 3, 4};
    for (size_t p = 0; p < n; ++p)
        for (size_t j = 0; j < n; ++j)
            m[p * n + j] = gf::pow_g(static_cast<int>(p) * xs[j]);
    auto inv = m;
    REQUIRE(gf::invert(inv, n));
    for (size_t i = 0; i < n; ++i)
        for (size_t j = 0; j < n; ++j) {
            uint8_t s = 0;
            for (size_t k = 0; k < n; ++k)
                s ^= gf::mul(m[i * n + k], inv[k * n + j]);
            CHECK(s == (i == j ? 1 : 0));
        }
    std::vector<uint8_t> sing{1, 2, 1, 2};
    CHECK_FALSE(gf::invert(sing, 2));
    std::vector<uint8_t> one{7};
    REQUIRE(gf::invert(one, 1));
    CHECK(one[0] == gf::inv(7));
}

/* ---------------- JSON ---------------- */

TEST_CASE("Json dump is Python json.dumps", "[core]") {
    Json o = Json::object();
    o["failures"] = Json::array();
    Json f = Json::array();
    f.push_back(0);
    f.push_back(4096);
    f.push_back("mapfile: '-' bad\"x\\y\n\x01");
    o["failures"].push_back(f);
    o["n"] = 3;
    o["read_window"] = Json();
    o["ok"] = true;
    o["e"] = "\xc3\xa9\xf0\x9f\x98\x80";
    o["big"] = static_cast<uint64_t>(1) << 40;
    o["neg"] = -5;
    CHECK(o.dump() == "{\"failures\": [[0, 4096, \"mapfile: '-' bad\\\"x\\\\y\\n\\u0001\"]], \"n\": 3, "
                      "\"read_window\": null, \"ok\": true, \"e\": \"\\u00e9\\ud83d\\ude00\", "
                      "\"big\": 1099511627776, \"neg\": -5}");
    CHECK(Json::object().dump() == "{}");
    CHECK(Json::array().dump() == "[]");
    /* float repr */
    CHECK(Json(0.1).dump() == "0.1");
    CHECK(Json(1.0).dump() == "1.0");
    CHECK(Json(-2.5).dump() == "-2.5");
    CHECK(Json(1e16).dump() == "1e+16");
    CHECK(Json(1e15).dump() == "1000000000000000.0");
    CHECK(Json(1e-5).dump() == "1e-05");
    CHECK(Json(0.0001).dump() == "0.0001");
    CHECK(Json(1.5e300).dump() == "1.5e+300");
    CHECK(Json(123456789012345680.0).dump() == "1.2345678901234568e+17");
    CHECK(Json(0.0).dump() == "0.0");
    CHECK(Json("\x7f").dump() == "\"\\u007f\"");
    CHECK(Json(1.0 / 3).dump() == "0.3333333333333333");
}

TEST_CASE("Json parse", "[core]") {
    auto j = Json::parse(" {\"a\": [1, -2, 3.5, true, false, null, \"x\\u00e9\\ud83d\\ude00\\n\"], \"b\": {\"c\": "
                         "9007199254740993}, \"a2\": 1e3, \"dup\": 1, \"dup\": 2} ");
    CHECK(j.at("a")[0].as_int() == 1);
    CHECK(j.at("a")[1].as_int() == -2);
    CHECK(j.at("a")[2].as_double() == 3.5);
    CHECK(j.at("a")[3].as_bool());
    CHECK(j.at("a")[5].is_null());
    CHECK(j.at("a")[6].as_string() == "x\xc3\xa9\xf0\x9f\x98\x80\n");
    CHECK(j.at("b").at("c").as_uint() == 9007199254740993ULL); /* exact, no double round trip */
    CHECK(j.at("a2").type() == Json::Type::Double);
    CHECK(j.at("dup").as_int() == 2);
    CHECK(j.members().size() == 4);
    CHECK(j.has("b"));
    CHECK_FALSE(j.has("zz"));
    CHECK_THROWS(j.at("zz"));
    CHECK_THROWS(j.at("a").as_int());
    CHECK_THROWS(Json(-1).as_uint());
    CHECK_THROWS(Json::parse("[1,]"));
    CHECK_THROWS(Json::parse("{\"a\" 1}"));
    CHECK_THROWS(Json::parse("01"));
    CHECK_THROWS(Json::parse("[1] x"));
    CHECK(std::isnan(Json::parse("NaN").as_double()));
    CHECK(Json::parse("-Infinity").as_double() < 0);
    /* round trip */
    std::string text = "{\"x\": [1, 2.25, \"s\"], \"y\": null}";
    CHECK(Json::parse(text).dump() == text);
    TmpFile f("j.json");
    write_file(f.path, text);
    CHECK(Json::parse_file(f.path).dump() == text);
}

/* ---------------- fsread: source_as_img + read_file_runs on a real ext4 ---------------- */

#include "tsk/raid/backend.hpp"
#include "tsk/raid/fsread.hpp"

namespace {

std::string tool(const char *name) {
    for (const char *dir : {"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"}) {
        std::string p = std::string(dir) + name;
        if (::access(p.c_str(), X_OK) == 0)
            return p;
    }
    return "";
}

std::string run_cmd(const std::string &cmd) {
    std::string out;
    FILE *p = ::popen(cmd.c_str(), "r");
    if (!p)
        return out;
    char buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, p)) > 0)
        out.append(buf, n);
    ::pclose(p);
    return out;
}

std::vector<uint8_t> read_all(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

/* an ext4 image (32 MiB, 4 KiB blocks) holding /target.bin (4 MiB + 123 bytes of pattern) and
 * /holey.bin (1 MiB data, 1 MiB hole, 1 MiB data); built with mkfs.ext4 -F + debugfs -w on a
 * sparse file this test owns. Returns "" when the tools are missing. */
struct Ext4Fixture {
    std::string img, src, holey;
    std::vector<uint8_t> content, holey_content;
    bool ok = false;
    Ext4Fixture() : img(tmp_path("ext4.img")), src(tmp_path("target.src")), holey(tmp_path("holey.src")) {
        std::string mkfs = tool("mkfs.ext4"), debugfs = tool("debugfs");
        if (mkfs.empty() || debugfs.empty())
            return;
        content.resize(4 * 1024 * 1024 + 123);
        for (size_t i = 0; i < content.size(); ++i)
            content[i] = static_cast<uint8_t>((i * 2654435761u) >> 13);
        write_file(src, content);
        holey_content.assign(3 * 1024 * 1024, 0);
        for (size_t i = 0; i < holey_content.size(); ++i)
            if (i < 1024 * 1024 || i >= 2 * 1024 * 1024)
                holey_content[i] = static_cast<uint8_t>(i % 251 + 1);
        {
            std::ofstream o(holey, std::ios::binary | std::ios::trunc);
            o.write(reinterpret_cast<const char *>(holey_content.data()), 1024 * 1024);
            o.seekp(2 * 1024 * 1024);
            o.write(reinterpret_cast<const char *>(holey_content.data()) + 2 * 1024 * 1024, 1024 * 1024);
        }
        std::string q = " >/dev/null 2>&1";
        if (std::system(("truncate -s 32M '" + img + "'" + q).c_str()) != 0)
            return;
        if (std::system((mkfs + " -F -q -b 4096 '" + img + "'" + q).c_str()) != 0)
            return;
        if (std::system((debugfs + " -w -R 'write " + src + " target.bin' '" + img + "'" + q).c_str()) != 0)
            return;
        if (std::system((debugfs + " -w -R 'write " + holey + " holey.bin' '" + img + "'" + q).c_str()) != 0)
            return;
        ok = true;
    }
    ~Ext4Fixture() {
        std::remove(img.c_str());
        std::remove(src.c_str());
        std::remove(holey.c_str());
    }
    /* debugfs imap: the block holding the inode of `path` */
    uint64_t inode_block(const std::string &path) const {
        std::string out = run_cmd(tool("debugfs") + " -R 'imap " + path + "' '" + img + "' 2>/dev/null");
        auto p = out.find("located at block ");
        if (p == std::string::npos)
            return 0;
        return std::strtoull(out.c_str() + p + 17, nullptr, 10);
    }
};

std::string mapfile_with_bad(uint64_t image_size, uint64_t bad_off, uint64_t bad_len) {
    char buf[512];
    snprintf(buf, sizeof buf,
             "# Mapfile. test\n0x%llx +   1\n0x%llx 0x%llx +\n0x%llx 0x%llx -\n0x%llx 0x%llx +\n",
             (unsigned long long)image_size, 0ULL, (unsigned long long)bad_off, (unsigned long long)bad_off,
             (unsigned long long)bad_len, (unsigned long long)(bad_off + bad_len),
             (unsigned long long)(image_size - bad_off - bad_len));
    return buf;
}

/* the target's first run with >= 3 blocks, via TSK directly */
bool first_run(const std::string &img, const char *path, uint64_t &file_blk, uint64_t &addr, uint64_t &len) {
    TSK_IMG_INFO *ii = tsk_img_open_utf8_sing(img.c_str(), TSK_IMG_TYPE_RAW, 0);
    if (!ii)
        return false;
    bool found = false;
    if (TSK_FS_INFO *fs = tsk_fs_open_img(ii, 0, TSK_FS_TYPE_EXT_DETECT)) {
        if (TSK_FS_FILE *f = tsk_fs_file_open(fs, nullptr, path)) {
            if (const TSK_FS_ATTR *a = tsk_fs_file_attr_get(f))
                for (auto *r = a->nrd.run; r && !found; r = r->next)
                    if (!(r->flags & (TSK_FS_ATTR_RUN_FLAG_SPARSE | TSK_FS_ATTR_RUN_FLAG_FILLER)) && r->len >= 3) {
                        file_blk = r->offset;
                        addr = r->addr;
                        len = r->len;
                        found = true;
                    }
            tsk_fs_file_close(f);
        }
        tsk_fs_close(fs);
    }
    tsk_img_close(ii);
    return found;
}

} // namespace

TEST_CASE("apply_window clips the read to the read window", "[core]") {
    FileResult r;
    CHECK(apply_window(r, 67108864, 0, "ext4 inode size parsed from the evidence") == 67108864);
    CHECK(r.length_source == "ext4 inode size parsed from the evidence");
    CHECK(r.evidence_file_size == 67108864);
    FileResult w;
    CHECK(apply_window(w, 67108864, 67108864, "ext4 inode size parsed from the evidence") == 67108864);
    CHECK(w.length_source == "min(read window 67108864, ext4 inode size parsed from the evidence = 67108864)");
    FileResult s;
    CHECK(apply_window(s, 1000, 4096, "x") == 1000);
    CHECK(s.length_source == "min(read window 4096, x = 1000)");
    FileResult t;
    CHECK(apply_window(t, 100000, 4096, "x") == 4096);
}

TEST_CASE("source_as_img: strict metadata reads, no cache over-read", "[core]") {
    std::vector<uint8_t> buf(256 * 1024);
    for (size_t i = 0; i < buf.size(); ++i)
        buf[i] = static_cast<uint8_t>(i * 31);
    TmpFile img("strict.raw"), map("strict.map");
    write_file(img.path, buf);
    write_file(map.path, mapfile_with_bad(buf.size(), 65536 + 512, 512));
    auto ms = std::make_shared<MemberSource>(img.path, 0, 0, map.path);
    Json mf = Json::array();
    TSK_IMG_INFO *ii = source_as_img(ms, &mf);
    REQUIRE(ii != nullptr);
    CHECK(ii->size == static_cast<TSK_OFF_T>(buf.size()));
    CHECK(ii->sector_size == 512);
    char out[4096];
    /* the sector right before the bad one, and an odd-length read ending at it: both succeed
     * (TSK's 64 KiB cache block and sector round-up would have touched the bad sector) */
    CHECK(tsk_img_read(ii, 65536, out, 512) == 512);
    CHECK(std::memcmp(out, buf.data() + 65536, 512) == 0);
    CHECK(tsk_img_read(ii, 65536 + 100, out, 412) == 412);
    CHECK(tsk_img_read(ii, 65536 + 1024, out, 1000) == 1000);
    CHECK(mf.size() == 0);
    /* a read touching it fails and is recorded as [pos, n, first reason] */
    CHECK(tsk_img_read(ii, 65536, out, 4096) == -1);
    REQUIRE(mf.size() == 1);
    CHECK(std::as_const(mf)[0][0].as_uint() == uint64_t{65536});
    CHECK(std::as_const(mf)[0][1].as_uint() == uint64_t{4096});
    CHECK(std::as_const(mf)[0][2].as_string() == "mapfile: '-' bad-sector at member offset 66048");
    CHECK(std::string(tsk_error_get()).find("unrecoverable") != std::string::npos);
    /* clipped at the image end */
    CHECK(tsk_img_read(ii, buf.size() - 100, out, 4096) == 100);
    tsk_img_close(ii);
}

TEST_CASE("read_file_runs on ext4: data, window, a bad data block, a bad inode-table block", "[core]") {
    Ext4Fixture fx;
    if (!fx.ok) {
        WARN("mkfs.ext4/debugfs not available: ext4 read_file_runs case not run");
        return;
    }
    const std::vector<uint8_t> image = read_all(fx.img);
    REQUIRE(image.size() == 32u * 1024 * 1024);

    SECTION("clean: every byte, no gaps") {
        FileResult r;
        read_file_runs(std::make_shared<BufferSource>(image), "/target.bin", 0, r);
        CHECK(r.pr.data == fx.content);
        CHECK(r.pr.failures.empty());
        CHECK(r.metadata_failures.size() == 0);
        CHECK(r.evidence_file_size == fx.content.size());
        CHECK(r.length_source == "ext4 inode size parsed from the evidence");
    }
    SECTION("read window") {
        FileResult r;
        read_file_runs(std::make_shared<BufferSource>(image), "/target.bin", 1048576, r);
        CHECK(r.pr.data.size() == 1048576);
        CHECK(std::equal(r.pr.data.begin(), r.pr.data.end(), fx.content.begin()));
        CHECK(r.length_source ==
              "min(read window 1048576, ext4 inode size parsed from the evidence = 4194427)");
    }
    SECTION("a hole is zeros, not a gap") {
        FileResult r;
        read_file_runs(std::make_shared<BufferSource>(image), "/holey.bin", 0, r);
        CHECK(r.pr.data == fx.holey_content);
        CHECK(r.pr.failures.empty());
    }
    SECTION("a bad data block is exactly one file-offset gap") {
        uint64_t fblk = 0, addr = 0, len = 0;
        REQUIRE(first_run(fx.img, "/target.bin", fblk, addr, len));
        TmpFile map("data.map");
        uint64_t bad = (addr + 1) * 4096;
        write_file(map.path, mapfile_with_bad(image.size(), bad, 4096));
        FileResult r;
        read_file_runs(std::make_shared<MemberSource>(fx.img, 0, 0, map.path), "/target.bin", 0, r);
        REQUIRE(r.pr.failures.size() == 1);
        uint64_t foff = (fblk + 1) * 4096;
        CHECK(r.pr.failures[0].off == foff);
        CHECK(r.pr.failures[0].len == 4096);
        CHECK(r.pr.failures[0].reason == "mapfile: '-' bad-sector at member offset " + std::to_string(bad));
        CHECK(r.metadata_failures.size() == 0);
        std::vector<uint8_t> want = fx.content;
        std::fill(want.begin() + foff, want.begin() + foff + 4096, 0);
        CHECK(r.pr.data == want);
    }
    SECTION("a bad inode-table block: metadata_failures, the open fails cleanly") {
        uint64_t iblk = fx.inode_block("/target.bin");
        REQUIRE(iblk > 0);
        TmpFile map("itable.map");
        write_file(map.path, mapfile_with_bad(image.size(), iblk * 4096, 4096));
        FileResult r;
        CHECK_THROWS_AS(read_file_runs(std::make_shared<MemberSource>(fx.img, 0, 0, map.path), "/target.bin", 0, r),
                        std::runtime_error);
        REQUIRE(r.metadata_failures.size() >= 1);
        bool covers = false;
        for (const auto &f : r.metadata_failures.items()) {
            uint64_t o = f[0].as_uint(), n = f[1].as_uint();
            if (o < (iblk + 1) * 4096 && o + n > iblk * 4096)
                covers = true;
        }
        CHECK(covers);
        CHECK(r.pr.failures.empty());
    }
}

TEST_CASE("json: uint64 above INT64_MAX stays exact", "[core]") {
    using tsk_raid::Json;
    const uint64_t big = 18446744073709551557ULL; /* > 2^63, not representable as double */
    Json j = Json::parse("[18446744073709551557, 9223372036854775807, -9223372036854775808, 18446744073709551616]");
    REQUIRE(std::as_const(j)[0].type() == Json::Type::Int);
    REQUIRE(std::as_const(j)[0].as_uint() == big);
    REQUIRE_THROWS(std::as_const(j)[0].as_int());
    REQUIRE(j[1].as_int() == INT64_MAX);
    REQUIRE(j[2].as_int() == INT64_MIN);
    REQUIRE(j[3].type() == Json::Type::Double); /* 2^64: beyond uint64, as before */
    Json k(big);
    REQUIRE(k.dump() == "18446744073709551557");
    REQUIRE(Json::parse(k.dump()).as_uint() == big);
    REQUIRE(Json(static_cast<unsigned long long>(INT64_MAX)).as_int() == INT64_MAX);
}
