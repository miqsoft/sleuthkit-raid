/* lvm backend unit tests.
 *
 * Synthetic LVM2 PVs built in memory (label in sector 1, pv_header, one data area at 1 MiB, one
 * metadata area at 4096 holding the VG text), the metadata-text parser against reference results
 * from Python's re.sub / ast.literal_eval, and metadata-only chunk fixtures recorded from the corpus
 * (test/raid/data/lvm_c3_clean_realistic_disk{0,1,2}.chunks: exactly the byte ranges
 * the Dissect extension's LVM2 reader read from c3_lvm_raid5/clean_realistic, no file content).
 * Expected values are what the Dissect extension parsed from the same members (a cross-check
 * against our Dissect extension, not an independent reference): vg0, extent_size 8192,
 * lv0 = one raid5 segment, device_count 3, stripe_size 128, 768 extents; legs lv0_rimage_{0,1,2}
 * = 384 extents at extent 1 of pv{0,1,2}; pe_start / data area 1048576.
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/ddf_lvm_common.hpp"
#include "tsk/raid/lvm_parse.hpp"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>

using namespace tsk_raid;

namespace {

class LMemSrc : public Source {
  public:
    explicit LMemSrc(std::vector<uint8_t> b, std::string name = "mem") : m_b(std::move(b)), m_name(std::move(name)) {}
    uint64_t size() const override { return m_b.size(); }
    std::string describe() const override { return m_name; }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr;
        pr.data.assign(len, 0);
        for (size_t i = 0; i < len; ++i)
            if (off + i < m_b.size())
                pr.data[i] = m_b[off + i];
        for (auto &h : holes)
            if (off < h.first + h.second && h.first < off + len) {
                uint64_t a = std::max<uint64_t>(off, h.first), e = std::min<uint64_t>(off + len, h.first + h.second);
                pr.failures.push_back({a, e - a, "mapfile: - bad-sector"});
            }
        if (off + len > m_b.size()) {
            uint64_t a = std::max<uint64_t>(off, m_b.size());
            pr.failures.push_back({a, off + len - a, "read past end of member image"});
        }
        return pr;
    }
    std::vector<std::pair<uint64_t, uint64_t>> holes;
    std::vector<uint8_t> m_b;

  private:
    std::string m_name;
};

class LChunkSrc : public Source {
  public:
    explicit LChunkSrc(const std::string &path) : m_name(path) {
        std::ifstream f(path, std::ios::binary);
        if (!f)
            throw std::runtime_error("fixture missing: " + path);
        std::vector<uint8_t> all((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (all.size() < 16 || std::memcmp(all.data(), "S3CHUNK1", 8))
            throw std::runtime_error("bad fixture " + path);
        m_size = s3::le64(all.data() + 8);
        size_t p = 16;
        while (p + 12 <= all.size()) {
            uint64_t off = s3::le64(all.data() + p);
            uint32_t len = s3::le32(all.data() + p + 8);
            p += 12;
            m_chunks[off] = std::vector<uint8_t>(all.begin() + p, all.begin() + p + len);
            p += len;
        }
    }
    uint64_t size() const override { return m_size; }
    std::string describe() const override { return m_name; }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr;
        pr.data.assign(len, 0);
        std::vector<bool> have(len, false);
        auto lay = [&](uint64_t base, const std::vector<uint8_t> &v) {
            uint64_t a = std::max<uint64_t>(off, base), e = std::min<uint64_t>(off + len, base + v.size());
            for (uint64_t x = a; x < e; ++x) {
                pr.data[x - off] = v[x - base];
                have[x - off] = true;
            }
        };
        for (auto &kv : m_chunks)
            lay(kv.first, kv.second);
        for (auto &kv : overlay)
            lay(kv.first, kv.second);
        for (size_t i = 0; i < len;) {
            if (have[i]) {
                ++i;
                continue;
            }
            size_t j = i;
            while (j < len && !have[j])
                ++j;
            pr.failures.push_back({off + i, j - i, "not in fixture"});
            i = j;
        }
        return pr;
    }
    std::map<uint64_t, std::vector<uint8_t>> overlay;

  private:
    std::string m_name;
    uint64_t m_size = 0;
    std::map<uint64_t, std::vector<uint8_t>> m_chunks;
};

std::string ldata_dir() {
    if (const char *e = std::getenv("TSK_RAID_TEST_DATA"))
        return e;
    for (const char *c : {"test/raid/data", "../test/raid/data", "../../test/raid/data", "data"}) {
        std::ifstream f(std::string(c) + "/lvm_c3_clean_realistic_disk0.chunks");
        if (f)
            return c;
    }
    return "test/raid/data";
}

void l32(std::vector<uint8_t> &b, size_t o, uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b[o + i] = (v >> (8 * i)) & 0xFF;
}
void l64(std::vector<uint8_t> &b, size_t o, uint64_t v) {
    for (int i = 0; i < 8; ++i)
        b[o + i] = (v >> (8 * i)) & 0xFF;
}

constexpr uint64_t DATA_OFF = 1048576; /* pe_start 2048 sectors */
constexpr int64_t EXT_SECTORS = 8;     /* 4 KiB extents */
constexpr uint64_t EXT = EXT_SECTORS * 512;

/* A PV: label in sector `label_sector`, data area at 1 MiB, metadata text at 4096 + 512. */
std::vector<uint8_t> pv_image(const std::string &uuid32, const std::string &text, uint64_t n_ext,
                              int label_sector = 1) {
    std::vector<uint8_t> b(DATA_OFF + n_ext * EXT, 0);
    size_t L = size_t(label_sector) * 512;
    std::memcpy(b.data() + L, "LABELONE", 8);
    l64(b, L + 8, label_sector);
    l32(b, L + 20, 32);
    std::memcpy(b.data() + L + 24, "LVM2 001", 8);
    size_t p = L + 32;
    std::memcpy(b.data() + p, uuid32.data(), 32);
    l64(b, p + 32, b.size());
    p += 40;
    l64(b, p, DATA_OFF); /* data area {1 MiB, 0} */
    p += 32;             /* + terminator */
    l64(b, p, 4096);     /* metadata area {4096, 1044480} */
    l64(b, p + 8, 1044480);
    std::memcpy(b.data() + 4096 + 4, " LVM2 x[5A%r0N*>", 16);
    l32(b, 4096 + 20, 1);
    l64(b, 4096 + 24, 4096);
    l64(b, 4096 + 32, 1044480);
    l64(b, 4096 + 40, 512);              /* raw_locn.offset */
    l64(b, 4096 + 48, text.size() + 1);  /* raw_locn.size (incl. NUL) */
    l32(b, 4096 + 56, 0x1234);
    std::memcpy(b.data() + 4096 + 512, text.data(), text.size());
    return b;
}

std::string uuid_of(int i) { return "aaaaaaaabbbbccccddddeeeeeeee000" + std::to_string(i); }
std::string dashed(int i) { return "aaaaaa-aabb-bbcc-ccdd-ddee-eeee-ee000" + std::to_string(i); }

/* a VG text: n PVs, LV "lv" with one segment of `type` over n legs of `leg_ext` extents each at
 * extent 1 of pv<i> (rmeta at extent 0), extra segment fields appended */
std::string vg_text(int n, const std::string &type, int64_t lv_ext, int64_t leg_ext, const std::string &extra,
                    bool with_rmeta = true) {
    std::string t = "# Generated by test\n\nvg0 {\nid = \"VGID\"\nseqno = 3\nformat = \"lvm2\" # the format\n"
                    "status = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\nflags = []\nextent_size = " +
                    std::to_string(EXT_SECTORS) + "\nmax_lv = 0\nmax_pv = 0\nmetadata_copies = 0\n\nphysical_volumes {\n";
    for (int i = 0; i < n; ++i)
        t += "\npv" + std::to_string(i) + " {\nid = \"" + dashed(i) + "\"\ndevice = \"/dev/vd" + char('c' + i) +
             "\"\n\nstatus = [\"ALLOCATABLE\"]\nflags = []\ndev_size = 4194304\npe_start = 2048\npe_count = 511\n}\n";
    t += "}\n\nlogical_volumes {\n\nlv {\nid = \"LVID\"\nstatus = [\"READ\", \"WRITE\", \"VISIBLE\"]\nflags = []\n"
         "segment_count = 1\n\nsegment1 {\nstart_extent = 0\nextent_count = " +
         std::to_string(lv_ext) + "\n\ntype = \"" + type + "\"\n" + extra + "\nraids = [\n";
    for (int i = 0; i < n; ++i) {
        if (with_rmeta)
            t += "\"lv_rmeta_" + std::to_string(i) + "\", ";
        t += "\"lv_rimage_" + std::to_string(i) + "\"" + (i + 1 < n ? ",\n" : "\n");
    }
    t += "]\n}\n}\n";
    for (int i = 0; i < n; ++i) {
        t += "\nlv_rimage_" + std::to_string(i) + " {\nid = \"IMG" + std::to_string(i) +
             "\"\nstatus = [\"READ\", \"WRITE\"]\nflags = []\nsegment_count = 1\n\nsegment1 {\nstart_extent = 0\n"
             "extent_count = " + std::to_string(leg_ext) + "\n\ntype = \"striped\"\nstripe_count = 1\n\nstripes = [\n\"pv" +
             std::to_string(i) + "\", 1\n]\n}\n}\n";
        if (with_rmeta)
            t += "\nlv_rmeta_" + std::to_string(i) + " {\nid = \"META" + std::to_string(i) +
                 "\"\nstatus = [\"READ\", \"WRITE\"]\nflags = []\nsegment_count = 1\n\nsegment1 {\nstart_extent = 0\n"
                 "extent_count = 1\n\ntype = \"striped\"\nstripe_count = 1\n\nstripes = [\n\"pv" + std::to_string(i) +
                 "\", 0\n]\n}\n}\n";
    }
    t += "}\n\n}\n# Generated by LVM2\n\ncontents = \"Text Format Volume Group\"\nversion = 1\n\n"
         "description = \"test\"\n\ncreation_host = \"h\"\t# Linux h\ncreation_time = 1577836801\t# Wed Jan  1\n";
    return t;
}

std::vector<SourcePtr> pvs(int n, const std::string &text, uint64_t n_ext, std::vector<int> which = {}) {
    if (which.empty())
        for (int i = 0; i < n; ++i)
            which.push_back(i);
    std::vector<SourcePtr> v;
    for (int i : which) {
        auto img = pv_image(uuid_of(i), text, n_ext);
        /* mark each leg's first data byte: pv i, extent 1 */
        img[DATA_OFF + EXT] = uint8_t(0xA0 + i);
        v.push_back(std::make_shared<LMemSrc>(img, "pv" + std::to_string(i)));
    }
    return v;
}

} // namespace

TEST_CASE("lvm: comment strip matches Python re.sub(r'(#[^\"]+?)$', '', s, flags=re.M)", "[lvm]") {
    /* expected values printed by CPython 3 on the same inputs */
    CHECK(lvm::strip_comments("a = 1 # c\nb = 2") == "a = 1 \nb = 2");
    CHECK(lvm::strip_comments("x = \"a # b\" # tail") == "x = \"a # b\" ");
    CHECK(lvm::strip_comments("#\nfoo = 1\nbar = 2") == "\nbar = 2"); /* [^"] crosses the newline */
    CHECK(lvm::strip_comments("# one \"q\"\nk = 1") == "# one \"q\"\nk = 1");
    CHECK(lvm::strip_comments("k = 1#") == "k = 1#");
    CHECK(lvm::strip_comments("s = \"#\"\n#c") == "s = \"#\"\n");
    CHECK(lvm::strip_comments("a = 1 # x \"y\" # z") == "a = 1 # x \"y\" ");
}

TEST_CASE("lvm: literal_eval of LVM values", "[lvm]") {
    auto v = lvm::literal_eval("\"a\\\"b\\\\c\"");
    CHECK((v.kind == lvm::Value::Kind::Str && v.s == "a\"b\\c"));
    v = lvm::literal_eval("[\"x\", 1, ]");
    REQUIRE(v.kind == lvm::Value::Kind::List);
    REQUIRE(v.list.size() == 2);
    CHECK(v.list[0].s == "x");
    CHECK(v.list[1].i == 1);
    CHECK(lvm::literal_eval("-5").i == -5);
    CHECK(lvm::literal_eval("[]").list.empty());
    CHECK(lvm::literal_eval(" 1577836800 ").i == 1577836800);
    CHECK_THROWS_AS(lvm::literal_eval("foo"), lvm::MetadataSyntaxError);
    CHECK_THROWS_AS(lvm::literal_eval("[1, 2"), lvm::MetadataSyntaxError);
}

TEST_CASE("lvm: parse_metadata sections, multi-line lists, comments", "[lvm]") {
    std::string t = "# hdr\nvg {\nid = \"X\"  # trailing\nl = [\n\"a\", 1,\n\"b\", 2\n]\nsub {\nk = 3\n}\n}\nversion = 1\n";
    lvm::Value root = lvm::parse_metadata(t);
    const lvm::Value *vg = root.get("vg");
    REQUIRE(vg);
    CHECK(vg->get("id")->s == "X");
    const lvm::Value *l = vg->get("l");
    REQUIRE(l);
    REQUIRE(l->list.size() == 4);
    CHECK(l->list[2].s == "b");
    CHECK(vg->get("sub")->get("k")->i == 3);
    CHECK(root.get("version")->i == 1);
    CHECK(root.get("_raw")->s == t);
    CHECK_THROWS_AS(lvm::parse_metadata("}\n"), lvm::MetadataSyntaxError);
    CHECK_THROWS_AS(lvm::parse_metadata("novalue\n"), lvm::MetadataSyntaxError);
}

TEST_CASE("lvm: synthetic raid5 VG -> VirtualDisk over rimage legs", "[lvm]") {
    std::string text = vg_text(3, "raid5", 32, 16, "device_count = 3\nregion_size = 4096\nstripe_size = 16\n");
    auto v = pvs(3, text, 40);
    lvm::Lvm2 l = lvm::open_lvm2(v, {"d0", "d1", "d2"});
    CHECK(l.contents == "Text Format Volume Group");
    CHECK(l.version == 1);
    CHECK(l.vg.name == "vg0");
    CHECK(l.vg.extent_size == EXT_SECTORS);
    REQUIRE(l.devices.size() == 3);
    CHECK(l.devices[0]->id == uuid_of(0));
    CHECK(l.devices[0]->label_offset == 512);
    CHECK(l.devices[0]->data_areas.at(0).offset == DATA_OFF);
    REQUIRE(l.vg.pvs.size() == 3);
    CHECK(l.vg.pvs[1].dev == l.devices[1]);
    const lvm::LogicalVolume *lv = l.vg.lv("lv");
    REQUIRE(lv);
    REQUIRE(lv->segments.size() == 1);
    lvm::RaidOpen ro = lvm::raid_segment_vd(l.vg, *lv, lv->segments[0]);
    const VirtualDisk &vd = ro.vd;
    CHECK(vd.name == "segment1");
    CHECK(vd.uuid == "LVID");
    CHECK(vd.level == Level::RAID5);
    CHECK(vd.layout == int(Layout::LEFT_SYMMETRIC));
    CHECK(vd.stripe_size == 16 * 512);
    CHECK(vd.num_disks == 3);
    CHECK(vd.size == 32 * EXT);
    CHECK(ro.missing_legs.empty());
    REQUIRE(vd.disk_map.size() == 3);
    for (int i = 0; i < 3; ++i) {
        const DiskSlot &s = vd.disk_map.at(i);
        CHECK(s.offset == 0);
        CHECK(s.size == 16 * EXT);
        CHECK(s.name == "lv_rimage_" + std::to_string(i));
        PartialRead pr = s.dev->read_partial(0, 2);
        CHECK(pr.failures.empty());
        CHECK(pr.data[0] == uint8_t(0xA0 + i)); /* leg byte 0 = pv i data area + 1 extent */
    }
}

TEST_CASE("lvm: a leg whose PV is not among the images is a missing member", "[lvm]") {
    std::string text = vg_text(3, "raid5", 32, 16, "device_count = 3\nregion_size = 4096\nstripe_size = 16\n");
    auto v = pvs(3, text, 40, {0, 2});
    lvm::Lvm2 l = lvm::open_lvm2(v, {"d0", "d2"});
    const lvm::LogicalVolume *lv = l.vg.lv("lv");
    lvm::RaidOpen ro = lvm::raid_segment_vd(l.vg, *lv, lv->segments[0]);
    REQUIRE(ro.missing_legs.size() == 1);
    CHECK(ro.missing_legs[0].first == 1);
    CHECK(ro.missing_legs[0].second ==
          "Physical volume not found: pv1 (id=aaaaaa-aabb-bbcc-ccdd-ddee-eeee-ee0001, device=/dev/vdd)");
    CHECK(ro.vd.disk_map.size() == 2);
    CHECK(ro.vd.disk_map.count(1) == 0);
    Json st = s3::vd_state(ro.vd, "flat");
    REQUIRE(st.at("present_roles").size() == 2);
    CHECK(st.at("present_roles")[1].as_int() == 2);
    CHECK(st.at("missing_roles")[0].as_int() == 1);
}

TEST_CASE("lvm: raid type map (dm-raid layouts) and refusals", "[lvm]") {
    struct Case {
        const char *type;
        Level level;
        int layout;
    } cases[] = {
        {"raid5", Level::RAID5, int(Layout::LEFT_SYMMETRIC)},
        {"raid5_ls", Level::RAID5, int(Layout::LEFT_SYMMETRIC)},
        {"raid5_la", Level::RAID5, int(Layout::LEFT_ASYMMETRIC)},
        {"raid5_ra", Level::RAID5, int(Layout::RIGHT_ASYMMETRIC)},
        {"raid5_rs", Level::RAID5, int(Layout::RIGHT_SYMMETRIC)},
        {"raid5_n", Level::RAID5, int(Layout::PARITY_N)},
        {"raid4", Level::RAID5, int(Layout::PARITY_0)},
        {"raid6_zr", Level::RAID6, int(Layout::ROTATING_ZERO_RESTART)},
        {"raid6_nr", Level::RAID6, int(Layout::ROTATING_N_RESTART)},
        {"raid6_nc", Level::RAID6, int(Layout::ROTATING_N_CONTINUE)},
        {"raid6_ls_6", Level::RAID6, int(Layout::LEFT_SYMMETRIC_6)},
        {"raid6_n_6", Level::RAID6, int(Layout::PARITY_N_6)},
        {"raid0_meta", Level::RAID0, 0},
    };
    for (auto &c : cases) {
        int n = c.level == Level::RAID6 ? 4 : 3;
        std::string text = vg_text(n, c.type, 32, 16, "device_count = " + std::to_string(n) +
                                                          "\nregion_size = 4096\nstripe_size = 16\n");
        auto v = pvs(n, text, 40);
        lvm::Lvm2 l = lvm::open_lvm2(v, {});
        const lvm::LogicalVolume *lv = l.vg.lv("lv");
        lvm::RaidOpen ro = lvm::raid_segment_vd(l.vg, *lv, lv->segments[0]);
        INFO(c.type);
        CHECK(ro.vd.level == c.level);
        CHECK(ro.vd.layout == c.layout);
        CHECK(ro.vd.disk_map.size() == size_t(n));
    }
    for (const char *t : {"raid10", "raid6", "raid10_near", "raid"}) {
        std::string text = vg_text(4, t, 32, 16, "device_count = 4\nregion_size = 4096\nstripe_size = 16\ndata_copies = 2\n");
        auto v = pvs(4, text, 40);
        lvm::Lvm2 l = lvm::open_lvm2(v, {});
        const lvm::LogicalVolume *lv = l.vg.lv("lv");
        try {
            lvm::raid_segment_vd(l.vg, *lv, lv->segments[0]);
            FAIL("no refusal for " << t);
        } catch (const NotImplemented &e) {
            CHECK(std::string(e.what()) == std::string("LVM RAID type '") + t + "' is not supported");
        }
    }
}

TEST_CASE("lvm: raid1 without stripe_size, raid0 without rmeta, data_offset", "[lvm]") {
    {
        std::string text = vg_text(2, "raid1", 16, 16, "device_count = 2\nregion_size = 4096\n");
        auto v = pvs(2, text, 40);
        lvm::Lvm2 l = lvm::open_lvm2(v, {});
        lvm::RaidOpen ro = lvm::raid_segment_vd(l.vg, *l.vg.lv("lv"), l.vg.lv("lv")->segments[0]);
        CHECK(ro.vd.level == Level::RAID1);
        CHECK(ro.vd.stripe_size == 0);
        CHECK(ro.vd.disk_map.size() == 2);
    }
    {
        std::string text = vg_text(3, "raid0", 48, 16, "device_count = 3\nregion_size = 0\nstripe_size = 16\n", false);
        auto v = pvs(3, text, 40);
        lvm::Lvm2 l = lvm::open_lvm2(v, {});
        lvm::RaidOpen ro = lvm::raid_segment_vd(l.vg, *l.vg.lv("lv"), l.vg.lv("lv")->segments[0]);
        REQUIRE(ro.legs.size() == 3);
        CHECK(ro.legs[2].second == "lv_rimage_2");
        CHECK(ro.vd.disk_map.at(2).name == "lv_rimage_2");
    }
    {
        std::string text =
            vg_text(3, "raid5_n", 32, 16, "device_count = 3\nregion_size = 4096\nstripe_size = 16\ndata_offset = 8\n");
        auto v = pvs(3, text, 40);
        lvm::Lvm2 l = lvm::open_lvm2(v, {});
        lvm::RaidOpen ro = lvm::raid_segment_vd(l.vg, *l.vg.lv("lv"), l.vg.lv("lv")->segments[0]);
        CHECK(ro.vd.disk_map.at(0).offset == 8 * 512);
        CHECK(ro.vd.disk_map.at(0).size == 16 * EXT - 8 * 512);
    }
    {   /* a raid5 segment requires stripe_size */
        std::string text = vg_text(3, "raid5", 32, 16, "device_count = 3\nregion_size = 4096\n");
        auto v = pvs(3, text, 40);
        CHECK_THROWS_AS(lvm::open_lvm2(v, {}), lvm::MetadataSyntaxError);
    }
}

TEST_CASE("lvm: label scan, strict reads, VG count", "[lvm]") {
    std::string text = vg_text(3, "raid5", 32, 16, "device_count = 3\nregion_size = 4096\nstripe_size = 16\n");
    {
        auto img = pv_image(uuid_of(0), text, 40, 3); /* label in the 4th sector: still found */
        auto d = lvm::read_device(std::make_shared<LMemSrc>(img), "x");
        CHECK(d->label_offset == 3 * 512);
    }
    {
        std::vector<uint8_t> img(DATA_OFF, 0);
        try {
            lvm::read_device(std::make_shared<LMemSrc>(img), "x");
            FAIL("label found in an empty image");
        } catch (const lvm::Lvm2Error &e) {
            CHECK(std::string(e.what()) == "Can't find physical volume label header");
        }
    }
    {
        auto src = std::make_shared<LMemSrc>(pv_image(uuid_of(0), text, 40));
        src->holes.push_back({0, 512}); /* sector 0 unreadable: the label scan reads it first */
        CHECK_THROWS_AS(lvm::read_device(src, "x"), s3::MetadataReadError);
        src->holes = {{4096 + 512 + 100, 1}}; /* inside the VG text */
        CHECK_THROWS_AS(lvm::open_lvm2({src}, {"x"}), s3::MetadataReadError);
        src->holes = {{DATA_OFF + 100, 1}}; /* data, not metadata */
        CHECK_NOTHROW(lvm::open_lvm2({src}, {"x"}));
    }
    {
        std::string two = "a {\nid = \"1\"\n}\nb {\nid = \"2\"\n}\ncontents = \"x\"\nversion = 1\n";
        auto src = std::make_shared<LMemSrc>(pv_image(uuid_of(0), two, 4));
        try {
            lvm::open_lvm2({src}, {"x"});
            FAIL("two VGs accepted");
        } catch (const lvm::Lvm2Error &e) {
            CHECK(std::string(e.what()) == "Found multiple volume groups, expected only one: ['a', 'b']");
        }
    }
}

TEST_CASE("lvm: linear LV opens as PV extents (open_lv)", "[lvm]") {
    std::string t = "vg0 {\nid = \"V\"\nseqno = 1\nstatus = []\nflags = []\nextent_size = 8\nmax_lv = 0\nmax_pv = 0\n"
                    "physical_volumes {\npv0 {\nid = \"" + dashed(0) + "\"\nstatus = []\npe_start = 2048\npe_count = 30\n}\n}\n"
                    "logical_volumes {\nlin {\nid = \"L\"\nstatus = [\"VISIBLE\"]\nflags = []\nsegment_count = 2\n"
                    "segment1 {\nstart_extent = 0\nextent_count = 2\ntype = \"striped\"\nstripe_count = 1\nstripes = [\"pv0\", 5]\n}\n"
                    "segment2 {\nstart_extent = 2\nextent_count = 1\ntype = \"striped\"\nstripe_count = 1\nstripes = [\"pv0\", 1]\n}\n"
                    "}\n}\n}\ncontents = \"x\"\nversion = 1\n";
    auto img = pv_image(uuid_of(0), t, 10);
    img[DATA_OFF + 5 * EXT] = 0x55;
    img[DATA_OFF + 1 * EXT] = 0x11;
    lvm::Lvm2 l = lvm::open_lvm2({std::make_shared<LMemSrc>(img)}, {"x"});
    SourcePtr s = lvm::open_lv(l.vg, *l.vg.lv("lin"));
    CHECK(s->size() == 3 * EXT);
    PartialRead pr = s->read_partial(0, 1);
    CHECK(pr.data[0] == 0x55);
    pr = s->read_partial(2 * EXT, 1);
    CHECK(pr.data[0] == 0x11);
    CHECK(pr.failures.empty());
    pr = s->read_partial(3 * EXT - 1, 2); /* one byte past the LV */
    REQUIRE(pr.failures.size() == 1);
    CHECK(pr.failures[0].off == 3 * EXT);
}

TEST_CASE("lvm: corpus fixture c3_lvm_raid5/clean_realistic (matches the Dissect extension's parse)", "[lvm]") {
    std::string d = ldata_dir();
    std::vector<std::shared_ptr<LChunkSrc>> c;
    std::vector<SourcePtr> v;
    std::vector<std::string> names;
    for (int i = 0; i < 3; ++i) {
        names.push_back(d + "/lvm_c3_clean_realistic_disk" + std::to_string(i) + ".chunks");
        c.push_back(std::make_shared<LChunkSrc>(names.back()));
        c.back()->overlay[1048576 + 4194304] = {uint8_t(0xC0 + i)}; /* leg i byte 0 */
        v.push_back(c.back());
    }
    lvm::Lvm2 l = lvm::open_lvm2(v, names);
    CHECK(l.devices[0]->id == "aaaaaaaabbbbccccddddeeeeeeee0000");
    CHECK(l.devices[0]->size == 2147483648ull);
    CHECK(l.devices[0]->data_areas.at(0).offset == 1048576);
    CHECK(l.devices[0]->metadata_areas.at(0).raw_locns.at(0).offset == 5632);
    CHECK(l.devices[0]->metadata_areas.at(0).raw_locns.at(0).size == 3263);
    CHECK(l.vg.name == "vg0");
    CHECK(l.vg.id == "uP3Zci-Briu-uUJZ-jeiP-BfW7-3sTG-spt8Ky");
    CHECK(l.vg.extent_size == 8192);
    CHECK(l.description == "Write[2] from lvcreate --type raid5 -i 2 -L 3G -n lv0 vg0.");
    const lvm::LogicalVolume *lv = l.vg.lv("lv0");
    REQUIRE(lv);
    lvm::RaidOpen ro = lvm::raid_segment_vd(l.vg, *lv, lv->segments.at(0));
    const VirtualDisk &vd = ro.vd;
    CHECK(vd.name == "segment1");
    CHECK(vd.uuid == "JM5rEU-XYrD-U2Vv-dNGv-HYhk-Ef31-nQa14A");
    CHECK(vd.level == Level::RAID5);
    CHECK(vd.layout == 2);
    CHECK(vd.stripe_size == 65536);
    CHECK(vd.num_disks == 3);
    CHECK(vd.size == 3221225472ull);
    REQUIRE(vd.disk_map.size() == 3);
    for (int i = 0; i < 3; ++i) {
        CHECK(vd.disk_map.at(i).offset == 0);
        CHECK(vd.disk_map.at(i).size == 384ull * 4194304);
        PartialRead pr = vd.disk_map.at(i).dev->read_partial(0, 1);
        CHECK(pr.failures.empty());
        CHECK(pr.data[0] == uint8_t(0xC0 + i));
    }
    /* survivors {0, 2}: leg 1 missing, as the Dissect extension's volume reader also reports it */
    lvm::Lvm2 l2 = lvm::open_lvm2({v[0], v[2]}, {names[0], names[2]});
    lvm::RaidOpen ro2 = lvm::raid_segment_vd(l2.vg, *l2.vg.lv("lv0"), l2.vg.lv("lv0")->segments.at(0));
    REQUIRE(ro2.missing_legs.size() == 1);
    CHECK(ro2.missing_legs[0].second ==
          "Physical volume not found: pv1 (id=aaaaaa-aabb-bbcc-ccdd-ddee-eeee-ee0001, device=/dev/vdd)");
}

/* ------------------------------------------------------------------ end to end (needs the block-RAID streams) */

namespace {

std::string ltmp_dir() {
    if (const char *e = std::getenv("TSK_RAID_TEST_TMP"))
        return e;
    const char *e = std::getenv("RAID_TEST_TMPDIR");
    return e ? e : ".";
}

void lwrite_file(const std::string &p, const std::vector<uint8_t> &b) {
    std::ofstream o(p, std::ios::binary | std::ios::trunc);
    o.write((const char *)b.data(), (std::streamsize)b.size());
}

} // namespace

TEST_CASE("lvm: lvm_open_volume end to end (raid5 legs, missing PV, linear and striped LVs)", "[lvm]") {
    const int n = 3;
    const uint64_t chunk = 16 * 512, leg = 16 * EXT, rows = leg / chunk, logical = 32 * EXT;
    std::string text = vg_text(n, "raid5", 32, 16, "device_count = 3\nregion_size = 4096\nstripe_size = 16\n");
    std::vector<uint8_t> vol(logical);
    for (uint64_t i = 0; i < logical; ++i)
        vol[i] = uint8_t(i * 7 + i / 977);
    std::vector<std::vector<uint8_t>> img;
    for (int i = 0; i < n; ++i)
        img.push_back(pv_image(uuid_of(i), text, 40));
    auto at = [&](int d, uint64_t off) { return img[d].data() + DATA_OFF + EXT + off; }; /* leg d byte off */
    for (uint64_t ch = 0; ch < logical / chunk; ++ch) {
        uint64_t row = ch / (n - 1);
        int j = int(ch % (n - 1)), pd = (n - 1) - int(row % n), d = (pd + 1 + j) % n;
        std::memcpy(at(d, row * chunk), vol.data() + ch * chunk, chunk);
    }
    for (uint64_t row = 0; row < rows; ++row) {
        int pd = (n - 1) - int(row % n);
        for (uint64_t k = 0; k < chunk; ++k) {
            uint8_t x = 0;
            for (int d = 0; d < n; ++d)
                if (d != pd)
                    x ^= *at(d, row * chunk + k);
            *at(pd, row * chunk + k) = x;
        }
    }
    std::vector<std::string> paths;
    for (int i = 0; i < n; ++i) {
        paths.push_back(ltmp_dir() + "/s3_lvm_e2e_pv" + std::to_string(i) + ".img");
        lwrite_file(paths.back(), img[i]);
    }
    Request req;
    req.format = "lvm";
    req.volume_mode = true;
    req.images = paths;
    req.mapfiles.assign(n, "-");
    {
        VolumeHandle h = lvm_open_volume(req);
        REQUIRE(h.volume->size() == logical);
        PartialRead pr = h.volume->read_partial(0, logical);
        CHECK(pr.failures.empty());
        CHECK(pr.data == vol);
        CHECK(h.meta.at("stream_class").as_string() == "RAID456Stream");
        CHECK(h.meta.at("probe_log")[0].as_string() == "lvm: vg=vg0 visible LVs=['lv']");
        CHECK(h.meta.at("probe_log")[1].as_string() == "lvm: segment type=raid5 legs=3 missing_legs=[]");
    }
    {
        Request r2 = req;
        r2.images = {paths[1], paths[2]};
        r2.mapfiles = {"-", "-"};
        VolumeHandle h = lvm_open_volume(r2);
        PartialRead pr = h.volume->read_partial(0, logical);
        CHECK(pr.failures.empty());
        CHECK(pr.data == vol);
        uint64_t want = 0; /* leg 0's data chunks: every row whose parity is not on leg 0 */
        for (uint64_t row = 0; row < rows; ++row)
            want += (n - 1) - int(row % n) != 0 ? chunk : 0;
        CHECK(pr.recovered_bytes() == want);
        CHECK(h.meta.at("probe_log")[1].as_string() == "lvm: segment type=raid5 legs=3 missing_legs=[0]");
        CHECK(h.meta.at("layers")[0].at("missing_legs_detail").size() == 1);
    }
    for (auto &p : paths)
        std::remove(p.c_str());

    /* a 2-stripe striped LV (difference 2: dm-stripe chunk round-robin) and a linear LV */
    std::string t = "vg0 {\nid = \"V\"\nseqno = 1\nstatus = []\nflags = []\nextent_size = 8\nmax_lv = 0\nmax_pv = 0\n"
                    "physical_volumes {\npv0 {\nid = \"" + dashed(0) + "\"\nstatus = []\npe_start = 2048\npe_count = 30\n}\n"
                    "pv1 {\nid = \"" + dashed(1) + "\"\nstatus = []\npe_start = 2048\npe_count = 30\n}\n}\n"
                    "logical_volumes {\nst {\nid = \"S\"\nstatus = [\"VISIBLE\"]\nflags = []\nsegment_count = 1\n"
                    "segment1 {\nstart_extent = 0\nextent_count = 4\ntype = \"striped\"\nstripe_count = 2\nstripe_size = 2\n"
                    "stripes = [\n\"pv0\", 3,\n\"pv1\", 5\n]\n}\n}\n}\n}\ncontents = \"x\"\nversion = 1\n";
    std::vector<uint8_t> a = pv_image(uuid_of(0), t, 10), b = pv_image(uuid_of(1), t, 10);
    const uint64_t sc = 2 * 512; /* stripe chunk */
    for (uint64_t k = 0; k < 2 * EXT / sc; ++k) {
        a[DATA_OFF + 3 * EXT + k * sc] = uint8_t(2 * k);     /* logical chunk 2k   */
        b[DATA_OFF + 5 * EXT + k * sc] = uint8_t(2 * k + 1); /* logical chunk 2k+1 */
    }
    std::string pa = ltmp_dir() + "/s3_lvm_st_pv0.img", pb = ltmp_dir() + "/s3_lvm_st_pv1.img";
    lwrite_file(pa, a);
    lwrite_file(pb, b);
    Request rs;
    rs.format = "lvm";
    rs.volume_mode = true;
    rs.images = {pa, pb};
    rs.mapfiles = {"-", "-"};
    VolumeHandle h = lvm_open_volume(rs);
    REQUIRE(h.volume->size() == 4 * EXT);
    PartialRead pr = h.volume->read_partial(0, 4 * EXT);
    CHECK(pr.failures.empty());
    bool ok = true;
    for (uint64_t c = 0; c < 4 * EXT / sc; ++c)
        ok = ok && pr.data[c * sc] == uint8_t(c);
    CHECK(ok);
    std::remove(pa.c_str());
    std::remove(pb.c_str());
}

/* ---- SHR = md RAID5 -> LVM2 linear LV (corpus-gated, read-only) ------------------------------ */

#include "tsk/raid/mix_identity.hpp"

#include <sys/stat.h>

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

TEST_CASE("lvm: SHR stacks md under LVM in file mode; --format lvm falls back to it (corpus-gated)", "[lvm][shr]") {
    const std::string c = std::string(getenv("RAID_CORPUS") ? getenv("RAID_CORPUS") : "corpus") + "/c3_shr_replica/clean_realistic/";
    const std::string a = mapfiles_dir() + "/c3_shr_replica/clean_realistic/";
    struct stat st;
    if (::stat((c + "disk2.raw").c_str(), &st) != 0 || ::stat((a + "overlap_control/disk0.map").c_str(), &st) != 0) {
        WARN("c3_shr_replica corpus or bad-sector artifacts absent: skipped");
        return;
    }
    const char *sha = "0090ca1feb4e704cb2e8be1690888218fd64fe7896f00a110ccf3ee508722f0a";
    auto req = [&](const std::string &fmt, const std::string &pattern) {
        Request r;
        r.format = fmt;
        r.target_path = "/fixtures/realistic/bin/x86_64-linux-gnu-lto-dump-12";
        for (int i = 0; i < 3; i++) {
            r.images.push_back(c + "disk" + std::to_string(i) + ".raw");
            std::string m = pattern.empty() ? "-" : a + pattern + "/disk" + std::to_string(i) + ".map";
            struct stat ms;
            if (m != "-" && ::stat(m.c_str(), &ms) != 0) /* an undamaged member was not ddrescued */
                m = "-";
            r.mapfiles.push_back(m);
        }
        return r;
    };
    auto gap = [](const FileResult &r) {
        uint64_t n = 0;
        for (const auto &g : r.pr.failures)
            n += g.len;
        return n;
    };
    auto hex = [](const std::vector<uint8_t> &d) { return mix::sha256_hex(std::string(d.begin(), d.end())); };
    FileResult s = shr_read_file(req("shr", ""));
    CHECK(s.pr.failures.empty());
    CHECK(hex(s.pr.data) == sha);
    CHECK(s.stats.at("lvm_stacked_on").as_string() == "md");
    FileResult l = lvm_read_file(req("lvm", "")); /* no LVM label on the members: the md stack */
    CHECK(hex(l.pr.data) == sha);
    CHECK(l.stats.at("lv_offset_in_md").as_uint() == s.stats.at("lv_offset_in_md").as_uint());
    FileResult st1 = lvm_read_file(req("lvm", "staggered"));
    CHECK(st1.pr.failures.empty());
    CHECK(hex(st1.pr.data) == sha);
    FileResult oc = lvm_read_file(req("lvm", "overlap_control"));
    CHECK(gap(oc) == 81920); /* the committed ours_base row: truly_lost_bytes 81920, exact */
    /* an LVM2 set (c3_lvm_raid5) still opens as LVM, not as md */
    const std::string lv = std::string(getenv("RAID_CORPUS") ? getenv("RAID_CORPUS") : "corpus") + "/c3_lvm_raid5/clean_realistic/";
    if (::stat((lv + "disk2.raw").c_str(), &st) == 0) {
        Request r;
        r.format = "lvm";
        r.target_path = "/fixtures/realistic/bin/x86_64-linux-gnu-lto-dump-12";
        for (int i = 0; i < 3; i++) {
            r.images.push_back(lv + "disk" + std::to_string(i) + ".raw");
            r.mapfiles.push_back("-");
        }
        FileResult x = lvm_read_file(r);
        CHECK_FALSE(x.stats.has("lvm_stacked_on"));
        CHECK(x.stats.has("lvm_segment"));
    }
}

/* Metadata scan: an unreadable mda header is replaced by the area's verified newest VG text */
namespace {
constexpr uint64_t FX_TEXT = 4096 + 5632, FX_TEXT_SIZE = 3263, FX_NEXT = 13312;
/* member i of the fixture as an in-memory image (bytes outside the fixture: zeros, readable here). The
 * fixtures hold the VG text of disk0 only (only the first device's text was read); LVM2 writes the same text to
 * every PV (checked on the corpus members: equal offset, size and bytes), so disk0's text is copied in. */
std::shared_ptr<LMemSrc> lfixture_mem(int i) {
    LChunkSrc c(ldata_dir() + "/lvm_c3_clean_realistic_disk" + std::to_string(i) + ".chunks");
    PartialRead pr = c.read_partial(0, 2u << 20);
    if (i != 0) {
        LChunkSrc c0(ldata_dir() + "/lvm_c3_clean_realistic_disk0.chunks");
        PartialRead t = c0.read_partial(FX_TEXT, FX_TEXT_SIZE - 1);
        std::copy(t.data.begin(), t.data.end(), pr.data.begin() + FX_TEXT);
    }
    return std::make_shared<LMemSrc>(pr.data, "fx" + std::to_string(i));
}
lvm::Lvm2 lopen(const std::vector<std::shared_ptr<LMemSrc>> &m, mix::Info &info) {
    std::vector<SourcePtr> v(m.begin(), m.end());
    std::vector<std::string> names;
    for (size_t i = 0; i < m.size(); ++i)
        names.push_back("fx" + std::to_string(i));
    Request req;
    return lvm::open_lvm2_selected(v, names, req, info);
}
} // namespace

TEST_CASE("lvm: metadata scan: the scan finds the header-pointed text", "[lvm][metascan]") {
    auto m = lfixture_mem(0);
    mix::Info info;
    lvm::Lvm2 plain = lopen({m, lfixture_mem(1), lfixture_mem(2)}, info);
    CHECK(plain.scanned.empty());
    const std::string text = plain.devices[0]->read_metadata_text();
    auto sc = lvm::scan_metadata_area(*m, 4096, 1044480, plain.devices[0]->id);
    REQUIRE(sc.found);
    CHECK(sc.text == text);
    CHECK(sc.offset == 5632);
    CHECK(sc.size == FX_TEXT_SIZE);
    CHECK(sc.seqno == 3);
    CHECK(sc.copies == 1);
    CHECK(!lvm::scan_metadata_area(*m, 4096, 1044480, std::string(32, 'X')).found); /* names another PV */
}

TEST_CASE("lvm: metadata scan: unreadable mda header on every PV: the scanned texts agree and are used", "[lvm][metascan]") {
    std::vector<std::shared_ptr<LMemSrc>> m = {lfixture_mem(0), lfixture_mem(1), lfixture_mem(2)};
    mix::Info i0;
    lvm::Lvm2 plain = lopen(m, i0);
    for (auto &x : m)
        x->holes = {{4096, 512}};
    mix::Info info;
    lvm::Lvm2 l = lopen(m, info);
    REQUIRE(l.scanned.size() == 3);
    CHECK(l.scanned[0].second.at("check").as_string() == "agrees with every other scanned PV of the VG (2)");
    CHECK(l.scanned[0].second.at("seqno").as_int() == 3);
    CHECK(l.vg.id == plain.vg.id);
    CHECK(l.devices[1]->read_metadata_text() == plain.devices[1]->read_metadata_text());
    CHECK(info.metadata_unreadable.empty());
    for (int i = 0; i < 3; ++i) {
        CHECK(info.member(i).configuration_id == i0.member(i).configuration_id);
        CHECK(info.member(i).generation == i0.member(i).generation);
    }
    /* one PV only: it agrees with the header-read PVs */
    m[1]->holes.clear();
    m[2]->holes.clear();
    mix::Info i1;
    lvm::Lvm2 l1 = lopen(m, i1);
    REQUIRE(l1.scanned.size() == 1);
    CHECK(l1.scanned[0].first == 0);
    CHECK(l1.scanned[0].second.at("check").as_string() == "agrees with input 1 (header read)");
}

TEST_CASE("lvm: metadata scan: refusals: successor unreadable, newer text cut, disagreeing text", "[lvm][metascan]") {
    std::vector<std::shared_ptr<LMemSrc>> m = {lfixture_mem(0), lfixture_mem(1), lfixture_mem(2)};
    /* the sector where the next text would start is unreadable: a newer text could hide there */
    for (auto &x : m)
        x->holes = {{4096, 512}, {FX_NEXT, 512}};
    mix::Info info;
    CHECK_THROWS_AS(lopen(m, info), s3::MetadataReadError);
    /* a newer copy (seqno 4) written where the next text starts */
    std::string text((const char *)m[0]->m_b.data() + FX_TEXT, FX_TEXT_SIZE - 1);
    const size_t k = text.find("\nseqno = 3\n");
    REQUIRE(k != std::string::npos);
    std::string newer = text;
    newer.replace(k, 11, "\nseqno = 4\n");
    std::memcpy(m[0]->m_b.data() + FX_NEXT, newer.data(), newer.size());
    m[0]->m_b[FX_NEXT + newer.size()] = 0;
    m[0]->holes = {{4096, 512}, {FX_NEXT + 512, 512}}; /* its second sector cut */
    CHECK(!lvm::scan_metadata_area(*m[0], 4096, 1044480, "aaaaaaaabbbbccccddddeeeeeeee0000").found);
    m[0]->holes = {{4096, 512}};
    auto sc = lvm::scan_metadata_area(*m[0], 4096, 1044480, "aaaaaaaabbbbccccddddeeeeeeee0000");
    REQUIRE(sc.found);
    CHECK(sc.seqno == 4);
    /* that PV's text (seqno 4) disagrees with the header-read PVs (seqno 3): dropped, as before the scan */
    m[1]->holes.clear();
    m[2]->holes.clear();
    mix::Info i2;
    lvm::Lvm2 l = lopen(m, i2);
    CHECK(l.scanned.empty());
    CHECK(i2.metadata_unreadable.count(0) == 1);
    CHECK(!i2.member(0).configuration_id);
    CHECK(l.devices[0] == nullptr);
}
