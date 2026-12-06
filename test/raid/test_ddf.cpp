/* ddf backend unit tests.
 *
 * Synthetic DDF members built in memory (every structure written at its SNIA DDF offset,
 * big-endian), plus metadata-only chunk fixtures recorded from the corpus
 * (test/raid/data/ddf_c2_clean_realistic_disk{0,1,2}.chunks: exactly the byte ranges
 * the Dissect extension's DDF reader read from c2_mdadm_ddf_raid5/clean_realistic, 10112 bytes
 * per member, no file content). Expected values for the fixtures are what the Dissect extension
 * parsed from the same members (a cross-check against our Dissect extension, not an independent reference):
 *   vd vol0 4c696e75782d4d44deadbeef000000004b3d3b005e24305b size 4227858432 level 5 layout 2
 *   stripe 524288 num_disks 3, disk_map {0: (0, disk1), 1: (0, disk0), 2: (0, disk2)}, member
 *   size 2113929216 each.
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/ddf_lvm_common.hpp"
#include "tsk/raid/ddf_parse.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>

using namespace tsk_raid;

namespace {

/* An in-memory Source; bytes in `holes` read as Gaps (a mapfile-like unreadable range). */
class MemSrc : public Source {
  public:
    explicit MemSrc(std::vector<uint8_t> b, std::string name = "mem") : m_b(std::move(b)), m_name(std::move(name)) {}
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

/* A sparse Source from a chunk fixture: bytes outside the recorded chunks are Gaps
 * ("not in fixture"), so a reader that reads metadata outside the recorded ranges fails loudly. */
class ChunkSrc : public Source {
  public:
    explicit ChunkSrc(const std::string &path) : m_name(path) {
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
        for (auto &kv : m_chunks) {
            uint64_t a = std::max<uint64_t>(off, kv.first), e = std::min<uint64_t>(off + len, kv.first + kv.second.size());
            for (uint64_t x = a; x < e; ++x) {
                pr.data[x - off] = kv.second[x - kv.first];
                have[x - off] = true;
            }
        }
        for (auto &kv : overlay)
            for (size_t i = 0; i < kv.second.size(); ++i)
                if (kv.first + i >= off && kv.first + i < off + len) {
                    pr.data[kv.first + i - off] = kv.second[i];
                    have[kv.first + i - off] = true;
                }
        for (auto &h : holes) /* metadata-scan tests: an unreadable range inside the fixture */
            for (uint64_t x = std::max<uint64_t>(off, h.first); x < std::min<uint64_t>(off + len, h.first + h.second); ++x)
                have[x - off] = false;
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
    std::vector<std::pair<uint64_t, uint64_t>> holes;

  private:
    std::string m_name;
    uint64_t m_size = 0;
    std::map<uint64_t, std::vector<uint8_t>> m_chunks;
};

std::string data_dir() {
    if (const char *e = std::getenv("TSK_RAID_TEST_DATA"))
        return e;
    for (const char *c : {"test/raid/data", "../test/raid/data", "../../test/raid/data", "data"}) {
        std::ifstream f(std::string(c) + "/ddf_c2_clean_realistic_disk0.chunks");
        if (f)
            return c;
    }
    return "test/raid/data";
}

void put16(std::vector<uint8_t> &b, size_t o, uint16_t v) { b[o] = v >> 8; b[o + 1] = v & 0xFF; }
void put32(std::vector<uint8_t> &b, size_t o, uint32_t v) { put16(b, o, v >> 16); put16(b, o + 2, v & 0xFFFF); }
void put64(std::vector<uint8_t> &b, size_t o, uint64_t v) { put32(b, o, uint32_t(v >> 32)); put32(b, o + 4, uint32_t(v)); }
void putstr(std::vector<uint8_t> &b, size_t o, const std::string &s) { std::memcpy(b.data() + o, s.data(), s.size()); }

std::string guid(char c) { return std::string(24, c); }

struct Vdcr {
    std::string guid;
    uint16_t pec;
    uint8_t strip, prl, rlq, sec_count = 1, sec_seq = 0, srl = 0;
    uint64_t vd_size = 0;
    uint16_t block_size = 0xFFFF;
    std::vector<uint32_t> pds = {};
    std::vector<uint64_t> sb = {};
};
struct Vde {
    std::string guid;
    uint32_t type = 0;
    std::string name;
};

/* One synthetic DDF member: 2048 sectors; primary header at LBA 1900; sections (in sectors,
 * relative to it): controller 1, PDR 2, VDR 3, config 4 (record length 2, 2 records), PDD 8;
 * anchor in the last sector. */
constexpr uint64_t IMG_SECTORS = 2048, PRIMARY = 1900;
constexpr uint16_t MAX_PE = 16;

std::vector<uint8_t> ddf_member(const std::string &anchor_guid, uint32_t my_ref,
                                const std::vector<std::pair<uint32_t, uint16_t>> &pdrs /* ref, block size */,
                                const std::vector<Vde> &vdes, const std::vector<Vdcr> &vdcrs,
                                uint64_t configured_size = 1800) {
    std::vector<uint8_t> b(IMG_SECTORS * 512, 0);
    auto header = [&](size_t o) {
        put32(b, o, ddf::DDF_HEADER_SIGNATURE);
        putstr(b, o + 8, anchor_guid);
        put64(b, o + 96, PRIMARY);
        put64(b, o + 104, 0xFFFFFFFFFFFFFFFFULL);
        put16(b, o + 134, 2);      /* Configuration_Record_Length (sectors) */
        put16(b, o + 136, MAX_PE); /* Max_Primary_Element_Entries */
        put32(b, o + 192, 1);
        put32(b, o + 200, 2);
        put32(b, o + 208, 3);
        put32(b, o + 216, 4);
        put32(b, o + 220, 4); /* Configuration_Records_Section_Length: 2 records */
        put32(b, o + 224, 8);
    };
    header((IMG_SECTORS - 1) * 512);
    header(PRIMARY * 512);
    size_t h = PRIMARY * 512;
    put32(b, h + 1 * 512, ddf::DDF_CONTROLLER_DATA_SIGNATURE);
    size_t pdr = h + 2 * 512;
    put32(b, pdr, ddf::DDF_PDR_SIGNATURE);
    put16(b, pdr + 8, uint16_t(pdrs.size()));
    for (size_t i = 0; i < pdrs.size(); ++i) {
        size_t e = pdr + 64 + 64 * i;
        putstr(b, e, guid(char('a' + i)));
        put32(b, e + 24, pdrs[i].first);
        put16(b, e + 30, 1);
        put64(b, e + 32, configured_size);
        put16(b, e + 58, pdrs[i].second);
    }
    size_t vdr = h + 3 * 512;
    put32(b, vdr, ddf::DDF_VD_RECORD_SIGNATURE);
    put16(b, vdr + 8, uint16_t(vdes.size()));
    for (size_t i = 0; i < vdes.size(); ++i) {
        size_t e = vdr + 64 + 64 * i;
        putstr(b, e, vdes[i].guid);
        put32(b, e + 28, vdes[i].type);
        putstr(b, e + 48, vdes[i].name);
    }
    for (size_t k = 0; k < vdcrs.size(); ++k) {
        size_t c = h + 4 * 512 + k * 2 * 512;
        const Vdcr &v = vdcrs[k];
        put32(b, c, ddf::DDF_VDCR_SIGNATURE);
        putstr(b, c + 8, v.guid);
        put16(b, c + 64, v.pec);
        b[c + 66] = v.strip;
        b[c + 67] = v.prl;
        b[c + 68] = v.rlq;
        b[c + 69] = v.sec_count;
        b[c + 70] = v.sec_seq;
        b[c + 71] = v.srl;
        put64(b, c + 80, v.vd_size);
        put16(b, c + 88, v.block_size);
        for (size_t i = 0; i < MAX_PE; ++i)
            put32(b, c + 512 + 4 * i, i < v.pds.size() ? v.pds[i] : 0xFFFFFFFF);
        for (size_t i = 0; i < v.sb.size(); ++i)
            put64(b, c + 512 + 4 * MAX_PE + 8 * i, v.sb[i]);
    }
    if (vdcrs.size() < 2) /* the next record slot: not a VDCR (0xFF fill, as mdadm leaves it) */
        std::memset(b.data() + h + 4 * 512 + vdcrs.size() * 1024, 0xFF, 1024);
    size_t pdd = h + 8 * 512;
    put32(b, pdd, ddf::DDF_PDD_SIGNATURE);
    putstr(b, pdd + 8, guid('p'));
    put32(b, pdd + 32, my_ref);
    return b;
}

std::vector<SourcePtr> raid5_members(int n, std::vector<uint32_t> order = {0x11, 0x22, 0x33}) {
    std::vector<std::pair<uint32_t, uint16_t>> pdrs = {{0x11, 0xFFFF}, {0x22, 0xFFFF}, {0x33, 0xFFFF}};
    Vde vde{guid('V'), 0, "vol0"};
    Vdcr c{guid('V'), 3, 3, ddf::DDF_VDCR_RAID5, ddf::DDF_VDCR_RAID5_N_CONTINUE};
    c.vd_size = 3600;
    c.pds = order;
    c.sb = {0, 0, 0};
    std::vector<SourcePtr> v;
    uint32_t refs[] = {0x11, 0x22, 0x33};
    for (int i = 0; i < n; ++i)
        v.push_back(std::make_shared<MemSrc>(ddf_member(guid('A'), refs[i], pdrs, {vde}, {c}), "m" + std::to_string(i)));
    return v;
}

} // namespace

TEST_CASE("ddf: _convert_raid_layout table", "[ddf]") {
    using L = ddf::LayoutResult;
    auto cv = [](int prl, int rlq, int srl, int pec, int sec) { return ddf::convert_raid_layout(prl, rlq, srl, pec, sec); };
    L r = cv(5, 3, 0, 3, 1);
    CHECK((r.level == Level::RAID5 && r.layout == int(Layout::LEFT_SYMMETRIC) && r.num_disks == 3));
    CHECK(cv(5, 2, 0, 3, 1).layout == int(Layout::LEFT_ASYMMETRIC));
    CHECK(cv(5, 0, 0, 3, 1).layout == int(Layout::RIGHT_ASYMMETRIC));
    CHECK(cv(6, 2, 0, 4, 1).layout == int(Layout::ROTATING_N_RESTART));
    CHECK(cv(6, 1, 0, 4, 1).layout == int(Layout::ROTATING_ZERO_RESTART));
    CHECK(cv(6, 3, 0, 4, 1).layout == int(Layout::ROTATING_N_CONTINUE));
    CHECK(cv(6, 3, 0, 4, 1).level == Level::RAID6);
    CHECK((cv(4, 1, 0, 3, 1).level == Level::RAID4 && cv(4, 1, 0, 3, 1).layout == s3::LAYOUT_NONE));
    CHECK((cv(0, 0, 0, 3, 1).level == Level::RAID0 && cv(0, 0, 0, 3, 1).layout == s3::LAYOUT_NONE));
    CHECK(cv(0x1F, 0, 0, 2, 1).level == Level::LINEAR);
    CHECK(cv(1, 0, 0, 2, 1).level == Level::RAID1);
    CHECK(cv(1, 1, 0, 3, 1).level == Level::RAID1);
    CHECK((cv(0x11, 0, 0, 3, 1).level == Level::RAID10 && cv(0x11, 0, 0, 3, 1).layout == 0x102));
    CHECK(cv(0x11, 1, 0, 3, 1).layout == 0x201);
    L r10 = cv(1, 0, 0, 2, 2);
    CHECK((r10.level == Level::RAID10 && r10.layout == 0x102 && r10.num_disks == 4));
    L r10b = cv(1, 1, 3, 3, 2);
    CHECK((r10b.layout == 0x103 && r10b.num_disks == 6));
    CHECK(cv(1, 1, 0, 2, 2).layout == s3::LAYOUT_NONE); /* qualifier not mapped: no layout */
    auto msg = [&](int prl, int rlq, int srl, int pec, int sec) -> std::string {
        try {
            cv(prl, rlq, srl, pec, sec);
        } catch (const ddf::DdfLayoutError &e) {
            return e.what();
        }
        return "";
    };
    CHECK(msg(5, 1, 0, 3, 1) == "Unsupported DDF RAID5 layout: (5, 1)");
    CHECK(msg(6, 0, 0, 4, 1) == "Unsupported DDF RAID6 layout: (6, 0)");
    CHECK(msg(4, 0, 0, 3, 1) == "Unsupported DDF RAID4 layout: (4, 0)");
    CHECK(msg(0, 1, 0, 3, 1) == "Unsupported DDF RAID0 layout: (0, 1)");
    CHECK(msg(1, 0, 0, 3, 1) == "Unsupported DDF RAID1 layout: (1, 0)");
    CHECK(msg(0x11, 2, 0, 3, 1) == "Unsupported DDF RAID1E layout: (17, 2)");
    CHECK(msg(3, 0, 0, 3, 1) == "Unsupported DDF RAID layout: (3, 0)");
    CHECK(msg(5, 3, 0, 3, 2) == "Unsupported secondary RAID level: 0");
    CHECK(msg(1, 0, 1, 2, 2) == "Unsupported secondary RAID level: 1");
}

TEST_CASE("ddf: synthetic RAID5, member order from Physical_Disk_Sequence", "[ddf]") {
    auto m = raid5_members(3, {0x22, 0x11, 0x33});
    auto cfgs = ddf::parse(m, {"m0", "m1", "m2"});
    REQUIRE(cfgs.size() == 1);
    REQUIRE(cfgs[0].virtual_disks.size() == 1);
    const VirtualDisk &vd = cfgs[0].virtual_disks[0].vd;
    CHECK(vd.name == "vol0");
    CHECK(vd.uuid == s3::hex(guid('V')));
    CHECK(vd.level == Level::RAID5);
    CHECK(vd.layout == int(Layout::LEFT_SYMMETRIC));
    CHECK(vd.stripe_size == 8 * 512);
    CHECK(vd.num_disks == 3);
    CHECK(vd.size == 3600ull * 512);
    REQUIRE(vd.disk_map.size() == 3);
    CHECK(vd.disk_map.at(0).name == "m1"); /* PDS[0] = 0x22 = m1 */
    CHECK(vd.disk_map.at(1).name == "m0");
    CHECK(vd.disk_map.at(2).name == "m2");
    for (auto &kv : vd.disk_map) {
        CHECK(kv.second.offset == 0);
        CHECK(kv.second.size == 1800ull * 512);
    }
    auto &pd = *cfgs[0].physical_disks[0];
    CHECK(pd.reference == 0x11);
    CHECK(pd.block_size == 512);
    CHECK(pd.size == 1800ull * 512);
    CHECK(pd.physical_disk_records.size() == 3);
    CHECK(pd.configuration_records.size() == 1); /* the 0xFF-filled next slot stops the walk */
    CHECK(!pd.has_secondary_header);
}

TEST_CASE("ddf: missing member is an absent role", "[ddf]") {
    auto m = raid5_members(3);
    std::vector<SourcePtr> two = {m[0], m[2]};
    auto cfgs = ddf::parse(two, {"m0", "m2"});
    const VirtualDisk &vd = cfgs.at(0).virtual_disks.at(0).vd;
    CHECK(vd.disk_map.size() == 2);
    CHECK(vd.disk_map.count(0) == 1);
    CHECK(vd.disk_map.count(1) == 0);
    CHECK(vd.disk_map.count(2) == 1);
    Json st = s3::vd_state(vd, "flat");
    REQUIRE(st.at("missing_roles").size() == 1);
    CHECK(st.at("missing_roles")[0].as_int() == 1);
    CHECK(st.at("present_roles").size() == 2);
}

TEST_CASE("ddf: Starting_Block is carried raw (added as a byte offset)", "[ddf]") {
    std::vector<std::pair<uint32_t, uint16_t>> pdrs = {{0x11, 512}, {0x22, 512}, {0x33, 512}};
    Vdcr c{guid('V'), 3, 3, ddf::DDF_VDCR_RAID5, ddf::DDF_VDCR_RAID5_N_RESTART};
    c.vd_size = 100;
    c.block_size = 512;
    c.pds = {0x11, 0x22, 0x33};
    c.sb = {7, 0, 4096};
    std::vector<SourcePtr> v;
    for (uint32_t r : {0x11u, 0x22u, 0x33u})
        v.push_back(std::make_shared<MemSrc>(ddf_member(guid('A'), r, pdrs, {{guid('V'), 0, "x"}}, {c})));
    auto cfgs = ddf::parse(v, {"a", "b", "c"});
    const VirtualDisk &vd = cfgs.at(0).virtual_disks.at(0).vd;
    CHECK(vd.layout == int(Layout::LEFT_ASYMMETRIC));
    CHECK(vd.disk_map.at(0).offset == 7);
    CHECK(vd.disk_map.at(2).offset == 4096);
}

TEST_CASE("ddf: 0xFFFFFFFF in Physical_Disk_Sequence does not consume a role", "[ddf]") {
    std::vector<std::pair<uint32_t, uint16_t>> pdrs = {{0x11, 0xFFFF}, {0x33, 0xFFFF}};
    Vdcr c{guid('V'), 3, 3, ddf::DDF_VDCR_RAID5, ddf::DDF_VDCR_RAID5_N_CONTINUE};
    c.vd_size = 100;
    c.pds = {0x11, 0xFFFFFFFF, 0x33};
    c.sb = {0, 0, 0};
    std::vector<SourcePtr> v;
    for (uint32_t r : {0x11u, 0x33u})
        v.push_back(std::make_shared<MemSrc>(ddf_member(guid('A'), r, pdrs, {{guid('V'), 0, "x"}}, {c})));
    auto cfgs = ddf::parse(v, {"a", "c"});
    const VirtualDisk &vd = cfgs.at(0).virtual_disks.at(0).vd;
    REQUIRE(vd.disk_map.size() == 2);
    CHECK(vd.disk_map.at(0).name == "a");
    CHECK(vd.disk_map.at(1).name == "c"); /* sec*count + i, i counts only non-FF entries */
}

TEST_CASE("ddf: RAID1 over a secondary striped level becomes RAID10", "[ddf]") {
    std::vector<std::pair<uint32_t, uint16_t>> pdrs = {{1, 0xFFFF}, {2, 0xFFFF}, {3, 0xFFFF}, {4, 0xFFFF}};
    Vdcr a{guid('W'), 2, 4, ddf::DDF_VDCR_RAID1, ddf::DDF_VDCR_RAID1_SIMPLE, 2, 0, ddf::DDF_VDCR_2STRIPED};
    a.vd_size = 1000;
    a.block_size = 512;
    a.pds = {1, 2};
    a.sb = {0, 0};
    Vdcr b = a;
    b.sec_seq = 1;
    b.pds = {3, 4};
    std::vector<SourcePtr> v;
    for (uint32_t r : {1u, 2u, 3u, 4u}) /* every member carries both records, as mdadm writes them */
        v.push_back(std::make_shared<MemSrc>(ddf_member(guid('A'), r, pdrs, {{guid('W'), 0, "r10"}}, {a, b})));
    auto cfgs = ddf::parse(v, {"d1", "d2", "d3", "d4"});
    const VirtualDisk &vd = cfgs.at(0).virtual_disks.at(0).vd;
    CHECK(cfgs.at(0).physical_disks.at(0)->configuration_records.size() == 2);
    CHECK(vd.level == Level::RAID10);
    CHECK(vd.layout == 0x102);
    CHECK(vd.num_disks == 4);
    CHECK(vd.stripe_size == 16 * 512);
    CHECK(vd.disk_map.at(0).name == "d1");
    CHECK(vd.disk_map.at(1).name == "d2");
    CHECK(vd.disk_map.at(2).name == "d3");
    CHECK(vd.disk_map.at(3).name == "d4");
}

TEST_CASE("ddf: members with different anchor GUIDs are separate configurations", "[ddf]") {
    std::vector<std::pair<uint32_t, uint16_t>> pdrs = {{0x11, 0xFFFF}};
    Vdcr c{guid('V'), 1, 3, ddf::DDF_VDCR_RAID0, 0};
    c.vd_size = 10;
    c.pds = {0x11};
    c.sb = {0};
    auto m1 = std::make_shared<MemSrc>(ddf_member(guid('A'), 0x11, pdrs, {{guid('V'), 0, "one"}}, {c}));
    Vdcr c2 = c;
    c2.guid = guid('U');
    auto m2 = std::make_shared<MemSrc>(ddf_member(guid('B'), 0x11, pdrs, {{guid('U'), 2, "tw\xc3\xb6"}}, {c2}));
    auto cfgs = ddf::parse({m1, m2}, {"x", "y"});
    REQUIRE(cfgs.size() == 2);
    CHECK(cfgs[0].virtual_disks.at(0).vd.name == "one");
    CHECK(cfgs[1].virtual_disks.at(0).vd.name == "tw\xc3\xb6"); /* VD_Type & 0x02: utf-8 */
    CHECK(cfgs[1].virtual_disks.at(0).vd.layout == s3::LAYOUT_NONE);
    /* a non-ASCII name without the 0x02 type bit: the ASCII decode refuses it */
    auto m3 = std::make_shared<MemSrc>(ddf_member(guid('C'), 0x11, pdrs, {{guid('U'), 0, "tw\xc3\xb6"}}, {c2}));
    CHECK_THROWS_AS(ddf::parse({m3}, {"z"}), ddf::DdfError);
}

TEST_CASE("ddf: signature and record errors carry their fixed wording", "[ddf]") {
    auto m = raid5_members(1);
    auto *ms = static_cast<MemSrc *>(m[0].get());
    auto err = [&](std::vector<uint8_t> b) -> std::string {
        try {
            ddf::read_physical_disk(std::make_shared<MemSrc>(b), "x");
        } catch (const std::exception &e) {
            return e.what();
        }
        return "";
    };
    std::vector<uint8_t> b = ms->m_b;
    b[(IMG_SECTORS - 1) * 512] = 0;
    CHECK(err(b) == "Invalid DDF anchor header. Signature: 0x0011de11, expected 0xde11de11");
    b = ms->m_b;
    std::memset(b.data() + (PRIMARY + 1) * 512, 0, 4);
    CHECK(err(b) == "Invalid Controller_Data header. Signature: 0x00000000, expected 0xad111111");
    b = ms->m_b;
    std::memset(b.data() + (PRIMARY + 2) * 512, 0, 4);
    CHECK(err(b) == "Invalid Physical_Disk_Records header. Signature: 0x00000000, expected 0x22222222");
    b = ms->m_b;
    std::memset(b.data() + (PRIMARY + 3) * 512, 0, 4);
    CHECK(err(b) == "Invalid Virtual_Disk_Records header. Signature: 0x00000000, expected 0xdddddddd");
    b = ms->m_b;
    std::memset(b.data() + (PRIMARY + 8) * 512, 0, 4);
    CHECK(err(b) == "Invalid Physical_Disk_Data header. Signature: 0x00000000, expected 0x33333333");
    b = ms->m_b;
    put32(b, (PRIMARY + 8) * 512 + 32, 0x99);
    CHECK(err(b) == "Physical disk does not have a physical disk record: 0x00000099");
}

TEST_CASE("ddf: metadata reads are strict (a Gap fails the member)", "[ddf]") {
    auto m = raid5_members(1);
    auto *ms = static_cast<MemSrc *>(m[0].get());
    ms->holes.push_back({(PRIMARY + 3) * 512 + 100, 512}); /* inside the VD records */
    CHECK_THROWS_AS(ddf::read_physical_disk(m[0], "m0"), s3::MetadataReadError);
    ms->holes = {{(IMG_SECTORS - 1) * 512, 1}}; /* one byte of the anchor */
    CHECK_THROWS_AS(ddf::read_physical_disk(m[0], "m0"), s3::MetadataReadError);
    ms->holes = {{10 * 512, 4096}}; /* data area: not metadata, parses */
    CHECK_NOTHROW(ddf::read_physical_disk(m[0], "m0"));
}

TEST_CASE("ddf: corpus fixture c2_mdadm_ddf_raid5/clean_realistic (matches the Dissect extension's parse)", "[ddf]") {
    std::string d = data_dir();
    std::vector<SourcePtr> v;
    std::vector<std::string> names;
    for (int i = 0; i < 3; ++i) {
        names.push_back(d + "/ddf_c2_clean_realistic_disk" + std::to_string(i) + ".chunks");
        v.push_back(std::make_shared<ChunkSrc>(names.back()));
    }
    auto cfgs = ddf::parse(v, names);
    REQUIRE(cfgs.size() == 1);
    REQUIRE(cfgs[0].virtual_disks.size() == 1);
    const VirtualDisk &vd = cfgs[0].virtual_disks[0].vd;
    CHECK(vd.name == "vol0");
    CHECK(vd.uuid == "4c696e75782d4d44deadbeef000000004b3d3b005e24305b");
    CHECK(vd.size == 4227858432ull);
    CHECK(vd.level == Level::RAID5);
    CHECK(vd.layout == 2);
    CHECK(vd.stripe_size == 524288);
    CHECK(vd.num_disks == 3);
    REQUIRE(vd.disk_map.size() == 3);
    CHECK(vd.disk_map.at(0).name == names[1]);
    CHECK(vd.disk_map.at(1).name == names[0]);
    CHECK(vd.disk_map.at(2).name == names[2]);
    for (auto &kv : vd.disk_map) {
        CHECK(kv.second.offset == 0);
        CHECK(kv.second.size == 2113929216ull);
    }
    const auto &pd0 = *cfgs[0].physical_disks[0];
    CHECK(pd0.reference == 0x94903b58);
    CHECK(pd0.anchor.primary_header_lba == 4161536);
    CHECK(pd0.anchor.secondary_header_lba == 4128768);
    CHECK(pd0.has_secondary_header);
    CHECK(pd0.anchor.configuration_records_section_length / pd0.anchor.configuration_record_length == 65);
    CHECK(pd0.configuration_records.size() == 1);
    CHECK(pd0.configuration_records[0].strip_size == 10);
    CHECK(pd0.configuration_records[0].size == 8257536);
    CHECK(cfgs[0].virtual_disks[0].vdr.type == 3151495168u);
    /* md_array_size: min member size // stripe * stripe * (3 - 1) == vd.size here */
    CHECK(vd.disk_map.at(0).size / vd.stripe_size * vd.stripe_size * 2 == vd.size);
}

/* ------------------------------------------------------------------ end to end (needs the block-RAID streams) */

namespace {

std::string tmp_dir() {
    if (const char *e = std::getenv("TSK_RAID_TEST_TMP"))
        return e;
    const char *e = std::getenv("RAID_TEST_TMPDIR");
    return e ? e : ".";
}

void write_file(const std::string &p, const std::vector<uint8_t> &b) {
    std::ofstream o(p, std::ios::binary | std::ios::trunc);
    o.write((const char *)b.data(), (std::streamsize)b.size());
}

/* md LEFT_SYMMETRIC RAID5 over n members: logical chunk c -> (disk, row) */
void ls_place(int n, uint64_t c, int &disk, uint64_t &row) {
    row = c / uint64_t(n - 1);
    int j = int(c % uint64_t(n - 1));
    int pd = (n - 1) - int(row % uint64_t(n));
    disk = (pd + 1 + j) % n;
}

} // namespace

TEST_CASE("ddf: ddf_open_volume end to end (RAID5 left-symmetric, missing member, mapfile gap)", "[ddf]") {
    const int n = 3;
    const uint64_t chunk = 8 * 512, per_member = 1800ull * 512, rows = per_member / chunk;
    const uint64_t logical = rows * chunk * (n - 1);
    std::vector<uint8_t> vol(logical);
    for (uint64_t i = 0; i < logical; ++i)
        vol[i] = uint8_t((i * 2654435761u) >> 13) ^ uint8_t(i / chunk);
    std::vector<std::pair<uint32_t, uint16_t>> pdrs = {{0x11, 0xFFFF}, {0x22, 0xFFFF}, {0x33, 0xFFFF}};
    Vdcr c{guid('V'), 3, 3, ddf::DDF_VDCR_RAID5, ddf::DDF_VDCR_RAID5_N_CONTINUE};
    c.vd_size = 3600;
    c.pds = {0x11, 0x22, 0x33};
    c.sb = {0, 0, 0};
    std::vector<std::vector<uint8_t>> img;
    for (uint32_t r : {0x11u, 0x22u, 0x33u})
        img.push_back(ddf_member(guid('A'), r, pdrs, {{guid('V'), 0, "e2e"}}, {c}));
    for (uint64_t ch = 0; ch < logical / chunk; ++ch) {
        int d;
        uint64_t row;
        ls_place(n, ch, d, row);
        std::memcpy(img[d].data() + row * chunk, vol.data() + ch * chunk, chunk);
    }
    for (uint64_t row = 0; row < rows; ++row) { /* parity = XOR of the row's data chunks */
        int pd = (n - 1) - int(row % n);
        for (uint64_t k = 0; k < chunk; ++k) {
            uint8_t x = 0;
            for (int d = 0; d < n; ++d)
                if (d != pd)
                    x ^= img[d][row * chunk + k];
            img[pd][row * chunk + k] = x;
        }
    }
    std::vector<std::string> paths;
    for (int i = 0; i < n; ++i) {
        paths.push_back(tmp_dir() + "/s3_ddf_e2e_m" + std::to_string(i) + ".img");
        write_file(paths.back(), img[i]);
    }
    Request req;
    req.format = "ddf";
    req.volume_mode = true;
    req.images = paths;
    req.mapfiles.assign(n, "-");
    {
        VolumeHandle h = ddf_open_volume(req);
        REQUIRE(h.volume->size() == logical);
        PartialRead pr = h.volume->read_partial(0, logical);
        CHECK(pr.failures.empty());
        CHECK(pr.recovered.empty());
        CHECK(pr.data == vol);
        CHECK(h.meta.at("format").as_string() == "ddf");
        CHECK(h.meta.at("stream_class").as_string() == "RAID456Stream");
        CHECK(h.meta.at("layers")[0].at("present_roles").size() == 3);
        CHECK(h.meta.at("probe_log")[0].as_string() == "ddf: 1 virtual disk(s): e2e level=5 roles=[0, 1, 2]/3");
    }
    {   /* member 1 withheld: every byte comes back, member 1's chunks through parity */
        Request r2 = req;
        r2.images = {paths[0], paths[2]};
        r2.mapfiles = {"-", "-"};
        VolumeHandle h = ddf_open_volume(r2);
        PartialRead pr = h.volume->read_partial(0, logical);
        CHECK(pr.failures.empty());
        CHECK(pr.data == vol);
        uint64_t want = 0; /* member 1's data chunks */
        for (uint64_t ch = 0; ch < logical / chunk; ++ch) {
            int d;
            uint64_t row;
            ls_place(n, ch, d, row);
            want += d == 1 ? chunk : 0;
        }
        CHECK(pr.recovered_bytes() == want);
        CHECK(h.meta.at("layers")[0].at("missing_roles")[0].as_int() == 1);
    }
    {   /* a ddrescue mapfile marks 4 KiB of member 0 bad: rebuilt from the others, not zero-filled */
        std::string mp = tmp_dir() + "/s3_ddf_e2e_m0.map";
        std::ofstream o(mp);
        o << "# Mapfile. Created by GNU ddrescue\n0x0 +\n0x00000000 0x00004000 +\n0x00004000 0x00001000 -\n"
          << "0x00005000 0x" << std::hex << (img[0].size() - 0x5000) << " +\n";
        o.close();
        Request r3 = req;
        r3.mapfiles = {mp, "-", "-"};
        VolumeHandle h = ddf_open_volume(r3);
        PartialRead pr = h.volume->read_partial(0, logical);
        CHECK(pr.failures.empty());
        CHECK(pr.data == vol);
        CHECK(pr.recovered_bytes() > 0);
        std::remove(mp.c_str());
    }
    {   /* two members withheld: past the limit only on request */
        Request r4 = req;
        r4.images = {paths[0]};
        r4.mapfiles = {"-"};
        CHECK_THROWS_AS(ddf_open_volume(r4), Refusal);
        r4.past_limit = true;
        VolumeHandle h = ddf_open_volume(r4);
        PartialRead pr = h.volume->read_partial(0, logical);
        CHECK(pr.failed_bytes() > 0);
        for (auto &g : pr.failures) /* nothing outside a Gap is wrong */
            for (uint64_t x = g.off; x < g.off + g.len; ++x)
                pr.data[x] = vol[x];
        CHECK(pr.data == vol);
    }
    for (auto &p : paths)
        std::remove(p.c_str());
}

/* Unreadable member metadata: one member's own DDF metadata unreadable while the set is within its redundancy. */
TEST_CASE("ddf: secondary header copy when the primary does not read", "[ddf][member_meta]") {
    auto m = raid5_members(1);
    auto *ms = static_cast<MemSrc *>(m[0].get());
    /* add a secondary copy: the primary header and its 9 sections copied to sector 1960, named by the
     * anchor's (and both headers') Secondary_Header_LBA */
    const uint64_t SECONDARY = 1960;
    std::memcpy(ms->m_b.data() + SECONDARY * 512, ms->m_b.data() + PRIMARY * 512, 10 * 512);
    for (uint64_t h : {(IMG_SECTORS - 1) * 512, PRIMARY * 512, SECONDARY * 512})
        put64(ms->m_b, h + 104, SECONDARY);
    {
        auto pd = ddf::read_physical_disk(m[0], "m0");
        CHECK(pd->active_header == "primary");
        CHECK(pd->has_secondary_header);
    }
    ms->holes = {{(PRIMARY + 3) * 512 + 100, 512}}; /* inside the primary copy's VD records */
    {
        auto pd = ddf::read_physical_disk(m[0], "m0");
        CHECK(pd->active_header == "secondary");
        CHECK(pd->header_fallback_reason.rfind("OSError: metadata read [", 0) == 0);
        CHECK(pd->virtual_disk_records.size() == 1);
        CHECK(pd->reference == 0x11);
    }
    ms->holes = {{PRIMARY * 512, 512}, {SECONDARY * 512, 512}}; /* both header copies: the primary's error */
    CHECK_THROWS_AS(ddf::read_physical_disk(m[0], "m0"), s3::MetadataReadError);
    ms->holes = {{SECONDARY * 512, 512}}; /* only the secondary: not needed */
    {
        auto pd = ddf::read_physical_disk(m[0], "m0");
        CHECK(pd->active_header == "primary");
        CHECK(!pd->has_secondary_header);
    }
    ms->holes = {};
    std::memset(ms->m_b.data() + (PRIMARY + 1) * 512, 0, 4); /* bad Controller_Data signature in the primary */
    {
        auto pd = ddf::read_physical_disk(m[0], "m0");
        CHECK(pd->active_header == "secondary");
        CHECK(pd->header_fallback_reason.rfind("DDFError: Invalid Controller_Data header", 0) == 0);
    }
}

TEST_CASE("ddf: an unreadable anchor makes the member absent (member_metadata_unreadable)", "[ddf][member_meta]") {
    const int n = 3;
    const uint64_t chunk = 8 * 512, per_member = 1800ull * 512, rows = per_member / chunk;
    const uint64_t logical = rows * chunk * (n - 1);
    std::vector<uint8_t> vol(logical);
    for (uint64_t i = 0; i < logical; ++i)
        vol[i] = uint8_t((i * 2654435761u) >> 11) ^ uint8_t(i / chunk);
    std::vector<std::pair<uint32_t, uint16_t>> pdrs = {{0x11, 0xFFFF}, {0x22, 0xFFFF}, {0x33, 0xFFFF}};
    Vdcr c{guid('V'), 3, 3, ddf::DDF_VDCR_RAID5, ddf::DDF_VDCR_RAID5_N_CONTINUE};
    c.vd_size = 3600;
    c.pds = {0x11, 0x22, 0x33};
    c.sb = {0, 0, 0};
    std::vector<std::vector<uint8_t>> img;
    for (uint32_t r : {0x11u, 0x22u, 0x33u})
        img.push_back(ddf_member(guid('A'), r, pdrs, {{guid('V'), 0, "l1"}}, {c}));
    for (uint64_t ch = 0; ch < logical / chunk; ++ch) {
        int d;
        uint64_t row;
        ls_place(n, ch, d, row);
        std::memcpy(img[d].data() + row * chunk, vol.data() + ch * chunk, chunk);
    }
    for (uint64_t row = 0; row < rows; ++row) {
        int pd = (n - 1) - int(row % n);
        for (uint64_t k = 0; k < chunk; ++k) {
            uint8_t x = 0;
            for (int d = 0; d < n; ++d)
                if (d != pd)
                    x ^= img[d][row * chunk + k];
            img[pd][row * chunk + k] = x;
        }
    }
    std::vector<std::string> paths, maps;
    for (int i = 0; i < n; ++i) {
        paths.push_back(tmp_dir() + "/member_meta_ddf_m" + std::to_string(i) + ".img");
        write_file(paths.back(), img[i]);
        /* the anchor sector (the last) of every member unreadable */
        maps.push_back(tmp_dir() + "/member_meta_ddf_m" + std::to_string(i) + ".map");
        std::ofstream o(maps.back());
        o << "# Mapfile. Created by GNU ddrescue\n0x0 +\n0x00000000 0x" << std::hex << (img[i].size() - 512)
          << " +\n0x" << (img[i].size() - 512) << " 0x00000200 -\n";
    }
    Request req;
    req.format = "ddf";
    req.volume_mode = true;
    req.images = paths;
    req.mapfiles = {maps[0], "-", "-"};
    {
        VolumeHandle h = ddf_open_volume(req);
        PartialRead pr = h.volume->read_partial(0, logical);
        CHECK(pr.failures.empty());
        CHECK(pr.data == vol); /* member 0's chunks rebuilt from parity */
        const Json &ex = h.meta.at("excluded_inputs");
        REQUIRE(ex.size() == 1);
        CHECK(ex[0][0].as_int() == 0);
        CHECK(ex[0][1].as_string() == "member_metadata_unreadable");
        CHECK(h.meta.at("member_identity")[0].at("configuration_id").is_null());
    }
    req.mapfiles = maps; /* every anchor: no member left -> the first member's own error, as before */
    CHECK_THROWS(ddf_open_volume(req));
    for (auto &p : paths)
        std::remove(p.c_str());
    for (auto &p : maps)
        std::remove(p.c_str());
}

/* Metadata scan: an unreadable anchor is replaced by a verified header copy found by scanning the tail */
namespace {
constexpr uint64_t FX_PRIMARY = 4161536, FX_SECONDARY = 4128768;
std::vector<std::shared_ptr<ChunkSrc>> fixture_members(std::vector<std::string> &names) {
    std::vector<std::shared_ptr<ChunkSrc>> v;
    for (int i = 0; i < 3; ++i) {
        names.push_back(data_dir() + "/ddf_c2_clean_realistic_disk" + std::to_string(i) + ".chunks");
        v.push_back(std::make_shared<ChunkSrc>(names.back()));
    }
    return v;
}
} // namespace

TEST_CASE("ddf: metadata scan: header CRC formula holds on the corpus fixture headers", "[ddf][metascan]") {
    std::vector<std::string> names;
    auto v = fixture_members(names);
    for (auto &c : v)
        for (uint64_t off : {c->size() - 512, FX_PRIMARY * 512, FX_SECONDARY * 512}) {
            PartialRead pr = c->read_partial(off, 512);
            REQUIRE(pr.failures.empty());
            CHECK(s3::be32(pr.data.data() + 4) == ddf::header_crc(pr.data.data()));
        }
}

TEST_CASE("ddf: metadata scan: unreadable anchor on every member: the primary copy stands in", "[ddf][metascan]") {
    std::vector<std::string> names;
    auto v = fixture_members(names);
    std::vector<SourcePtr> plain(v.begin(), v.end());
    auto ref = ddf::parse(plain, names);
    for (auto &c : v)
        c->holes = {{c->size() - 4096, 4096}};
    for (auto &c : v) {
        auto pd = ddf::read_physical_disk(c, "m");
        CHECK(pd->anchor_source == "scan:primary@" + std::to_string(FX_PRIMARY));
        CHECK(pd->anchor_scan.partner == "agrees");
        CHECK(pd->anchor_scan.unreadable_sectors > 0);
        CHECK(pd->anchor_scan_reason.rfind("OSError: metadata read [", 0) == 0);
        CHECK(pd->active_header == "primary");
    }
    std::vector<SourcePtr> srcs(v.begin(), v.end());
    auto cfgs = ddf::parse(srcs, names);
    REQUIRE(cfgs.size() == 1);
    const VirtualDisk &a = cfgs[0].virtual_disks.at(0).vd, &b = ref[0].virtual_disks.at(0).vd;
    CHECK(a.uuid == b.uuid);
    CHECK(a.size == b.size);
    CHECK(a.level == b.level);
    CHECK(a.layout == b.layout);
    CHECK(a.stripe_size == b.stripe_size);
    REQUIRE(a.disk_map.size() == 3);
    for (auto &kv : a.disk_map)
        CHECK(kv.second.name == b.disk_map.at(kv.first).name);
    /* anchor and primary unreadable: the secondary copy (its partner unreadable). The fixture holds the
     * secondary HEADER only (not its sections), so the scan itself is checked here; the full fallback read
     * through the secondary copy is the synthetic unreadable-metadata case's */
    for (auto &c : v)
        c->holes = {{c->size() - 4096, 4096}, {FX_PRIMARY * 512, 512}};
    auto sc2 = ddf::scan_for_header(*v[0], 512);
    REQUIRE(sc2.found);
    CHECK(sc2.type == "secondary");
    CHECK(sc2.lba == FX_SECONDARY);
    CHECK(sc2.partner == "unreadable");
    /* the scan is bounded: the primary copy lies 16 MiB before the end */
    v[1]->holes = {{v[1]->size() - 4096, 4096}};
    CHECK(!ddf::scan_for_header(*v[1], 512, 1024 * 1024).found);
    CHECK(ddf::scan_for_header(*v[1], 512).found);
}

TEST_CASE("ddf: metadata scan: header copies that disagree are never used", "[ddf][metascan]") {
    std::vector<std::string> names;
    auto v = fixture_members(names);
    auto &c = v[0];
    PartialRead pr = c->read_partial(FX_SECONDARY * 512, 512);
    REQUIRE(pr.failures.empty());
    std::vector<uint8_t> h = pr.data;
    put32(h, 40, s3::be32(h.data() + 40) + 1); /* a valid secondary copy of another generation */
    put32(h, 4, ddf::header_crc(h.data()));
    c->overlay[FX_SECONDARY * 512] = h;
    c->holes = {{c->size() - 4096, 4096}};
    CHECK(!ddf::scan_for_header(*c, 512).found);
    CHECK_THROWS_AS(ddf::read_physical_disk(c, "m"), s3::MetadataReadError);
    /* a copy whose CRC does not hold is skipped, never used */
    c->overlay.clear();
    PartialRead pp = c->read_partial(FX_PRIMARY * 512, 512);
    std::vector<uint8_t> p = pp.data;
    p[60] ^= 0xFF;
    c->overlay[FX_PRIMARY * 512] = p;
    auto sc = ddf::scan_for_header(*c, 512);
    REQUIRE(sc.found);
    CHECK(sc.type == "secondary");
    CHECK(sc.partner == "not_a_header_copy");
    /* a readable anchor is never scanned for, whatever its signature */
    c->overlay.clear();
    c->holes.clear();
    PartialRead pa = c->read_partial(c->size() - 512, 512);
    std::vector<uint8_t> an = pa.data;
    std::memset(an.data(), 0xFF, 4);
    c->overlay[c->size() - 512] = an;
    CHECK_THROWS_AS(ddf::read_physical_disk(c, "m"), ddf::DdfError);
}
