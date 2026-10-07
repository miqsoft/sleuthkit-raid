/* imsm backend unit tests.
 *
 * A port of the extension's dissect.volume tests/imsm/test_imsm.py: synthetic arrays built in
 * memory with a small MPB writer that follows mdadm super-intel.c's layout (anchor at size-1024,
 * extension sectors before it, disk table at 0xD8, dev/vol/map/ord table), plus the three corpus
 * MPBs (test/raid/data/imsm_*.mpb files: 532 bytes each, the anchor + extension sector only, extracted
 * read-only from the corpus images; metadata, no file content) placed at the end of a synthetic
 * member.
 *
 * Tests that read through the stream use the block-RAID streams' open_stream() and assert.
 */
#include "catch.hpp"
#include "tsk/raid/backend.hpp"
#include "tsk/raid/imsm_mpb.hpp"
#include "tsk/raid/mix_identity.hpp"
#include "tsk/raid/raidstreams.hpp"

#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <set>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <random>
#include <string>
#include <unistd.h>
#include <vector>

using namespace tsk_raid;
using namespace tsk_raid::imsm;

namespace {

const uint64_t SECTOR = 512;
typedef std::vector<uint8_t> Bytes;

void put32(Bytes &b, size_t off, uint32_t v) {
    for (int k = 0; k < 4; ++k)
        b[off + k] = uint8_t(v >> (8 * k));
}
void put16(Bytes &b, size_t off, uint16_t v) {
    b[off] = uint8_t(v);
    b[off + 1] = uint8_t(v >> 8);
}

struct MpbOpts {
    int level = 5;
    uint16_t chunk_sectors = 8;
    uint32_t n_stripes = 6;
    uint32_t pba = 0;
    uint8_t migr_state = 0;
    uint32_t family = 0x1234ABCD;
    uint32_t generation = 7;
    int64_t size_sectors = -1;
    bool bad_checksum = false;
};

/* _mpb_bytes */
Bytes mpb_bytes(const std::vector<std::string> &serials, const std::vector<uint32_t> &ords, const MpbOpts &o) {
    size_t n = ords.size();
    uint64_t data_disks = o.level == 5 ? n - 1 : n;
    uint64_t size_sectors = o.size_sectors >= 0 ? uint64_t(o.size_sectors) : uint64_t(o.n_stripes) * o.chunk_sectors * data_disks;
    Bytes hdr(0xD8, 0);
    const char *sig = "Intel Raid ISM Cfg Sig. 1.2.02";
    memcpy(hdr.data(), sig, strlen(sig));
    put32(hdr, 0x28, o.family);
    put32(hdr, 0x2C, o.generation);
    put32(hdr, 0x30, 0);
    hdr[0x38] = uint8_t(serials.size());
    hdr[0x39] = 1;
    Bytes buf = hdr;
    for (size_t i = 0; i < serials.size(); ++i) {
        Bytes rec(0x30, 0);
        memcpy(rec.data(), serials[i].data(), std::min<size_t>(16, serials[i].size()));
        put32(rec, 0x10, 1u << 22);
        put32(rec, 0x14, uint32_t(i * 256));
        put32(rec, 0x18, 0x02);
        buf.insert(buf.end(), rec.begin(), rec.end());
    }
    Bytes dev(0x50, 0);
    memcpy(dev.data(), "vol0", 4);
    put32(dev, 0x10, uint32_t(size_sectors & 0xFFFFFFFF));
    put32(dev, 0x14, uint32_t(size_sectors >> 32));
    Bytes vol(0x20, 0);
    vol[8] = o.migr_state;
    Bytes imap(0x30, 0);
    put32(imap, 0, o.pba);
    put32(imap, 4, o.n_stripes * o.chunk_sectors + 2048);
    put32(imap, 8, o.n_stripes);
    put16(imap, 12, o.chunk_sectors);
    imap[14] = 0;
    imap[15] = uint8_t(o.level);
    imap[16] = uint8_t(n);
    imap[17] = 1;
    imap[18] = 0xFF;
    imap[19] = 1;
    Bytes maps = imap;
    for (uint32_t v : ords) {
        Bytes w(4, 0);
        put32(w, 0, v);
        maps.insert(maps.end(), w.begin(), w.end());
    }
    if (o.migr_state) {
        Bytes twice = maps;
        maps.insert(maps.end(), twice.begin(), twice.end());
    }
    buf.insert(buf.end(), dev.begin(), dev.end());
    buf.insert(buf.end(), vol.begin(), vol.end());
    buf.insert(buf.end(), maps.begin(), maps.end());
    put32(buf, 0x24, uint32_t(buf.size()));
    put32(buf, 0x20, 0);
    uint32_t cs = mpb_checksum(buf);
    put32(buf, 0x20, cs + (o.bad_checksum ? 1 : 0));
    return buf;
}

/* _place_mpb */
void place_mpb(Bytes &image, const Bytes &mpb) {
    size_t size = image.size();
    Bytes anchor(SECTOR, 0);
    memcpy(anchor.data(), mpb.data(), std::min<size_t>(SECTOR, mpb.size()));
    memcpy(&image[size - 2 * SECTOR], anchor.data(), SECTOR);
    size_t extra = (mpb.size() + SECTOR - 1) / SECTOR - 1;
    if (extra) {
        Bytes ext(extra * SECTOR, 0);
        memcpy(ext.data(), mpb.data() + SECTOR, mpb.size() - SECTOR);
        memcpy(&image[size - SECTOR * (2 + extra)], ext.data(), ext.size());
    }
}

const std::vector<std::string> DEFAULT_SERIALS = {"B3X8T1W60D", "H5N4C2Z77F", "K7R2M9Q41P"};

struct Built {
    std::vector<Bytes> by_record; /* member images indexed by disk-table record */
    Bytes logical;
    std::vector<std::string> serials;
};

/* build_raid5: left-asymmetric RAID5 over n members; slot s holds record ords[s]. */
Built build_raid5(MpbOpts o = MpbOpts(), std::vector<uint32_t> ords = {2, 0, 1}, unsigned seed = 1) {
    const size_t n = ords.size();
    const size_t chunk = o.chunk_sectors * SECTOR;
    std::mt19937 rng(seed);
    Built b;
    b.serials.assign(DEFAULT_SERIALS.begin(), DEFAULT_SERIALS.begin() + n);
    size_t member_len = o.n_stripes * chunk + 64 * 1024; /* data area + tail room for metadata */
    std::vector<Bytes> slots(n, Bytes(member_len, 0));
    for (size_t row = 0; row < o.n_stripes; ++row) {
        size_t pd = (n - 1) - row % n;
        Bytes parity(chunk, 0);
        for (size_t i = 0; i < n - 1; ++i) {
            size_t dd = i < pd ? i : i + 1;
            Bytes block(chunk);
            for (auto &c : block)
                c = uint8_t(rng());
            memcpy(&slots[dd][row * chunk], block.data(), chunk);
            b.logical.insert(b.logical.end(), block.begin(), block.end());
            for (size_t k = 0; k < chunk; ++k)
                parity[k] ^= block[k];
        }
        memcpy(&slots[pd][row * chunk], parity.data(), chunk);
    }
    Bytes mpb = mpb_bytes(b.serials, ords, o);
    b.by_record.assign(n, Bytes());
    for (size_t s = 0; s < n; ++s) {
        Bytes img = slots[s];
        place_mpb(img, mpb);
        b.by_record[ords[s]] = img;
    }
    return b;
}

PhysicalDisk pd_of(const Bytes &img, const std::string &name, const std::string *serial = nullptr, const int *slot = nullptr) {
    return make_physical_disk(std::make_shared<BufferSource>(img), name, serial, slot);
}

std::vector<PhysicalDisk> pds_by_serial(const std::vector<Bytes> &imgs, const std::vector<std::string> &serials) {
    std::vector<PhysicalDisk> v;
    for (size_t i = 0; i < imgs.size(); ++i)
        v.push_back(pd_of(imgs[i], "img" + std::to_string(i), &serials[i]));
    return v;
}

std::vector<PhysicalDisk> pds_by_slot(const std::vector<Bytes> &imgs, const std::vector<int> &slots) {
    std::vector<PhysicalDisk> v;
    for (size_t i = 0; i < imgs.size(); ++i)
        v.push_back(pd_of(imgs[i], "img" + std::to_string(i), nullptr, &slots[i]));
    return v;
}

const ImsmVirtualDisk &one_vd(const std::vector<Configuration> &confs) {
    REQUIRE(confs.size() == 1);
    REQUIRE(confs[0].virtual_disks.size() == 1);
    return confs[0].virtual_disks[0];
}

std::string err_of(const std::function<void()> &f) {
    try {
        f();
    } catch (const ImsmError &e) {
        return std::string(e.pytype()) + ": " + e.what();
    }
    return "<no error>";
}

/* The stream (open_stream). Never null: a missing stream fails the test. */
SourcePtr stream_or_skip(const VirtualDisk &vd) {
    SourcePtr st = open_stream(vd);
    REQUIRE(st);
    return st;
}

Bytes data_dir_file(const std::string &name) {
    std::string here = __FILE__;
    std::string dir = here.substr(0, here.find_last_of('/') + 1);
    std::ifstream f(dir + "data/" + name, std::ios::binary);
    REQUIRE(f.good());
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

/* a synthetic member: 64 KiB of zeros with a corpus MPB at size-1024 (+ extension before it) */
Bytes member_with_mpb(const Bytes &mpb, size_t size = 64 * 1024) {
    Bytes img(size, 0);
    place_mpb(img, mpb);
    return img;
}

std::string scratch_dir() {
    const char *e = getenv("RAID_TEST_SCRATCH");
    return e && *e ? std::string(e) : std::string("test/raid");
}

struct TempFiles {
    std::vector<std::string> paths;
    std::string add(const Bytes &b, const std::string &name) {
        std::string p = scratch_dir() + "/imsm_test_" + std::to_string(getpid()) + "_" + name;
        std::ofstream f(p, std::ios::binary);
        f.write(reinterpret_cast<const char *>(b.data()), std::streamsize(b.size()));
        paths.push_back(p);
        return p;
    }
    ~TempFiles() {
        for (auto &p : paths)
            unlink(p.c_str());
    }
};

} // namespace

/* ------------------------------------------------------------------ MPB parsing */

TEST_CASE("imsm: MPB parse and checksum (synthetic, with an extension sector)", "[imsm]") {
    Built b = build_raid5();
    BufferSource src(b.by_record[0]);
    Bytes raw = read_mpb(src);
    REQUIRE(raw.size() > SECTOR); /* the extension sector is exercised */
    MPB mpb = parse_mpb(raw);
    CHECK(mpb.check_sum_ok);
    CHECK(mpb.version == "1.2.02");
    CHECK(mpb.family_num == 0x1234ABCD);
    CHECK(mpb.generation_num == 7);
    CHECK(mpb.disk_serials() == b.serials);
    REQUIRE(mpb.devs.size() == 1);
    const Map &m = mpb.devs[0].maps[0];
    CHECK(int(m.raid_level) == 5);
    CHECK(int(m.num_members) == 3);
    CHECK(m.blocks_per_strip == 8);
    CHECK(m.num_data_stripes_lo == 6);
    CHECK(m.ords == std::vector<uint32_t>({2, 0, 1}));
}

TEST_CASE("imsm: corpus MPBs parse (scsiserial clean / clean_realistic, devname clean_realistic)", "[imsm]") {
    for (const char *name : {"imsm_scsiserial_clean.mpb", "imsm_scsiserial_clean_realistic.mpb", "imsm_devname_clean_realistic.mpb"}) {
        INFO(name);
        Bytes raw = data_dir_file(name);
        REQUIRE(raw.size() == 532);
        MPB mpb = parse_mpb(raw);
        CHECK(mpb.check_sum_ok);
        CHECK(mpb.version == "1.2.02");
        CHECK(int(mpb.num_disks) == 3);
        REQUIRE(mpb.devs.size() == 1);
        const Dev &d = mpb.devs[0];
        CHECK(d.size_sectors() * 512 == 4282384384ULL);
        CHECK(d.maps.size() == 1);
        const Map &m = d.maps[0];
        CHECK(int(m.raid_level) == 5);
        CHECK(int(m.num_members) == 3);
        CHECK(uint64_t(m.blocks_per_strip) * 512 == 524288);
        CHECK(m.pba_of_lba0() == 0);
        CHECK(m.num_data_stripes() == 4084);
        CHECK(m.ords == std::vector<uint32_t>({0, 1, 2}));
        /* read back through read_mpb from a synthetic member: the bytes round-trip */
        Bytes img = member_with_mpb(raw);
        BufferSource src(img);
        CHECK(read_mpb(src) == raw);
    }
    CHECK(parse_mpb(data_dir_file("imsm_scsiserial_clean.mpb")).disk_serials() ==
          std::vector<std::string>({"B3X8T1W60D", "H5N4C2Z77F", "K7R2M9Q41P"}));
    CHECK(parse_mpb(data_dir_file("imsm_devname_clean_realistic.mpb")).disk_serials() ==
          std::vector<std::string>({"/dev/vdc", "/dev/vdd", "/dev/vde"}));
    char fam[16];
    snprintf(fam, sizeof fam, "0x%08x", parse_mpb(data_dir_file("imsm_scsiserial_clean.mpb")).family_num);
    CHECK(std::string(fam) == "0x355c81d3");
}

TEST_CASE("imsm: normalize_serial (imsm_read_serial)", "[imsm]") {
    CHECK(normalize_serial("  K7R2 M9Q41P \n") == "K7R2M9Q41P");
    CHECK(normalize_serial("WD-WX:12") == "WD-WX;12");
    CHECK(normalize_serial("ABCDEFGHIJKLMNOPQRSTUV") == "GHIJKLMNOPQRSTUV");
}

TEST_CASE("imsm: Python repr helpers", "[imsm]") {
    CHECK(py_bytes_repr(std::string("\x00" "ab\x7f\xff'", 6)) == "b\"\\x00ab\\x7f\\xff'\"");
    CHECK(py_bytes_repr("NOPE") == "b'NOPE'");
    CHECK(py_str_repr("a'b") == "\"a'b\"");
    CHECK(py_str_list_repr({"x", "\xEF\xBF\xBD", "\xC2\xA0"}) == "['x', '\xEF\xBF\xBD', '\\xa0']");
    CHECK(decode_replace(std::string("\x80" "A\xE2\x82", 4)) == "\xEF\xBF\xBD" "A\xEF\xBF\xBD");
}

/* ------------------------------------------------------------------ refusals */

TEST_CASE("imsm: bad checksum refused", "[imsm]") {
    MpbOpts o;
    o.bad_checksum = true;
    Built b = build_raid5(o);
    std::string x = "x";
    std::string e = err_of([&] { pd_of(b.by_record[0], "a", &x); });
    CHECK(e.rfind("IMSMError: IMSM MPB checksum mismatch (stored 0x", 0) == 0);
}

TEST_CASE("imsm: no signature refused (Python wording, bytes repr)", "[imsm]") {
    Bytes zeros(1 << 20, 0);
    std::string e = err_of([&] { pd_of(zeros, "z"); });
    CHECK(e == "IMSMError: no IMSM anchor at 1047552: signature "
               "b'\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00"
               "\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00'");
    Bytes tiny(1000, 0);
    CHECK(err_of([&] { pd_of(tiny, "t"); }) == "IMSMError: device of 1000 bytes is too small to carry an IMSM anchor");
}

TEST_CASE("imsm: implausible mpb_size refused", "[imsm]") {
    Built b = build_raid5();
    Bytes img = b.by_record[0];
    size_t a = img.size() - 1024;
    put32(img, a + 0x24, 0x10);
    CHECK(err_of([&] { pd_of(img, "a"); }) == "IMSMError: implausible mpb_size 16");
}

TEST_CASE("imsm: no identity refused (the safeguard: never placed from image order)", "[imsm]") {
    Built b = build_raid5();
    std::vector<PhysicalDisk> pds;
    for (size_t i = 0; i < 3; ++i)
        pds.push_back(pd_of(b.by_record[i], "img" + std::to_string(i)));
    CHECK(err_of([&] { assemble(pds); }) ==
          "IMSMError: cannot place an IMSM member: the MPB is the same on every member and names no member "
          "(disk table serials ['B3X8T1W60D', 'H5N4C2Z77F', 'K7R2M9Q41P']); supply serials= (the drive serial "
          "recorded at acquisition) or slots=");
    /* one member with an identity and one without: still refused */
    std::string s0 = b.serials[0];
    std::vector<PhysicalDisk> mixed = {pd_of(b.by_record[0], "a", &s0), pd_of(b.by_record[1], "b")};
    CHECK(err_of([&] { assemble(mixed); }).rfind("IMSMError: cannot place an IMSM member", 0) == 0);
}

TEST_CASE("imsm: unknown / ambiguous serial refused", "[imsm]") {
    Built b = build_raid5();
    std::vector<std::string> sv = {b.serials[0], b.serials[1], "NOPE"};
    CHECK(err_of([&] { assemble(pds_by_serial(b.by_record, sv)); }) ==
          "IMSMError: supplied serial b'NOPE' matches 0 disk-table records (records: ['B3X8T1W60D', 'H5N4C2Z77F', "
          "'K7R2M9Q41P'])");
    /* a disk table with a duplicated serial: the serial matches 2 records */
    MpbOpts o;
    Bytes mpb = mpb_bytes({"DUP", "DUP", "C"}, {0, 1, 2}, o);
    Bytes img = member_with_mpb(mpb);
    std::string dup = "DUP";
    std::vector<PhysicalDisk> pds = {pd_of(img, "a", &dup)};
    CHECK(err_of([&] { assemble(pds); }) ==
          "IMSMError: supplied serial b'DUP' matches 2 disk-table records (records: ['DUP', 'DUP', 'C'])");
}

TEST_CASE("imsm: migrating volume refused", "[imsm]") {
    MpbOpts o;
    o.migr_state = 1;
    Built b = build_raid5(o);
    CHECK(err_of([&] { assemble(pds_by_serial(b.by_record, b.serials)); }) ==
          "IMSMError: volume 0 is migrating (migr_state=1); not supported");
}

TEST_CASE("imsm: duplicate / out-of-range asserted slot refused", "[imsm]") {
    Built b = build_raid5();
    std::vector<Bytes> two(b.by_record.begin(), b.by_record.begin() + 2);
    CHECK(err_of([&] { assemble(pds_by_slot(two, {1, 1})); }) == "IMSMError: two members resolve to slot 1");
    std::vector<Bytes> one(b.by_record.begin(), b.by_record.begin() + 1);
    CHECK(err_of([&] { assemble(pds_by_slot(one, {3})); }) == "IMSMError: slot 3 out of range for a 3-member volume");
}

TEST_CASE("imsm: unsupported raid_level refused", "[imsm]") {
    MpbOpts o;
    o.level = 6;
    Bytes mpb = mpb_bytes(DEFAULT_SERIALS, {0, 1, 2}, o);
    Bytes img = member_with_mpb(mpb);
    int s = 0;
    std::vector<PhysicalDisk> pds = {pd_of(img, "a", nullptr, &s)};
    CHECK(err_of([&] { assemble(pds); }) == "IMSMError: unsupported IMSM raid_level 6");
}

/* ------------------------------------------------------------------ placement */

TEST_CASE("imsm: placement by serial in any presentation order", "[imsm]") {
    for (std::vector<int> order : {std::vector<int>{0, 1, 2}, {2, 1, 0}, {1, 2, 0}}) {
        Built b = build_raid5();
        std::vector<Bytes> imgs;
        std::vector<std::string> sv;
        for (int i : order) {
            imgs.push_back(b.by_record[i]);
            sv.push_back(b.serials[i]);
        }
        auto pds = pds_by_serial(imgs, sv);
        auto confs = assemble(pds);
        const ImsmVirtualDisk &ivd = one_vd(confs);
        const VirtualDisk &vd = ivd.vd;
        CHECK(vd.level == Level::RAID5);
        CHECK(vd.layout == int(Layout::LEFT_ASYMMETRIC));
        CHECK(vd.num_disks == 3);
        CHECK(vd.stripe_size == 8 * SECTOR);
        CHECK(vd.size == b.logical.size());
        CHECK(vd.name == "vol0");
        CHECK(vd.uuid == "1234abcd:0");
        /* record r sits in the slot whose ord entry is r: ords (2, 0, 1) -> record 0 in slot 1, etc. */
        std::map<int, std::string> got;
        for (const auto &kv : ivd.member_of_slot)
            got[kv.first] = pds[kv.second].serial;
        CHECK(got == std::map<int, std::string>({{0, b.serials[2]}, {1, b.serials[0]}, {2, b.serials[1]}}));
        CHECK(ivd.slot_serials == std::vector<std::string>({b.serials[2], b.serials[0], b.serials[1]}));
        CHECK(ivd.missing_slots().empty());
        CHECK(confs[0].mpb_identical);
        CHECK(confs[0].generations == std::vector<uint32_t>({7}));
        for (const auto &kv : vd.disk_map) {
            CHECK(kv.second.offset == 0);
            CHECK(kv.second.size == imgs[0].size()); /* whole member, as Dissect's PhysicalDisk */
        }
        SourcePtr st = stream_or_skip(vd);
        if (st) {
            PartialRead pr = st->read_partial(0, b.logical.size());
            CHECK(pr.failures.empty());
            CHECK(pr.data == b.logical);
        }
    }
}

TEST_CASE("imsm: corpus MPBs: serial -> slot as the evaluation harness's IMSM reader records it", "[imsm]") {
    const std::vector<std::string> build = {"K7R2M9Q41P", "B3X8T1W60D", "H5N4C2Z77F"}; /* disk{i}.raw's serial */
    struct Case {
        const char *mpb;
        std::vector<int> slots;
    };
    for (const Case &c : {Case{"imsm_scsiserial_clean.mpb", {2, 0, 1}}, Case{"imsm_scsiserial_clean_realistic.mpb", {1, 0, 2}}}) {
        INFO(c.mpb);
        Bytes img = member_with_mpb(data_dir_file(c.mpb));
        auto pds = pds_by_serial({img, img, img}, build);
        auto confs = assemble(pds);
        const ImsmVirtualDisk &ivd = one_vd(confs);
        for (size_t i = 0; i < 3; ++i) {
            int slot = -1;
            for (const auto &kv : ivd.member_of_slot)
                if (kv.second == i)
                    slot = kv.first;
            CHECK(slot == c.slots[i]);
        }
        CHECK(ivd.vd.size == 4282384384ULL);
        CHECK(ivd.vd.stripe_size == 524288);
    }
    Bytes dimg = member_with_mpb(data_dir_file("imsm_devname_clean_realistic.mpb"));
    std::vector<PhysicalDisk> none = {pd_of(dimg, "a"), pd_of(dimg, "b"), pd_of(dimg, "c")};
    CHECK(err_of([&] { assemble(none); }) ==
          "IMSMError: cannot place an IMSM member: the MPB is the same on every member and names no member "
          "(disk table serials ['/dev/vdc', '/dev/vdd', '/dev/vde']); supply serials= (the drive serial "
          "recorded at acquisition) or slots=");
    auto pds = pds_by_serial({dimg, dimg}, {"/dev/vdd", "/dev/vde"});
    auto confs = assemble(pds);
    const ImsmVirtualDisk &ivd = one_vd(confs);
    CHECK(ivd.member_of_slot == std::map<int, size_t>({{1, 0}, {2, 1}}));
    CHECK(ivd.missing_slots() == std::vector<int>({0}));
}

TEST_CASE("imsm: two of three reconstructs", "[imsm]") {
    for (int missing = 0; missing < 3; ++missing) {
        Built b = build_raid5();
        std::vector<Bytes> imgs;
        std::vector<std::string> sv;
        for (int r = 0; r < 3; ++r)
            if (r != missing) {
                imgs.push_back(b.by_record[r]);
                sv.push_back(b.serials[r]);
            }
        auto confs = assemble(pds_by_serial(imgs, sv));
        const ImsmVirtualDisk &ivd = one_vd(confs);
        CHECK(ivd.missing_slots().size() == 1);
        SourcePtr st = stream_or_skip(ivd.vd);
        if (st) {
            PartialRead pr = st->read_partial(0, b.logical.size());
            CHECK(pr.failures.empty());
            CHECK(pr.data == b.logical);
        }
    }
}

TEST_CASE("imsm: one of three serves its own chunks and lists the rest", "[imsm]") {
    for (int surv = 0; surv < 3; ++surv) {
        Built b = build_raid5();
        auto confs = assemble(pds_by_serial({b.by_record[surv]}, {b.serials[surv]}));
        const ImsmVirtualDisk &ivd = one_vd(confs);
        REQUIRE(ivd.vd.disk_map.size() == 1);
        int slot = ivd.vd.disk_map.begin()->first;
        VirtualDisk vd = ivd.vd;
        vd.past_limit = true;
        SourcePtr st = stream_or_skip(vd);
        if (!st)
            continue;
        PartialRead pr = st->read_partial(0, b.logical.size());
        const uint64_t chunk = vd.stripe_size;
        std::set<uint64_t> failed;
        for (const Gap &g : pr.failures) {
            CHECK(g.off % chunk == 0);
            CHECK(g.len % chunk == 0);
            for (uint64_t c = g.off / chunk; c < (g.off + g.len) / chunk; ++c)
                failed.insert(c);
        }
        for (uint64_t c = 0; c < b.logical.size() / chunk; ++c) {
            uint64_t row = c / 2, i = c % 2;
            uint64_t pd = 2 - row % 3;
            uint64_t dd = i < pd ? i : i + 1;
            Bytes got(pr.data.begin() + c * chunk, pr.data.begin() + (c + 1) * chunk);
            if (int(dd) == slot) {
                CHECK(!failed.count(c));
                CHECK(got == Bytes(b.logical.begin() + c * chunk, b.logical.begin() + (c + 1) * chunk));
            } else {
                CHECK(failed.count(c));
                CHECK(got == Bytes(chunk, 0));
            }
        }
        if (auto *rs = dynamic_cast<RaidStream *>(st.get())) {
            uint64_t pred = 0, got = 0;
            for (const Gap &g : rs->failure_ranges(0, b.logical.size()))
                pred += g.len;
            for (const Gap &g : pr.failures)
                got += g.len;
            CHECK(pred == got);
        }
    }
}

TEST_CASE("imsm: a wrong asserted slot reads wrong bytes silently (the hazard the safeguard guards)", "[imsm]") {
    Built b = build_raid5();
    auto confs_true = assemble(pds_by_serial({b.by_record[0]}, {b.serials[0]}));
    int true_slot = one_vd(confs_true).vd.disk_map.begin()->first;
    CHECK(true_slot == 1); /* record 0 -> ords (2, 0, 1) -> slot 1 */
    int wrong = (true_slot + 1) % 3;
    auto confs = assemble(pds_by_slot({b.by_record[0]}, {wrong}));
    VirtualDisk vd = one_vd(confs).vd;
    CHECK(vd.disk_map.begin()->first == wrong);
    vd.past_limit = true;
    SourcePtr st = stream_or_skip(vd);
    if (!st)
        return;
    PartialRead pr = st->read_partial(0, b.logical.size());
    const uint64_t chunk = vd.stripe_size;
    bool any_served = false, any_wrong = false;
    for (uint64_t c = 0; c < b.logical.size() / chunk; ++c) {
        bool in_gap = false;
        for (const Gap &g : pr.failures)
            if (g.off <= c * chunk && c * chunk < g.off + g.len)
                in_gap = true;
        if (in_gap)
            continue;
        any_served = true;
        if (!std::equal(pr.data.begin() + c * chunk, pr.data.begin() + (c + 1) * chunk, b.logical.begin() + c * chunk))
            any_wrong = true;
    }
    CHECK(any_served);
    CHECK(any_wrong);
}

TEST_CASE("imsm: data offset honoured", "[imsm]") {
    Built b = build_raid5();
    MpbOpts o;
    o.pba = 16;
    Bytes mpb = mpb_bytes(b.serials, {2, 0, 1}, o);
    std::vector<Bytes> shifted;
    for (const Bytes &img : b.by_record) {
        Bytes s(16 * SECTOR, 0);
        s.insert(s.end(), img.begin(), img.end());
        place_mpb(s, mpb);
        shifted.push_back(s);
    }
    auto confs = assemble(pds_by_serial(shifted, b.serials));
    const ImsmVirtualDisk &ivd = one_vd(confs);
    for (const auto &kv : ivd.vd.disk_map)
        CHECK(kv.second.offset == 16 * SECTOR);
    SourcePtr st = stream_or_skip(ivd.vd);
    if (st) {
        PartialRead pr = st->read_partial(0, b.logical.size());
        CHECK(pr.failures.empty());
        CHECK(pr.data == b.logical);
    }
}

TEST_CASE("imsm: RAID0 / RAID1 / RAID10 level conversion", "[imsm]") {
    Level l;
    int layout, n;
    convert_level(0, 3, l, layout, n);
    CHECK((l == Level::RAID0 && layout == 0 && n == 3));
    convert_level(1, 2, l, layout, n);
    CHECK((l == Level::RAID1 && layout == 0 && n == 2));
    convert_level(1, 4, l, layout, n);
    CHECK((l == Level::RAID10 && layout == 0x102 && n == 4));
    convert_level(5, 3, l, layout, n);
    CHECK((l == Level::RAID5 && layout == int(Layout::LEFT_ASYMMETRIC) && n == 3));
}

/* ------------------------------------------------------------------ backend entry points */

TEST_CASE("imsm: open_volume refuses without identity, with the harness IMSM reader's stage and wording", "[imsm]") {
    Built b = build_raid5();
    TempFiles tf;
    Request req;
    req.format = "imsm";
    req.volume_mode = true;
    for (int i = 0; i < 3; ++i) {
        req.images.push_back(tf.add(b.by_record[i], "d" + std::to_string(i)));
        req.mapfiles.push_back("-");
    }
    try {
        imsm_open_volume(req);
        FAIL("no refusal");
    } catch (const Refusal &e) {
        CHECK(e.stage() == "imsm_placement_or_stream_construction");
        CHECK(std::string(e.what()).rfind("IMSMError: cannot place an IMSM member: the MPB is the same on every member", 0) == 0);
    }
    req.serials = {b.serials[0]};
    try {
        imsm_open_volume(req);
        FAIL("no refusal");
    } catch (const Refusal &e) {
        CHECK(std::string(e.what()) == "ValueError: serials/slots must have one entry per member");
    }
    /* slot -1 = no slot for that image: still refused, never guessed */
    req.serials.clear();
    req.slots = {0, -1, 2};
    try {
        imsm_open_volume(req);
        FAIL("no refusal");
    } catch (const Refusal &e) {
        CHECK(std::string(e.what()).rfind("IMSMError: cannot place an IMSM member", 0) == 0);
    }
}

TEST_CASE("imsm: open_volume meta mirrors the evaluation harness's IMSM reader", "[imsm]") {
    Built b = build_raid5();
    TempFiles tf;
    Request req;
    req.format = "imsm";
    req.volume_mode = true;
    /* present records 2 and 0 (in that order): slots 0 and 1; slot 2 (record 1) missing */
    req.images = {tf.add(b.by_record[2], "r2"), tf.add(b.by_record[0], "r0")};
    req.mapfiles = {"-", "-"};
    req.serials = {b.serials[2], b.serials[0]};
    VolumeHandle h = imsm_open_volume(req);
    const Json &m = h.meta;
    CHECK(m.at("refused").as_bool() == false);
    CHECK(m.at("format").as_string() == "imsm");
    CHECK(m.at("stream_class").as_string() == "RAID456Stream");
    CHECK(m.at("mpb_version").as_string() == "1.2.02");
    CHECK(m.at("mpb_family_num").as_string() == "0x1234abcd");
    CHECK(m.at("mpb_generations").size() == 1);
    CHECK(m.at("mpb_identical_across_inputs").as_bool());
    CHECK(m.at("mpb_check_sum_ok").as_bool());
    const Json &layer = m.at("layers")[0];
    CHECK(layer.at("layer").as_string() == "flat");
    CHECK(layer.at("level").as_int() == 5);
    CHECK(layer.at("layout").as_int() == 0);
    CHECK(layer.at("num_disks").as_int() == 3);
    CHECK(layer.at("present_roles").size() == 2);
    CHECK(layer.at("missing_roles").size() == 1);
    CHECK(layer.at("missing_roles")[0].as_int() == 2);
    CHECK(m.at("slot_of_input").at(req.images[0]).as_int() == 0);
    CHECK(m.at("slot_of_input").at(req.images[1]).as_int() == 1);
    CHECK(m.at("slot_serials")[0].as_string() == b.serials[2]);
    CHECK(m.at("data_start_bytes")[0].as_int() == 0);
    CHECK(m.at("volume_size").as_uint() == b.logical.size());
    CHECK(m.at("recovered_kind").as_string() == "parity_reconstruction");
    PartialRead pr = h.volume->read_partial(0, b.logical.size());
    CHECK(pr.failures.empty());
    CHECK(pr.data == b.logical);
}

TEST_CASE("imsm: ddrescue mapfile on a member: a bad data chunk is rebuilt, a bad anchor is refused", "[imsm]") {
    /* Beyond the harness's IMSM reader (it passes no mapfiles): members are MemberSources, so a ddrescue
     * map applies to the data area (RAID5 rebuilds it from the other two) and to the MPB (strict). */
    Built b = build_raid5();
    TempFiles tf;
    const uint64_t msize = b.by_record[0].size(); /* 6 * 4096 + 64 KiB */
    Request req;
    req.format = "imsm";
    req.volume_mode = true;
    for (int r = 0; r < 3; ++r) {
        req.images.push_back(tf.add(b.by_record[r], "m" + std::to_string(r)));
        req.serials.push_back(b.serials[r]);
    }
    /* record 0 sits in slot 1 (ords 2,0,1); row 0's parity is slot 2, so slot 1's row-0 chunk is
     * logical chunk 1 = [4096, 8192) */
    std::string bad_data = "0 +\n0 4096 -\n4096 " + std::to_string(msize - 4096) + " +\n";
    req.mapfiles = {tf.add(Bytes(bad_data.begin(), bad_data.end()), "m0_data.map"), "-", "-"};
    VolumeHandle h = imsm_open_volume(req);
    PartialRead pr = h.volume->read_partial(0, b.logical.size());
    CHECK(pr.failures.empty());
    CHECK(pr.data == b.logical);
    uint64_t lo = UINT64_MAX, hi = 0;
    for (const Rebuilt &rb : pr.recovered) {
        lo = std::min(lo, rb.off);
        hi = std::max(hi, rb.off + rb.len);
    }
    CHECK(lo == 4096);
    CHECK(hi == 8192);

    /* the anchor sector (size - 1024) unreadable on record 0: never parsed as zeros. The
     * member is ABSENT (member_metadata_unreadable) and its chunks are rebuilt from the other two; earlier
     * versions refused the whole set with the IMSMError below, which is still the refusal when every member's
     * anchor is unreadable */
    const uint64_t anchor = msize - 1024;
    std::string bad_anchor = "0 +\n0 " + std::to_string(anchor) + " +\n" + std::to_string(anchor) + " 512 -\n" +
                             std::to_string(anchor + 512) + " 512 +\n";
    req.mapfiles = {tf.add(Bytes(bad_anchor.begin(), bad_anchor.end()), "m0_anchor.map"), "-", "-"};
    {
        VolumeHandle h0 = imsm_open_volume(req);
        const Json &ex = h0.meta.at("excluded_inputs");
        REQUIRE(ex.size() == 1);
        CHECK(ex[0][0].as_int() == 0);
        CHECK(ex[0][1].as_string() == "member_metadata_unreadable");
        PartialRead p0 = h0.volume->read_partial(0, b.logical.size());
        CHECK(p0.failures.empty());
        CHECK(p0.data == b.logical);
    }
    std::vector<std::string> all_maps;
    for (int r = 0; r < 3; ++r)
        all_maps.push_back(tf.add(Bytes(bad_anchor.begin(), bad_anchor.end()), "m_all" + std::to_string(r) + ".map"));
    req.mapfiles = all_maps;
    try {
        imsm_open_volume(req);
        FAIL("expected a refusal");
    } catch (const Refusal &e) {
        CHECK(e.stage() == "imsm_placement_or_stream_construction");
        CHECK(std::string(e.what()).find("IMSMError: unreadable bytes inside the IMSM anchor at " +
                                         std::to_string(anchor) + " (+512)") != std::string::npos);
    }
}

/* ====================================================================== IMSM slot inference
 * Slot inference without identity context (--opt imsm_infer_slots=1; assemble(pds, true)). A port of
 * the extension's dissect.volume tests/imsm/test_imsm_infer.py. The volume content is a
 * real ext4 with metadata_csum made by mke2fs 1.47.0 (2 MiB, 1 KiB blocks, 4 groups, 134 inodes; deterministic
 * recipe: a fixture script in the evaluation repository, image sha256 28494009644e23d0...):
 * test/raid/data/imsm_ext4_csum_2m.runs holds its non-zero 64-byte runs ("EXT4RUNS", u64 size, u32
 * count, then per run u32 offset, u32 length, bytes), the same file as Dissect's
 * tests/imsm/data/ext4_csum_2m.runs. It is striped into a synthetic 3-member IMSM RAID5. */
namespace {

Bytes load_ext4_fixture() {
    Bytes raw = data_dir_file("imsm_ext4_csum_2m.runs");
    REQUIRE(raw.size() > 20);
    REQUIRE(std::string(raw.begin(), raw.begin() + 8) == "EXT4RUNS");
    uint64_t size = 0;
    for (int k = 0; k < 8; ++k)
        size |= uint64_t(raw[8 + k]) << (8 * k);
    uint32_t count = uint32_t(raw[16]) | uint32_t(raw[17]) << 8 | uint32_t(raw[18]) << 16 | uint32_t(raw[19]) << 24;
    Bytes buf(size, 0);
    size_t off = 20;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t o = uint32_t(raw[off]) | uint32_t(raw[off + 1]) << 8 | uint32_t(raw[off + 2]) << 16 | uint32_t(raw[off + 3]) << 24;
        uint32_t n = uint32_t(raw[off + 4]) | uint32_t(raw[off + 5]) << 8 | uint32_t(raw[off + 6]) << 16 | uint32_t(raw[off + 7]) << 24;
        memcpy(&buf[o], &raw[off + 8], n);
        off += 8 + n;
    }
    REQUIRE(buf.size() == 2u * 1024 * 1024);
    REQUIRE(mix::sha256_hex(std::string(buf.begin(), buf.end())) ==
            "28494009644e23d04dcd4f19c32afd6a243795bd64f076f54c7c289951173838");
    return buf;
}

/* stripe(): member images indexed by disk-table RECORD holding `logical` as IMSM RAID5 (left-asym.) */
std::vector<Bytes> stripe_ext4(const Bytes &logical, std::vector<uint32_t> ords = {2, 0, 1}, int corrupt_parity_row = -1) {
    const size_t n = ords.size();
    MpbOpts o;
    o.chunk_sectors = 8;
    const size_t chunk = o.chunk_sectors * SECTOR;
    const size_t rows = logical.size() / (chunk * (n - 1));
    o.n_stripes = uint32_t(rows);
    std::vector<Bytes> slots(n, Bytes(rows * chunk + 64 * 1024, 0));
    size_t c = 0;
    for (size_t row = 0; row < rows; ++row) {
        size_t pd = (n - 1) - row % n;
        Bytes parity(chunk, 0);
        for (size_t i = 0; i < n - 1; ++i) {
            size_t dd = i < pd ? i : i + 1;
            memcpy(&slots[dd][row * chunk], &logical[c * chunk], chunk);
            for (size_t k = 0; k < chunk; ++k)
                parity[k] ^= logical[c * chunk + k];
            ++c;
        }
        if (int(row) == corrupt_parity_row)
            parity[17] ^= 0x01;
        memcpy(&slots[pd][row * chunk], parity.data(), chunk);
    }
    std::vector<std::string> serials(DEFAULT_SERIALS.begin(), DEFAULT_SERIALS.begin() + n);
    Bytes mpb = mpb_bytes(serials, ords, o);
    std::vector<Bytes> by_record(n);
    for (size_t s = 0; s < n; ++s) {
        Bytes img = slots[s];
        place_mpb(img, mpb);
        by_record[ords[s]] = img;
    }
    return by_record;
}

const int TRUE_SLOT_OF_RECORD[3] = {1, 2, 0}; /* ords (2, 0, 1): record r sits in slot TRUE_SLOT_OF_RECORD[r] */

std::vector<PhysicalDisk> pds_plain(const std::vector<Bytes> &imgs) {
    std::vector<PhysicalDisk> v;
    for (size_t i = 0; i < imgs.size(); ++i)
        v.push_back(pd_of(imgs[i], "img" + std::to_string(i)));
    return v;
}

int slot_of_member(const ImsmVirtualDisk &ivd, size_t member) {
    for (const auto &kv : ivd.member_of_slot)
        if (kv.second == member)
            return kv.first;
    return -1;
}

const char *const NO_ID =
    "IMSMError: cannot place an IMSM member: the MPB is the same on every member and names no member "
    "(disk table serials ['B3X8T1W60D', 'H5N4C2Z77F', 'K7R2M9Q41P']); supply serials= (the drive serial "
    "recorded at acquisition) or slots=";

} // namespace

TEST_CASE("imsm infer: the ext4 fixture's checksums all verify", "[imsm][imsminfer]") {
    Bytes ext4 = load_ext4_fixture();
    BufferSource src(ext4);
    infer::Ext4Result r = infer::ext4_checks(src);
    CHECK(r.sb_verified);
    CHECK(r.failed == 0);
    CHECK(r.attempted == 163);
    CHECK(r.passed == 163);
    CHECK(r.kinds["inode"] == std::make_pair(134LL, 134LL));
    /* crc32c_raw is Linux crc32c(seed, buf): ~crc32c_std(buf) with seed ~0 */
    const char *t = "123456789";
    CHECK((~infer::crc32c_raw(0xFFFFFFFFu, reinterpret_cast<const uint8_t *>(t), 9)) == 0xE3069283u);
}

TEST_CASE("imsm infer: without the flag the refusal is unchanged", "[imsm][imsminfer]") {
    auto imgs = stripe_ext4(load_ext4_fixture());
    CHECK(err_of([&] { assemble(pds_plain(imgs)); }) == NO_ID);
    CHECK(err_of([&] { assemble(pds_plain(imgs), false); }) == NO_ID);
}

TEST_CASE("imsm infer: 3 of 3 in every order, uniquely", "[imsm][imsminfer]") {
    Bytes ext4 = load_ext4_fixture();
    auto imgs = stripe_ext4(ext4);
    std::vector<int> order = {0, 1, 2};
    do {
        INFO("order " << order[0] << order[1] << order[2]);
        auto confs = assemble(pds_plain({imgs[order[0]], imgs[order[1]], imgs[order[2]]}), true);
        const ImsmVirtualDisk &ivd = one_vd(confs);
        const infer::Record &rec = confs[0].slot_inference;
        REQUIRE(confs[0].has_inference);
        CHECK(rec.accepted);
        CHECK(rec.candidates.size() == 6);
        int nc = 0;
        for (const auto &c : rec.candidates)
            nc += c.consistent ? 1 : 0;
        CHECK(nc == 1);
        CHECK(rec.parity.attempted);
        CHECK(rec.parity.ok);
        CHECK(rec.parity.rows_checked == 64);
        for (size_t i = 0; i < 3; ++i) {
            CHECK(rec.slots[i] == TRUE_SLOT_OF_RECORD[order[i]]);
            CHECK(slot_of_member(ivd, i) == TRUE_SLOT_OF_RECORD[order[i]]);
        }
        SourcePtr st = stream_or_skip(ivd.vd);
        PartialRead pr = st->read_partial(0, ext4.size());
        CHECK(pr.failures.empty());
        CHECK(pr.data == ext4);
        Json j = rec.json();
        CHECK(j.at("slot_source").as_string() == "reader_inferred");
        CHECK(j.at("method").as_string() == "ext4_metadata_csum_unique+raid5_parity_consistency");
        CHECK(j.at("slot_of_input").at("0").as_int() == TRUE_SLOT_OF_RECORD[order[0]]);
    } while (std::next_permutation(order.begin(), order.end()));
}

TEST_CASE("imsm infer: 2 of 3 inferred and reconstructed", "[imsm][imsminfer]") {
    Bytes ext4 = load_ext4_fixture();
    auto imgs = stripe_ext4(ext4);
    for (int missing = 0; missing < 3; ++missing) {
        INFO("missing record " << missing);
        std::vector<int> keep;
        for (int r = 0; r < 3; ++r)
            if (r != missing)
                keep.push_back(r);
        auto confs = assemble(pds_plain({imgs[keep[0]], imgs[keep[1]]}), true);
        const infer::Record &rec = confs[0].slot_inference;
        CHECK(rec.accepted);
        CHECK(rec.slots == std::vector<int>({TRUE_SLOT_OF_RECORD[keep[0]], TRUE_SLOT_OF_RECORD[keep[1]]}));
        CHECK(!rec.parity.attempted);
        CHECK(rec.parity.skip_reason == "1 of 3 slots absent: no redundancy left to check");
        PartialRead pr = stream_or_skip(one_vd(confs).vd)->read_partial(0, ext4.size());
        CHECK(pr.failures.empty());
        CHECK(pr.data == ext4);
    }
}

TEST_CASE("imsm infer: 1 of 3 is refused (the alternatives read nothing that contradicts them)", "[imsm][imsminfer]") {
    Bytes ext4 = load_ext4_fixture();
    auto imgs = stripe_ext4(ext4);
    for (int r = 0; r < 3; ++r) {
        INFO("survivor record " << r);
        std::string e = err_of([&] { assemble(pds_plain({imgs[r]}), true); });
        if (TRUE_SLOT_OF_RECORD[r] == 0)
            CHECK(e == std::string(NO_ID) + "; slot inference refused: 3 assignments tried, 1 consistent (superblock "
                                            "verifies and no attempted ext4 metadata checksum fails); not every other "
                                            "assignment is contradicted: [[1], [2]] fail no checksum (nothing they can "
                                            "read disagrees)");
        else
            CHECK(e == std::string(NO_ID) + "; slot inference refused: 3 assignments tried, 0 consistent (superblock "
                                            "verifies and no attempted ext4 metadata checksum fails); no verified assignment");
    }
}

namespace {
/* a Source whose every byte is unreadable (a missing slot past the limit) */
class GoneSource : public Source {
  public:
    explicit GoneSource(uint64_t n) : m_n(n) {}
    uint64_t size() const override { return m_n; }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead pr;
        pr.data.assign(len, 0);
        pr.failures.push_back({off, len, "missing"});
        return pr;
    }

  private:
    uint64_t m_n;
};
} // namespace

TEST_CASE("imsm infer: an uncontradicted alternative refuses (the parity-aliasing hazard)", "[imsm][imsminfer]") {
    Bytes ext4 = load_ext4_fixture();
    SourcePtr flat = std::make_shared<BufferSource>(ext4);
    SourcePtr zero = std::make_shared<BufferSource>(Bytes(ext4.size(), 0));
    SourcePtr gone = std::make_shared<GoneSource>(ext4.size());
    std::map<int, SourcePtr> by_slot = {{0, flat}, {1, gone}, {2, zero}};
    auto open = [&](const std::vector<int> &slots) { return by_slot.at(slots[0]); };
    auto no_parity = []() { return infer::Parity(); };
    infer::Record rec = infer::infer_slots(1, 3, Level::RAID5, open, ext4.size(), no_parity);
    REQUIRE(rec.candidates.size() == 3);
    CHECK(rec.candidates[0].consistent);
    CHECK(!rec.accepted);
    CHECK(rec.reason == "3 assignments tried, 1 consistent (superblock verifies and no attempted ext4 metadata checksum "
                        "fails); not every other assignment is contradicted: [[1]] fail no checksum (nothing they can "
                        "read disagrees)");
    by_slot[1] = zero; /* the alternative contradicted instead: accepted */
    infer::Record ok = infer::infer_slots(1, 3, Level::RAID5, open, ext4.size(), no_parity);
    CHECK(ok.accepted);
    CHECK(ok.slots == std::vector<int>({0}));
}

TEST_CASE("imsm infer: not ext4, parity inconsistent, partial identity", "[imsm][imsminfer]") {
    Built b = build_raid5();
    CHECK(err_of([&] { assemble(pds_plain(b.by_record), true); }).find(
              "; slot inference refused: 6 assignments tried, 0 consistent") != std::string::npos);
    Bytes ext4 = load_ext4_fixture();
    auto bad = stripe_ext4(ext4, {2, 0, 1}, 5);
    CHECK(err_of([&] { assemble(pds_plain(bad), true); }) ==
          std::string(NO_ID) + "; slot inference refused: 6 assignments tried, 1 consistent (superblock verifies and no "
                               "attempted ext4 metadata checksum fails); parity inconsistent on 1 of 64 stripe rows "
                               "(first inconsistent stripe row 5)");
    auto imgs = stripe_ext4(ext4);
    std::string s0 = DEFAULT_SERIALS[0];
    std::vector<PhysicalDisk> mixed = {pd_of(imgs[0], "a", &s0), pd_of(imgs[1], "b"), pd_of(imgs[2], "c")};
    std::string e = err_of([&] { assemble(mixed, true); });
    CHECK(e.rfind("IMSMError: cannot place an IMSM member", 0) == 0);
    CHECK(e.find("slot inference") == std::string::npos);
    /* identity supplied: the flag changes nothing */
    auto confs = assemble(pds_by_serial(imgs, DEFAULT_SERIALS), true);
    CHECK(!confs[0].has_inference);
    CHECK(stream_or_skip(one_vd(confs).vd)->read_partial(0, ext4.size()).data == ext4);
}

TEST_CASE("imsm infer: ambiguous candidates and RAID1 are refused", "[imsm][imsminfer]") {
    Bytes ext4 = load_ext4_fixture();
    auto flat = std::make_shared<BufferSource>(ext4);
    auto zero = std::make_shared<BufferSource>(Bytes(ext4.size(), 0));
    auto open = [&](const std::vector<int> &slots) -> SourcePtr {
        return (slots[0] == 0 || slots[0] == 1) ? SourcePtr(flat) : SourcePtr(zero);
    };
    auto no_parity = []() { return infer::Parity(); };
    infer::Record rec = infer::infer_slots(2, 3, Level::RAID5, open, ext4.size(), no_parity);
    CHECK(!rec.accepted);
    CHECK(rec.reason == "6 assignments tried, 4 consistent (superblock verifies and no attempted ext4 metadata checksum "
                        "fails); ambiguous: [[0, 1], [0, 2], [1, 0], [1, 2]]");
    infer::Record r1 = infer::infer_slots(2, 2, Level::RAID1, open, ext4.size(), no_parity);
    CHECK(!r1.accepted);
    CHECK(r1.candidates.empty());
}

TEST_CASE("imsm infer: open_volume with --opt imsm_infer_slots=1", "[imsm][imsminfer]") {
    Bytes ext4 = load_ext4_fixture();
    auto imgs = stripe_ext4(ext4);
    TempFiles tf;
    Request req;
    req.format = "imsm";
    req.volume_mode = true;
    req.past_limit = true;
    for (int r = 0; r < 3; ++r) {
        req.images.push_back(tf.add(imgs[r], "x" + std::to_string(r)));
        req.mapfiles.push_back("-");
    }
    try {
        imsm_open_volume(req);
        FAIL("no refusal");
    } catch (const Refusal &e) {
        CHECK(std::string(e.what()) == NO_ID);
    }
    req.opts["imsm_infer_slots"] = "1";
    VolumeHandle h = imsm_open_volume(req);
    const Json &m = h.meta;
    CHECK(m.at("refused").as_bool() == false);
    const Json &si = m.at("slot_inference");
    CHECK(si.at("accepted").as_bool());
    CHECK(si.at("slot_source").as_string() == "reader_inferred");
    for (int r = 0; r < 3; ++r) {
        CHECK(m.at("slot_of_input").at(req.images[r]).as_int() == TRUE_SLOT_OF_RECORD[r]);
        CHECK(m.at("member_identity")[r].at("slot_source").as_string() == "reader_inferred");
    }
    PartialRead pr = h.volume->read_partial(0, ext4.size());
    CHECK(pr.failures.empty());
    CHECK(pr.data == ext4);
}

TEST_CASE("imsm infer: corpus 3 of 3 (RAID_CORPUS; skipped when unset)", "[imsm][imsminfer]") {
    const char *c = getenv("RAID_CORPUS");
    if (!c || !*c) {
        WARN("RAID_CORPUS unset: corpus test skipped");
        return;
    }
    struct Case {
        const char *tier;
        std::vector<int> slots;
    };
    for (const Case &k : {Case{"clean", {2, 0, 1}}, Case{"clean_realistic", {1, 0, 2}}}) {
        INFO(k.tier);
        Request req;
        req.format = "imsm";
        req.volume_mode = true;
        req.past_limit = true;
        for (int i = 0; i < 3; ++i) {
            req.images.push_back(std::string(c) + "/c2_mdadm_imsm_raid5_scsiserial/" + k.tier + "/disk" + std::to_string(i) + ".raw");
            req.mapfiles.push_back("-");
        }
        req.opts["imsm_infer_slots"] = "1";
        VolumeHandle h = imsm_open_volume(req);
        const Json &si = h.meta.at("slot_inference");
        CHECK(si.at("accepted").as_bool());
        for (int i = 0; i < 3; ++i)
            CHECK(si.at("slots")[i].as_int() == k.slots[i]);
        CHECK(si.at("parity").at("ok").as_bool());
    }
}
