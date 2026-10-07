/* Mixed member sets ([mix]).
 *
 * Two arrays of the same configuration handed to the reader together must never be served as one
 * (the reader's member-set rules). Synthetic arrays, built in memory and written to temp files under
 * $RAID_TEST_TMPDIR (default ./raid_test_tmp), removed afterwards:
 *   md     distinct set_uuids (refuse / select), the same set_uuid (role collision; the substitute
 *          mix A0+A1+B2 refused by the parity sample; a genuine set with one bad stripe is not),
 *          the replaced-disk case (event-margin exclusion kept, device_uuid named);
 *   others see the per-format sections below.
 */
#include "catch.hpp"

#include "tsk/raid/backend.hpp"
#include "tsk/raid/member.hpp"
#include "tsk/raid/mix_identity.hpp"
#include "tsk/raid/raidstreams.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <optional>
#include <string>
#include <vector>

using namespace tsk_raid;

namespace {

std::string tmpdir() {
    const char *e = std::getenv("RAID_TEST_TMPDIR");
    std::string d = e && *e ? e : "raid_test_tmp";
    std::string cmd = "mkdir -p '" + d + "'";
    REQUIRE(std::system(cmd.c_str()) == 0);
    return d;
}

void write_file(const std::string &path, const std::vector<uint8_t> &data) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
}

struct TempFiles {
    std::vector<std::string> paths;
    ~TempFiles() {
        for (const auto &p : paths)
            std::remove(p.c_str());
    }
    std::string add(const std::string &p, const std::vector<uint8_t> &data) {
        write_file(p, data);
        paths.push_back(p);
        return p;
    }
};

void put32(std::vector<uint8_t> &b, size_t o, uint32_t v) {
    for (int i = 0; i < 4; i++)
        b[o + i] = static_cast<uint8_t>(v >> (8 * i));
}
void put64(std::vector<uint8_t> &b, size_t o, uint64_t v) {
    for (int i = 0; i < 8; i++)
        b[o + i] = static_cast<uint8_t>(v >> (8 * i));
}

std::vector<uint8_t> pattern(size_t n, uint32_t seed) {
    std::vector<uint8_t> v(n);
    uint32_t x = seed * 2654435761u + 1;
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        v[i] = static_cast<uint8_t>(x);
    }
    return v;
}

/* Result of a refused open: the reason and the identity meta it carries. */
struct Refused {
    bool refused = false;
    std::string reason;
    Json meta;
};
Refused refusal_of(const std::function<void()> &f) {
    Refused r;
    try {
        f();
    } catch (const mix::MemberSetError &e) {
        r.refused = true;
        r.reason = e.what();
        r.meta = e.info().json();
    }
    return r;
}

/* ------------------------------------------------------------------ md */

struct MdSb {
    uint32_t raid_disks = 3;
    uint32_t chunk_sectors = 16;
    uint64_t sectors = 0; /* component = data size, sectors */
    uint32_t role = 0;
    uint64_t events = 10;
    uint8_t set_uuid_seed = 1;
    uint8_t dev_uuid_seed = 1;
};

/* member image: 1.2 superblock at 4 KiB, data area at sector 16 (RAID5 left-symmetric) */
std::vector<uint8_t> md_member(const MdSb &s, const std::vector<uint8_t> &area) {
    const uint64_t data_offset = 16;
    std::vector<uint8_t> b(static_cast<size_t>((data_offset + s.sectors) * 512), 0);
    const size_t o = 4096;
    put32(b, o + 0, 0xa92b4efc);
    put32(b, o + 4, 1);
    for (int i = 0; i < 16; i++)
        b[o + 16 + i] = static_cast<uint8_t>(s.set_uuid_seed * 17 + i);
    std::memcpy(&b[o + 32], "mix:md", 6);
    put32(b, o + 72, 5);
    put32(b, o + 76, 2);
    put64(b, o + 80, s.sectors);
    put32(b, o + 88, s.chunk_sectors);
    put32(b, o + 92, s.raid_disks);
    put64(b, o + 128, data_offset);
    put64(b, o + 136, s.sectors);
    put64(b, o + 144, 8);
    put32(b, o + 160, s.role);
    for (int i = 0; i < 16; i++)
        b[o + 168 + i] = static_cast<uint8_t>(s.dev_uuid_seed * 31 + s.role * 16 + i);
    put64(b, o + 200, s.events);
    put32(b, o + 220, s.raid_disks);
    for (uint32_t i = 0; i < s.raid_disks; i++)
        b[o + 256 + 2 * i] = static_cast<uint8_t>(i);
    std::copy(area.begin(), area.end(), b.begin() + static_cast<size_t>(data_offset * 512));
    return b;
}

/* 3-member RAID5 left-symmetric: row r has P on disk 2 - r % 3, data slot k on (pd+1+k) % 3 */
struct R5 {
    std::vector<uint8_t> logical;
    std::vector<std::vector<uint8_t>> areas;
};
R5 make_r5(size_t chunk, size_t rows, uint32_t seed) {
    R5 r;
    r.logical = pattern(chunk * rows * 2, seed);
    r.areas.assign(3, std::vector<uint8_t>(chunk * rows, 0));
    for (size_t row = 0; row < rows; row++) {
        const int pd = 2 - static_cast<int>(row % 3);
        for (int k = 0; k < 2; k++) {
            const int d = (pd + 1 + k) % 3;
            std::copy(r.logical.begin() + (row * 2 + k) * chunk, r.logical.begin() + (row * 2 + k + 1) * chunk,
                      r.areas[d].begin() + row * chunk);
            for (size_t i = 0; i < chunk; i++)
                r.areas[pd][row * chunk + i] ^= r.logical[(row * 2 + k) * chunk + i];
        }
    }
    return r;
}

Request md_request(const std::vector<std::string> &images) {
    Request r;
    r.format = "md";
    r.images = images;
    r.mapfiles.assign(images.size(), "-");
    r.volume_mode = true;
    r.past_limit = true;
    return r;
}

const size_t CHUNK = 8192, ROWS = 24;

struct MdPair {
    TempFiles tf;
    R5 a, b;
    std::vector<std::string> A, B; /* member images per role */
};

/* A and B: two RAID5 arrays of the same geometry; B's set_uuid seed and device_uuid seed given */
void make_md_pair(MdPair &p, uint8_t b_set_seed, uint8_t b_dev_seed, uint64_t a_events = 10, uint64_t b_events = 10) {
    const std::string d = tmpdir();
    p.a = make_r5(CHUNK, ROWS, 5);
    p.b = make_r5(CHUNK, ROWS, 9);
    for (uint32_t m = 0; m < 3; m++) {
        MdSb s;
        s.sectors = CHUNK * ROWS / 512;
        s.chunk_sectors = CHUNK / 512;
        s.role = m;
        s.events = a_events;
        p.A.push_back(p.tf.add(d + "/mix_mdA" + std::to_string(m) + ".bin", md_member(s, p.a.areas[m])));
        s.set_uuid_seed = b_set_seed;
        s.dev_uuid_seed = b_dev_seed;
        s.events = b_events;
        p.B.push_back(p.tf.add(d + "/mix_mdB" + std::to_string(m) + ".bin", md_member(s, p.b.areas[m])));
    }
}

std::string md_id(uint8_t seed) {
    /* md:<the 16 stored set_uuid bytes, hex> (Dissect: set_uuid.bytes_le.hex()) */
    uint8_t u[16];
    for (int i = 0; i < 16; i++)
        u[i] = static_cast<uint8_t>(seed * 17 + i);
    return "md:" + mix::hex_bytes(u, 16);
}

} // namespace

TEST_CASE("mix md: two arrays with distinct set_uuids are refused, or split by --opt configuration", "[mix]") {
    MdPair p;
    make_md_pair(p, 2, 2);
    std::vector<std::string> all = {p.B[1], p.A[0], p.B[0], p.A[2], p.B[2], p.A[1]};
    Refused r = refusal_of([&] { md_open_volume(md_request(all)); });
    REQUIRE(r.refused);
    std::string ida = md_id(1), idb = md_id(2);
    std::string lo = std::min(ida, idb), hi = std::max(ida, idb);
    CHECK(r.reason == "multiple_configurations(n=2: " + lo + ", " + hi + ")");
    CHECK(r.meta.at("n_configurations").as_uint() == 2);
    CHECK(r.meta.at("refused").as_bool());
    CHECK(r.meta.at("selected_configuration_id").is_null());
    CHECK(r.meta.at("member_identity").size() == 6);

    Request q = md_request(all);
    q.opts["configuration"] = ida;
    VolumeHandle h = md_open_volume(q);
    CHECK(h.meta.at("selected_configuration_id").as_string() == ida);
    CHECK(h.meta.at("configuration_selected_by").as_string() == "caller");
    const Json &ex = h.meta.at("excluded_inputs");
    REQUIRE(ex.size() == 3);
    CHECK(ex[0][0].as_int() == 0);
    CHECK(ex[0][1].as_string() == "other_configuration(" + idb + ")");
    PartialRead pr = h.volume->read_partial(0, static_cast<size_t>(h.volume->size()));
    CHECK(pr.failures.empty());
    CHECK(pr.data == p.a.logical);
    CHECK(h.meta.at("parity_sample").at("verdict").as_string() == "consistent");
    CHECK(h.meta.at("parity_sample").at("inconsistent").as_uint() == 0);

    q.opts["configuration"] = "md:00";
    Refused nf = refusal_of([&] { md_open_volume(q); });
    CHECK(nf.reason == "configuration_not_found(md:00; present: " + lo + ", " + hi + ")");

    /* one array alone: only_one, nothing excluded */
    VolumeHandle hb = md_open_volume(md_request(p.B));
    CHECK(hb.meta.at("configuration_selected_by").as_string() == "only_one");
    CHECK(hb.meta.at("excluded_inputs").size() == 0);
    CHECK(hb.meta.at("refused").as_bool() == false);
}

TEST_CASE("mix md: the same set_uuid — a role claimed twice is refused; the substitute mix is refused by the parity sample", "[mix]") {
    MdPair p;
    make_md_pair(p, 1, 2);
    Refused r = refusal_of([&] { md_open_volume(md_request({p.A[0], p.A[1], p.A[2], p.B[0], p.B[1], p.B[2]})); });
    REQUIRE(r.refused);
    CHECK(r.reason.rfind("slot_claimed_twice(role 0: inputs 0 (device_uuid ", 0) == 0);
    CHECK(r.reason.find("events 10), 3 (device_uuid ") != std::string::npos);

    /* A0 + A1 + B2: every role once, the IDs agree, but B2 is not A's member */
    Refused s = refusal_of([&] { md_open_volume(md_request({p.A[0], p.A[1], p.B[2]})); });
    REQUIRE(s.refused);
    CHECK(s.reason == "member_set_parity_inconsistent(24 of 24 sampled nonzero stripes)");
    CHECK(s.meta.at("parity_sample").at("sampled").as_uint() == 24);

    /* within the margin but one event apart: still two disks in one slot */
    MdPair p2;
    make_md_pair(p2, 1, 2, 10, 9);
    Refused r2 = refusal_of([&] { md_open_volume(md_request({p2.A[0], p2.A[1], p2.A[2], p2.B[0]})); });
    CHECK(r2.reason.rfind("slot_claimed_twice(role 0: ", 0) == 0);
}

TEST_CASE("mix md: the replaced-disk case keeps the event-margin exclusion and names the device_uuid; a genuine set with one bad stripe is served", "[mix]") {
    MdPair p;
    make_md_pair(p, 1, 2, 10, 7); /* B's copy of role 2 is three events behind A */
    VolumeHandle h = md_open_volume(md_request({p.A[0], p.A[1], p.A[2], p.B[2]}));
    const Json &ex = h.meta.at("md_excluded_members");
    REQUIRE(ex.size() == 1);
    CHECK(ex[0].at("reason").as_string().rfind("superseded_duplicate(events 7 <= 10, device_uuid ", 0) == 0);
    REQUIRE(h.meta.at("excluded_inputs").size() == 1);
    CHECK(h.meta.at("excluded_inputs")[0][0].as_int() == 3);
    PartialRead pr = h.volume->read_partial(0, static_cast<size_t>(h.volume->size()));
    CHECK(pr.data == p.a.logical);

    /* one corrupted stripe on a genuine set: x = 1, not refused */
    TempFiles tf;
    std::vector<uint8_t> bad = p.a.areas[1];
    for (size_t i = 0; i < 64; i++)
        bad[5 * CHUNK + i] ^= 0x5a;
    MdSb s;
    s.sectors = CHUNK * ROWS / 512;
    s.chunk_sectors = CHUNK / 512;
    s.role = 1;
    std::string b1 = tf.add(tmpdir() + "/mix_md_bad1.bin", md_member(s, bad));
    VolumeHandle g = md_open_volume(md_request({p.A[0], b1, p.A[2]}));
    CHECK(g.meta.at("parity_sample").at("nonzero").as_uint() == 24);
    CHECK(g.meta.at("parity_sample").at("inconsistent").as_uint() == 1);
    CHECK(g.meta.at("parity_sample").at("verdict").as_string() == "locally_inconsistent");

    /* a degraded set is not checkable */
    VolumeHandle dg = md_open_volume(md_request({p.A[0], p.A[2]}));
    CHECK(dg.meta.at("parity_sample").at("verdict").as_string() == "not_checkable(roles missing: [1])");
    CHECK(dg.meta.at("parity_sample").at("sampled").is_null());

    /* an input without an md superblock (MD(..., tolerate_unlabeled=True)): unlabeled, never read */
    std::string blank = tf.add(tmpdir() + "/mix_md_blank.bin", std::vector<uint8_t>(CHUNK * ROWS + 8192, 0));
    VolumeHandle ub = md_open_volume(md_request({p.A[0], blank, p.A[2]}));
    REQUIRE(ub.meta.at("excluded_inputs").size() == 1);
    CHECK(ub.meta.at("excluded_inputs")[0][0].as_int() == 1);
    CHECK(ub.meta.at("excluded_inputs")[0][1].as_string() == "unlabeled_unplaced");
    CHECK(ub.meta.at("member_identity")[1].at("configuration_id").is_null());
    PartialRead upr = ub.volume->read_partial(0, static_cast<size_t>(ub.volume->size()));
    CHECK(upr.data == p.a.logical);
    Refused nomd = refusal_of([&] {
        try {
            md_open_volume(md_request({blank}));
        } catch (const mix::MemberSetError &) {
            throw;
        } catch (const Refusal &r) {
            CHECK(std::string(r.what()).find("File-like object is not an MD device") != std::string::npos);
        }
    });
    CHECK(!nomd.refused);
}

/* ------------------------------------------------------------------ ZFS / dRAID selection */

namespace {

mix::ZfsLabel zlabel(uint64_t pool, uint64_t top, int slot, uint64_t txg, int n = 4, uint64_t kid_base = 1000) {
    mix::ZfsLabel l;
    l.readable = true;
    l.pool_guid = pool;
    l.top_guid = top;
    l.guid = kid_base + uint64_t(slot);
    l.txg = txg;
    for (int k = 0; k < n; k++)
        l.children.push_back({kid_base + uint64_t(k), int64_t(k)});
    return l;
}

struct ZRun {
    bool refused = false;
    std::string reason;
    mix::ZfsSelection sel;
    mix::Info info;
};
ZRun zrun(const std::vector<mix::ZfsLabel> &labels, std::optional<std::string> cfg = std::nullopt,
          bool by_id = false, std::vector<int> ids = {}) {
    ZRun r;
    try {
        r.sel = mix::zfs_select_members(labels, cfg, by_id, ids, r.info);
    } catch (const mix::MemberSetError &e) {
        r.refused = true;
        r.reason = e.what();
        r.info = e.info();
    }
    return r;
}

std::string excl(const mix::Info &i, int input) {
    for (const auto &e : i.excluded)
        if (e.first == input)
            return e.second;
    return "";
}

} // namespace

TEST_CASE("mix zfs: two pools are refused or split; a foreign / incomplete member is excluded, never placed", "[mix]") {
    const uint64_t PA = 0xAAAA, TA = 0x7A, PB = 0xBBBB, TB = 0x7B;
    const std::string IA = "zfs:000000000000aaaa/000000000000007a", IB = "zfs:000000000000bbbb/000000000000007b";
    std::vector<mix::ZfsLabel> two;
    for (int s = 0; s < 4; s++)
        two.push_back(zlabel(PA, TA, s, 19));
    for (int s = 0; s < 4; s++)
        two.push_back(zlabel(PB, TB, s, 38, 4, 2000));
    ZRun r = zrun(two);
    REQUIRE(r.refused);
    CHECK(r.reason == "multiple_configurations(n=2: " + IA + ", " + IB + ")");
    ZRun c = zrun(two, IB);
    REQUIRE(!c.refused);
    CHECK(c.info.selected_by == std::optional<std::string>("caller"));
    CHECK(c.sel.roles.size() == 4);
    CHECK(c.sel.roles.at(0) == 4);
    CHECK(excl(c.info, 0) == "other_configuration(" + IA + ")");
    ZRun nf = zrun(two, std::string("zfs:00/00"));
    CHECK(nf.reason == "configuration_not_found(zfs:00/00; present: " + IA + ", " + IB + ")");

    /* same pool and top-level vdev, but the member's guid is not the anchor's child at its slot */
    std::vector<mix::ZfsLabel> f = {zlabel(PA, TA, 0, 20), zlabel(PA, TA, 1, 19), zlabel(PA, TA, 2, 19)};
    f[2].guid = 4242;
    f[2].children[2].guid = 4242; /* its own children list claims slot 2 */
    ZRun fr = zrun(f);
    REQUIRE(!fr.refused);
    CHECK(fr.sel.anchor == 0);
    CHECK(excl(fr.info, 2) == "foreign_member(input 2: guid 0000000000001092 != anchor 00000000000003ea)");
    CHECK(!fr.sel.roles.count(2));

    /* a label without pool_guid: a mismatch, never skipped and never placed by elimination */
    std::vector<mix::ZfsLabel> m = {zlabel(PA, TA, 0, 19), zlabel(PA, TA, 1, 19), zlabel(PA, TA, 2, 19),
                                    zlabel(PA, TA, 3, 19)};
    m[3].pool_guid.reset();
    ZRun mr = zrun(m);
    REQUIRE(!mr.refused);
    CHECK(excl(mr.info, 3) == "foreign_member(input 3: pool_guid missing != anchor 000000000000aaaa)");
    CHECK(mr.sel.roles.size() == 3);
    CHECK(mr.info.placed_by_elimination.empty());
    CHECK(!mr.info.members[3].configuration_id);
}

TEST_CASE("mix zfs: a slot claimed twice is refused; elimination only for the sole unlabeled input and free slot", "[mix]") {
    const uint64_t P = 0xAAAA, T = 0x7A;
    std::vector<mix::ZfsLabel> dup = {zlabel(P, T, 0, 19), zlabel(P, T, 1, 19), zlabel(P, T, 1, 19)};
    ZRun d = zrun(dup);
    REQUIRE(d.refused);
    CHECK(d.reason == "slot_claimed_twice(slot 1: inputs 1, 2)");

    /* one unlabeled input, one free slot: placed, and disclosed */
    std::vector<mix::ZfsLabel> e = {zlabel(P, T, 0, 19), zlabel(P, T, 1, 19), mix::ZfsLabel(), zlabel(P, T, 3, 19)};
    ZRun er = zrun(e);
    REQUIRE(!er.refused);
    CHECK(er.sel.roles.at(2) == 2);
    REQUIRE(er.info.placed_by_elimination.size() == 1);
    CHECK(er.info.placed_by_elimination[0] == std::make_pair(int64_t(2), 2));
    CHECK(er.info.json().at("placed_by_elimination")[0][0].as_int() == 2);

    /* an unlabeled FOREIGN disk next to A's survivors with two free slots: not placed */
    std::vector<mix::ZfsLabel> u = {zlabel(P, T, 0, 19), zlabel(P, T, 1, 19), mix::ZfsLabel()};
    ZRun ur = zrun(u);
    REQUIRE(!ur.refused);
    CHECK(ur.info.placed_by_elimination.empty());
    CHECK(excl(ur.info, 2) == "unlabeled_unplaced");
    CHECK(ur.sel.roles.size() == 2);

    /* two unlabeled, two free slots: neither is placed */
    std::vector<mix::ZfsLabel> w = {zlabel(P, T, 0, 19), mix::ZfsLabel(), zlabel(P, T, 2, 19), mix::ZfsLabel()};
    ZRun wr = zrun(w);
    REQUIRE(!wr.refused);
    CHECK(excl(wr.info, 1) == "unlabeled_unplaced");
    CHECK(excl(wr.info, 3) == "unlabeled_unplaced");
    CHECK(wr.info.placed_by_elimination.empty());

    /* own guid absent from its own children, present in the anchor's: placed by the anchor's list */
    std::vector<mix::ZfsLabel> a = {zlabel(P, T, 0, 20), zlabel(P, T, 1, 19)};
    a[1].children[1].guid = 9; /* its own copy of children[] lost its entry */
    ZRun ar = zrun(a);
    REQUIRE(!ar.refused);
    CHECK(ar.sel.roles.at(1) == 1);
    CHECK(!ar.info.members[1].slot);

    /* dRAID: the slot is the child's id, inputs are named by image index */
    std::vector<mix::ZfsLabel> dr = {zlabel(P, T, 0, 19), zlabel(P, T, 1, 19), zlabel(P, T, 1, 19)};
    ZRun drr = zrun(dr, std::nullopt, true, {0, 3, 4});
    CHECK(drr.reason == "slot_claimed_twice(slot 1: inputs 3, 4)");

    /* nothing readable; labels without any pool identity */
    CHECK_THROWS_WITH(mix::zfs_select_members({mix::ZfsLabel(), mix::ZfsLabel()}, std::nullopt, false, {}, d.info),
                      "no member carried a readable vdev label; the pool geometry is unknown");
    std::vector<mix::ZfsLabel> none = {zlabel(P, T, 0, 19)};
    none[0].pool_guid.reset();
    CHECK(zrun(none).reason == "no_configuration(1 labeled inputs, none with pool_guid and top_guid)");
}

/* ------------------------------------------------------------------ LVM */

namespace {

void l32(std::vector<uint8_t> &b, size_t o, uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b[o + i] = (v >> (8 * i)) & 0xFF;
}
void l64(std::vector<uint8_t> &b, size_t o, uint64_t v) {
    for (int i = 0; i < 8; ++i)
        b[o + i] = (v >> (8 * i)) & 0xFF;
}
const uint64_t LDATA_OFF = 1048576;
const int64_t LEXT_SECTORS = 8;
const uint64_t LEXT = LEXT_SECTORS * 512;

/* an LVM2 PV (test_lvm.cpp's layout): label in sector 1, data area at 1 MiB, metadata at 4096+512 */
std::vector<uint8_t> pv_image(const std::string &uuid32, const std::string &text, uint64_t n_ext) {
    std::vector<uint8_t> b(LDATA_OFF + n_ext * LEXT, 0);
    size_t L = 512;
    std::memcpy(b.data() + L, "LABELONE", 8);
    l64(b, L + 8, 1);
    l32(b, L + 20, 32);
    std::memcpy(b.data() + L + 24, "LVM2 001", 8);
    size_t p = L + 32;
    std::memcpy(b.data() + p, uuid32.data(), 32);
    l64(b, p + 32, b.size());
    p += 40;
    l64(b, p, LDATA_OFF);
    p += 32;
    l64(b, p, 4096);
    l64(b, p + 8, 1044480);
    std::memcpy(b.data() + 4096 + 4, " LVM2 x[5A%r0N*>", 16);
    l32(b, 4096 + 20, 1);
    l64(b, 4096 + 24, 4096);
    l64(b, 4096 + 32, 1044480);
    l64(b, 4096 + 40, 512);
    l64(b, 4096 + 48, text.size() + 1);
    l32(b, 4096 + 56, 0x1234);
    std::memcpy(b.data() + 4096 + 512, text.data(), text.size());
    return b;
}
std::string luuid(int i) { return "aaaaaaaabbbbccccddddeeeeeeee000" + std::to_string(i); }
std::string ldashed(int i) { return "aaaaaa-aabb-bbcc-ccdd-ddee-eeee-ee000" + std::to_string(i); }

/* a raid5 VG over n PVs (the PV uuids are the same for every VG id: pinned, as in the corpus) */
std::string lvg_text(const std::string &vgid, int seqno, int n = 3) {
    std::string t = "vg0 {\nid = \"" + vgid + "\"\nseqno = " + std::to_string(seqno) +
                    "\nformat = \"lvm2\"\nstatus = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\nflags = []\nextent_size = " +
                    std::to_string(LEXT_SECTORS) + "\nmax_lv = 0\nmax_pv = 0\nmetadata_copies = 0\n\nphysical_volumes {\n";
    for (int i = 0; i < n; ++i)
        t += "\npv" + std::to_string(i) + " {\nid = \"" + ldashed(i) + "\"\ndevice = \"/dev/vd" + char('c' + i) +
             "\"\n\nstatus = [\"ALLOCATABLE\"]\nflags = []\ndev_size = 4194304\npe_start = 2048\npe_count = 511\n}\n";
    t += "}\n\nlogical_volumes {\n\nlv {\nid = \"LVID\"\nstatus = [\"READ\", \"WRITE\", \"VISIBLE\"]\nflags = []\n"
         "segment_count = 1\n\nsegment1 {\nstart_extent = 0\nextent_count = 32\n\ntype = \"raid5\"\n"
         "device_count = 3\nregion_size = 4096\nstripe_size = 16\n\nraids = [\n";
    for (int i = 0; i < n; ++i)
        t += "\"lv_rmeta_" + std::to_string(i) + "\", \"lv_rimage_" + std::to_string(i) + "\"" + (i + 1 < n ? ",\n" : "\n");
    t += "]\n}\n}\n";
    for (int i = 0; i < n; ++i) {
        t += "\nlv_rimage_" + std::to_string(i) + " {\nid = \"IMG" + std::to_string(i) +
             "\"\nstatus = [\"READ\", \"WRITE\"]\nflags = []\nsegment_count = 1\n\nsegment1 {\nstart_extent = 0\n"
             "extent_count = 16\n\ntype = \"striped\"\nstripe_count = 1\n\nstripes = [\n\"pv" + std::to_string(i) +
             "\", 1\n]\n}\n}\n";
        t += "\nlv_rmeta_" + std::to_string(i) + " {\nid = \"META" + std::to_string(i) +
             "\"\nstatus = [\"READ\", \"WRITE\"]\nflags = []\nsegment_count = 1\n\nsegment1 {\nstart_extent = 0\n"
             "extent_count = 1\n\ntype = \"striped\"\nstripe_count = 1\n\nstripes = [\n\"pv" + std::to_string(i) +
             "\", 0\n]\n}\n}\n";
    }
    t += "}\n\n}\n\ncontents = \"Text Format Volume Group\"\nversion = 1\n\ndescription = \"test\"\n";
    return t;
}

Request lvm_request(const std::vector<std::string> &images) {
    Request r;
    r.format = "lvm";
    r.images = images;
    r.mapfiles.assign(images.size(), "-");
    r.volume_mode = true;
    r.past_limit = true;
    return r;
}

} // namespace

TEST_CASE("mix lvm: two VGs with the same PV uuids are two configurations; the anchor's VG is read", "[mix]") {
    TempFiles tf;
    const std::string d = tmpdir();
    std::vector<std::string> A, B;
    for (int i = 0; i < 3; i++) {
        auto a = pv_image(luuid(i), lvg_text("VGID-A", 3), 40);
        a[LDATA_OFF + LEXT] = uint8_t(0xA0 + i);
        A.push_back(tf.add(d + "/mix_lvA" + std::to_string(i) + ".img", a));
        auto b = pv_image(luuid(i), lvg_text("VGID-B", 7), 40);
        b[LDATA_OFF + LEXT] = uint8_t(0xB0 + i);
        B.push_back(tf.add(d + "/mix_lvB" + std::to_string(i) + ".img", b));
    }
    Refused r = refusal_of([&] { lvm_open_volume(lvm_request({A[0], B[0], A[1], B[1], A[2], B[2]})); });
    REQUIRE(r.refused);
    CHECK(r.reason == "multiple_configurations(n=2: lvm:VGID-A, lvm:VGID-B)");
    CHECK(r.meta.at("member_identity")[1].at("member_id").as_string() == luuid(0));

    Request q = lvm_request({A[0], B[0], A[1], B[1], A[2], B[2]});
    q.opts["configuration"] = "lvm:VGID-B";
    VolumeHandle h = lvm_open_volume(q);
    CHECK(h.meta.at("selected_configuration_id").as_string() == "lvm:VGID-B");
    const Json &ex = h.meta.at("excluded_inputs");
    REQUIRE(ex.size() == 3);
    CHECK(ex[0][1].as_string() == "other_configuration(lvm:VGID-A)");
    CHECK(h.meta.at("member_identity")[3].at("slot").as_int() == 1);
    CHECK(h.meta.at("member_identity")[3].at("generation").as_int() == 7);
    PartialRead pr = h.volume->read_partial(0, 16);
    CHECK(pr.failures.empty());

    /* B's PV 2 substituted into A (same PV uuid, another VG): never attached by PV uuid alone */
    Refused s = refusal_of([&] { lvm_open_volume(lvm_request({A[0], A[1], B[2]})); });
    CHECK(s.reason == "multiple_configurations(n=2: lvm:VGID-A, lvm:VGID-B)");
    /* the same PV twice: a slot claimed twice */
    Refused t = refusal_of([&] { lvm_open_volume(lvm_request({A[0], A[1], A[2], A[1]})); });
    CHECK(t.reason == "slot_claimed_twice(slot 1: inputs 1, 3)");
    /* a PV whose own metadata does not parse: unlabeled, never attached */
    auto broken = pv_image(luuid(2), "%%%\n", 40);
    std::string bp = tf.add(d + "/mix_lvX2.img", broken);
    VolumeHandle u = lvm_open_volume(lvm_request({A[0], A[1], bp}));
    CHECK(u.meta.at("excluded_inputs")[0][1].as_string() == "unlabeled_unplaced");
    CHECK(u.meta.at("layers")[0].at("missing_legs_detail").size() == 1);
}

/* ------------------------------------------------------------------ corpus-gated (metadata only) */

namespace {

std::string corpus() {
    const char *e = std::getenv("RAID_CORPUS");
    if (e && *e)
        return e;
    return "corpus";
}
bool exists(const std::string &p) {
    std::ifstream f(p, std::ios::binary);
    return bool(f);
}
std::string disk(const std::string &variant, const std::string &tier, int i) {
    return corpus() + "/" + variant + "/" + tier + "/disk" + std::to_string(i) + ".raw";
}
Request vol_request(const std::string &fmt, const std::vector<std::string> &images) {
    Request r;
    r.format = fmt;
    r.images = images;
    r.mapfiles.assign(images.size(), "-");
    r.volume_mode = true;
    r.past_limit = true;
    return r;
}

} // namespace

TEST_CASE("mix ddf/imsm (corpus, metadata only): two containers are refused or split; one image twice claims a slot twice", "[mix]") {
    const std::string V = "c2_mdadm_ddf_raid5";
    if (!exists(disk(V, "clean", 0)) || !exists(disk(V, "clean_realistic", 0))) {
        WARN("corpus not found at " << corpus() << " (set RAID_CORPUS): skipped");
        return;
    }
    {
        Refused r = refusal_of([&] {
            ddf_open_volume(vol_request("ddf", {disk(V, "clean", 0), disk(V, "clean_realistic", 0), disk(V, "clean", 1),
                                                disk(V, "clean_realistic", 1), disk(V, "clean", 2),
                                                disk(V, "clean_realistic", 2)}));
        });
        REQUIRE(r.refused);
        CHECK(r.reason.rfind("multiple_configurations(n=2: ddf:4c696e75782d4d44deadbeef000000004b3d3b00", 0) == 0);
        Request q = vol_request("ddf", {disk(V, "clean", 0), disk(V, "clean_realistic", 0), disk(V, "clean", 1),
                                        disk(V, "clean_realistic", 1), disk(V, "clean", 2)});
        q.opts["configuration"] = "ddf:4c696e75782d4d44deadbeef000000004b3d3b00ff4314e7"; /* clean's (probe) */
        VolumeHandle h = ddf_open_volume(q);
        CHECK(h.meta.at("configuration_selected_by").as_string() == "caller");
        CHECK(h.meta.at("excluded_inputs").size() == 2);
        CHECK(h.meta.at("layers")[0].at("missing_roles").size() == 0);
        Refused t = refusal_of([&] {
            ddf_open_volume(vol_request("ddf", {disk(V, "clean", 0), disk(V, "clean", 1), disk(V, "clean", 2),
                                                disk(V, "clean", 1)}));
        });
        CHECK(t.reason.rfind("slot_claimed_twice(slot ", 0) == 0);
        CHECK(t.reason.find(": inputs 1, 3)") != std::string::npos);
    }
    const std::string I = "c2_mdadm_imsm_raid5";
    if (!exists(disk(I, "clean", 0)) || !exists(disk(I, "clean_realistic", 0)))
        return;
    {
        Request r = vol_request("imsm", {disk(I, "clean", 0), disk(I, "clean", 1), disk(I, "clean_realistic", 2)});
        r.slots = {0, 1, 2};
        Refused x = refusal_of([&] { imsm_open_volume(r); });
        CHECK(x.reason == "multiple_configurations(n=2: imsm:ca0dd607, imsm:d91558dc)");
        r.opts["configuration"] = "imsm:d91558dc";
        VolumeHandle h = imsm_open_volume(r);
        CHECK(h.meta.at("excluded_inputs")[0][1].as_string() == "other_configuration(imsm:ca0dd607)");
        CHECK(h.meta.at("layers")[0].at("missing_roles").size() == 1);
        Request t = vol_request("imsm", {disk(I, "clean", 0), disk(I, "clean", 1), disk(I, "clean", 2), disk(I, "clean", 0)});
        t.slots = {0, 1, 2, 0};
        Refused y = refusal_of([&] { imsm_open_volume(t); });
        CHECK(y.reason == "slot_claimed_twice(slot 0: inputs 0, 3)");
    }
}

TEST_CASE("mix snapraid (corpus): the parity member is the one whose ext4 UUID the content file names; two are refused", "[mix]") {
    const std::string S = "c5_snapraid";
    if (!exists(disk(S, "clean", 0)) || !exists(disk(S, "clean_realistic", 3))) {
        WARN("corpus not found at " << corpus() << ": skipped");
        return;
    }
    auto probe = [&](std::vector<std::string> images) {
        Request r = vol_request("snapraid", images);
        r.opts["probe_only"] = "1";
        return snapraid_open_volume(r);
    };
    VolumeHandle a = probe({disk(S, "clean", 0), disk(S, "clean", 1), disk(S, "clean", 2), disk(S, "clean", 3)});
    CHECK(a.meta.at("parity_uuid_match").as_bool());
    CHECK(a.meta.at("parity_image").as_int() == 3);
    CHECK(a.meta.at("n_configurations").as_int() == 1);
    /* A's data disks + A's and B's parity disks: the tiers pin the ext4 UUIDs, both match */
    Refused p = refusal_of([&] {
        probe({disk(S, "clean", 0), disk(S, "clean", 1), disk(S, "clean", 2), disk(S, "clean", 3),
               disk(S, "clean_realistic", 3)});
    });
    CHECK(p.reason == "slot_claimed_twice(parity: inputs 3, 4)");
    /* B's data disk 2 (no content file, the same pinned UUID as A's d2): one disk uuid, two members */
    Refused q = refusal_of([&] {
        probe({disk(S, "clean", 0), disk(S, "clean", 1), disk(S, "clean", 2), disk(S, "clean", 3),
               disk(S, "clean_realistic", 2)});
    });
    CHECK(q.reason == "slot_claimed_twice(disk d2: inputs 2, 4)");
    /* both tiers' content files: the same pinned uuid list, so the ID's /content: part splits them */
    Refused c = refusal_of([&] { probe({disk(S, "clean", 0), disk(S, "clean_realistic", 0)}); });
    CHECK(c.reason.rfind("multiple_configurations(n=2: snapraid:", 0) == 0);
    CHECK(c.reason.find("/content:") != std::string::npos);
    /* caller-selected: the other tier's carrier excluded, its pinned-uuid data disk claims d0 twice
     * only if it were used; here it is excluded as other_configuration */
    const std::string ida = a.meta.at("configuration_ids")[0].as_string();
    Request rq = vol_request("snapraid", {disk(S, "clean", 0), disk(S, "clean", 1), disk(S, "clean", 2),
                                          disk(S, "clean", 3), disk(S, "clean_realistic", 0)});
    rq.opts["probe_only"] = "1";
    rq.opts["configuration"] = ida;
    VolumeHandle sel = snapraid_open_volume(rq);
    CHECK(sel.meta.at("excluded_inputs")[0][0].as_int() == 4);
    CHECK(sel.meta.at("excluded_inputs")[0][1].as_string().rfind("other_configuration(snapraid:", 0) == 0);
    CHECK(sel.meta.at("member_identity")[3].at("slot").as_int() == 3); /* parity: len(disks) + 0 */

    /* a parity candidate matched by file name only (its ext4 UUID is not the ParitySplit uuid):
     * a sparse copy of the parity disk with s_uuid patched (superblock at 1024, s_uuid at +0x68) */
    TempFiles tf;
    const std::string fp = tmpdir() + "/mix_snap_foreign_parity.raw";
    const std::string cmd = "cp --sparse=always '" + disk(S, "clean", 3) + "' '" + fp + "'";
    REQUIRE(std::system(cmd.c_str()) == 0);
    tf.paths.push_back(fp);
    {
        std::fstream f(fp, std::ios::in | std::ios::out | std::ios::binary);
        f.seekp(1024 + 0x68 + 15);
        f.put(char(0x7f));
    }
    Refused fpar = refusal_of([&] { probe({disk(S, "clean", 0), disk(S, "clean", 1), disk(S, "clean", 2), fp}); });
    CHECK(fpar.reason == "parity_unverified(no ParitySplit uuid match among 1 candidates)");
    CHECK(fpar.meta.at("parity_uuid_match").as_bool() == false);
}

/* ------------------------------------------------------------------ Btrfs (Dissect fixtures) */

TEST_CASE("mix btrfs: a duplicate devid keeps the newest generation; a foreign dev_uuid is excluded; equal generations refuse", "[mix]") {
    const char *fxd = std::getenv("BTRFS_FIXTURES");
    const std::string f1 = std::string(fxd ? fxd : "") + "/btrfs-raid5-1.bin", f2 = std::string(fxd ? fxd : "") + "/btrfs-raid5-2.bin";
    if (!fxd || !exists(f1) || !exists(f2)) {
        WARN("BTRFS_FIXTURES not set: skipped");
        return;
    }
    TempFiles tf;
    const std::string d = tmpdir();
    auto read_all = [](const std::string &p) {
        std::ifstream f(p, std::ios::binary);
        return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    const std::vector<uint8_t> base2 = read_all(f2);
    const size_t SB = 0x10000;
    auto gen_of = [&](const std::vector<uint8_t> &b) {
        uint64_t g = 0;
        for (int i = 7; i >= 0; i--)
            g = (g << 8) | b[SB + 0x48 + size_t(i)];
        return g;
    };
    const uint64_t g = gen_of(base2);
    std::vector<uint8_t> newer = base2;
    put64(newer, SB + 0x48, g + 1);
    std::string pn = tf.add(d + "/mix_btrfs_newer2.bin", newer);
    Request r = vol_request("btrfs", {f1, f2, pn});
    VolumeHandle h = btrfs_open_volume(r);
    const Json &ex = h.meta.at("excluded_inputs");
    REQUIRE(ex.size() == 1);
    CHECK(ex[0][0].as_int() == 1);
    CHECK(ex[0][1].as_string() == "superseded_duplicate(devid 2 generation " + std::to_string(g) + " < " +
                                      std::to_string(g + 1) + ")");

    std::vector<uint8_t> foreign = base2;
    foreign[SB + 0xc9 + 66] ^= 0xFF; /* dev_item.uuid */
    std::string pf = tf.add(d + "/mix_btrfs_foreign2.bin", foreign);
    VolumeHandle hf = btrfs_open_volume(vol_request("btrfs", {f1, pf}));
    REQUIRE(hf.meta.at("excluded_inputs").size() == 1);
    CHECK(hf.meta.at("excluded_inputs")[0][1].as_string().rfind("foreign_member(input 1: dev_uuid ", 0) == 0);

    std::vector<uint8_t> other = base2;
    other[SB + 0x12b + 200] ^= 0x01; /* a label byte: same generation, different superblock bytes */
    std::string po = tf.add(d + "/mix_btrfs_other2.bin", other);
    Refused s = refusal_of([&] { btrfs_open_volume(vol_request("btrfs", {f1, f2, po})); });
    CHECK(s.reason == "slot_claimed_twice(devid 2: inputs 1, 2)");
    VolumeHandle id = btrfs_open_volume(vol_request("btrfs", {f1, f2, f2}));
    CHECK(id.meta.at("excluded_inputs")[0][1].as_string() == "identical_duplicate(devid 2: input 2 == input 1)");
}

/* Unreadable member metadata: a member whose own md superblock cannot be read (a ddrescue mapfile marks it '-') is an
 * ABSENT member, excluded member_metadata_unreadable, and its role is rebuilt from parity; an
 * unlabeled member keeps unlabeled_unplaced; with no member left the set is refused as before. */
TEST_CASE("mix md: an unreadable superblock makes the member absent", "[mix][member_meta]") {
    MdPair p;
    make_md_pair(p, 2, 2);
    const std::string d = tmpdir();
    auto mapfile = [&](const std::string &img, const std::string &name) {
        std::ifstream f(img, std::ios::binary | std::ios::ate);
        const uint64_t size = static_cast<uint64_t>(f.tellg());
        const std::string mp = d + "/" + name;
        std::ofstream o(mp);
        o << "# Mapfile. Created by GNU ddrescue\n0x0 +\n0x00000000 0x00001000 +\n0x00001000 0x00001000 -\n0x00002000 0x"
          << std::hex << (size - 0x2000) << " +\n";
        p.tf.paths.push_back(mp);
        return mp;
    };
    Request q = md_request(p.A);
    q.mapfiles[0] = mapfile(p.A[0], "member_meta_md0.map");
    VolumeHandle h = md_open_volume(q);
    const Json &ex = h.meta.at("excluded_inputs");
    REQUIRE(ex.size() == 1);
    CHECK(ex[0][0].as_int() == 0);
    CHECK(ex[0][1].as_string() == "member_metadata_unreadable");
    CHECK(h.meta.at("member_identity")[0].at("configuration_id").is_null());
    PartialRead pr = h.volume->read_partial(0, static_cast<size_t>(h.volume->size()));
    CHECK(pr.failures.empty());
    CHECK(pr.data == p.a.logical);

    /* every member's superblock unreadable: nothing to assemble, refused as before */
    Request all = md_request(p.A);
    for (size_t i = 0; i < 3; i++)
        all.mapfiles[i] = mapfile(p.A[i], "member_meta_md_all" + std::to_string(i) + ".map");
    CHECK_THROWS(md_open_volume(all));

    /* an all-zero (unlabeled) input still reads unlabeled_unplaced */
    std::vector<uint8_t> blank(4 * 4096 + 512 * 16, 0);
    Request u = md_request({p.A[0], p.A[1], p.tf.add(d + "/member_meta_blank.bin", blank)});
    VolumeHandle hu = md_open_volume(u);
    REQUIRE(hu.meta.at("excluded_inputs").size() == 1);
    CHECK(hu.meta.at("excluded_inputs")[0][1].as_string() == "unlabeled_unplaced");
}

TEST_CASE("mix: elimination check: apply_elimination_check keeps a verified member, treats a failed one as absent", "[mix][elimchk]") {
    const uint64_t P = 0xAAAA, T = 0x7A;
    std::vector<mix::ZfsLabel> e = {zlabel(P, T, 0, 19, 5), zlabel(P, T, 1, 19, 5), zlabel(P, T, 2, 19, 5),
                                    zlabel(P, T, 3, 19, 5), mix::ZfsLabel()};
    /* verified: kept, nothing excluded, the evidence disclosed */
    {
        ZRun r = zrun(e, std::nullopt, true, {0, 1, 2, 3, 4});
        REQUIRE(r.info.placed_by_elimination.size() == 1);
        Json c = Json::object();
        c["verdict"] = "verified";
        c["contributed"] = 512;
        c["checked"] = 512;
        c["verified"] = 512;
        c["failed"] = 0;
        CHECK(mix::apply_elimination_check(r.info, 4, 4, c));
        CHECK(r.info.placed_by_elimination.size() == 1);
        CHECK(excl(r.info, 4).empty());
        Json j = r.info.json();
        CHECK(j.at("elimination_check").at("action").as_string() == "kept");
        CHECK(j.at("elimination_check").at("slot").as_int() == 4);
    }
    /* failed: no longer placed, excluded with the Dissect side's reason string */
    {
        ZRun r = zrun(e, std::nullopt, true, {0, 1, 2, 3, 4});
        Json c = Json::object();
        c["verdict"] = "failed";
        c["contributed"] = 512;
        c["checked"] = 512;
        c["verified"] = 0;
        c["failed"] = 512;
        CHECK(!mix::apply_elimination_check(r.info, 4, 4, c));
        CHECK(r.info.placed_by_elimination.empty());
        CHECK(excl(r.info, 4) ==
              "eliminated_member_checksum_failed(slot 4: 512 of 512 checked blocks it carries data for fail their block checksum)");
        Json j = r.info.json();
        CHECK(j.at("placed_by_elimination").size() == 0);
        CHECK(j.at("excluded_inputs")[0][0].as_int() == 4);
        CHECK(j.at("elimination_check").at("action").as_string() == "treated_absent");
    }
    /* unverifiable: absent too (an unverified guess is never served) */
    {
        ZRun r = zrun(e, std::nullopt, true, {0, 1, 2, 3, 4});
        Json c = Json::object();
        c["verdict"] = "unverifiable";
        c["contributed"] = 0;
        c["checked"] = 0;
        c["verified"] = 0;
        c["failed"] = 0;
        CHECK(!mix::apply_elimination_check(r.info, 4, 4, c));
        CHECK(excl(r.info, 4) == "eliminated_member_unverifiable(slot 4: 0 blocks carry its data, 0 checkable)");
    }
    /* switched off: the placement stands, and the meta says the check did not run */
    {
        ZRun r = zrun(e, std::nullopt, true, {0, 1, 2, 3, 4});
        mix::elimination_check_not_run(r.info, 4, 4, "--opt elimination_check=off");
        CHECK(r.info.placed_by_elimination.size() == 1);
        CHECK(r.info.json().at("elimination_check").at("attempted").as_bool() == false);
    }
}

TEST_CASE("mix: elimination check: a missing count prints None, as the Dissect side's f-string", "[mix][elimchk]") {
    Json c = Json::object();
    c["verdict"] = "unverifiable";
    c["contributed"] = Json();
    c["checked"] = 0;
    CHECK(*mix::elimination_exclusion_reason(3, c) == "eliminated_member_unverifiable(slot 3: None blocks carry its data, 0 checkable)");
    c["verdict"] = "verified";
    CHECK(!mix::elimination_exclusion_reason(3, c));
}
