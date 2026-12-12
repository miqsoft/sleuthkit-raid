/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * draid backend (ZFS dRAID).
 *
 * Replaces the earlier refuse-only dRAID support ("zfs: recognize dRAID vdev topology; refuse
 * (not fake) data reconstruction") for data: its topology recognition (ZFSVdev parsing type "draid",
 * nparity, draid_ndata / draid_nspares / draid_ngroups, ashift and the flat children list from a
 * member's label) is kept and used here, in volume mode, to read the geometry off the survivors;
 * the reconstruction it refused is this file: the dRAID geometry, permutation table and block
 * rows, and a partial reader over them, each row solved by the RAID-Z row solver (raidz.hpp).
 *
 * Three entry points:
 *
 *   draid_read_file, with --e2-raidz (opts["e2_raidz"])   file mode, RAID-Z row path:
 *       DraidStream's row geometry, every block row read by
 *       read_row_tolerant(row.rmap, stream.children, 1 << ashift) -- NO verifier,
 *       file offsets blk.file_off + row.abd_offset, clipped to the length,
 *       reasons prefixed "block {bi}: ", recovered counted per row (whole clipped row) whenever
 *       there is a detail. The option's presence selects the path.
 *   draid_read_file, without it                           file mode, DraidStream.read_partial.
 *   draid_open_volume                                     volume mode:
 *       geometry and image -> child identity from the survivors' own labels, the file's blocks
 *       from the blockmap (--zfs-blocks), whole-file DraidStream.read_partial; its meta keys.
 *
 * Behaviour worth knowing, each also commented where it happens:
 *   - When the whole-row read fails, DraidStream.read_block_partial falls back to the
 *     sector-granular raidz::read_row_tolerant, not the column-granular partial credit.
 *   - DraidStream.read_block_partial reconstructs through raidz::read_row, the write-hole-aware
 *     solver. For nparity >= 2 it solves P+R / Q+R / P+Q+R combinations as well. No corpus dRAID
 *     is nparity >= 2.
 *   - The label is read with TSK's NVList (tsk/fs/zfs/NVList.cpp) via ZFSVdev, which returns 0
 *     for an absent integer: a label missing draid_nspares reads as nspares 0 and is not refused
 *     with "vdev_tree node has type='draid' but no draid_nspares field(s)". An absent
 *     draid_ndata / nparity / draid_ngroups is still refused (0 is invalid for each).
 *   - A child read touches only the bytes requested, never whole aligned blocks around them.
 */
#include "draid.hpp"

#include "backend.hpp"
#include "json.hpp"
#include "member.hpp"
#include "mix_identity.hpp"

#include "tsk/fs/zfs/NVList.h"
#include "tsk/pool/zfs_vdev.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <memory>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <unistd.h>

namespace tsk_raid {
namespace draid {

namespace {
constexpr uint64_t MASK64 = ~uint64_t(0);
inline uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

std::string column_repr(const raidz::RaidzColumn &c) {
    return "RaidzColumn(map_index=" + std::to_string(c.map_index) + ", devidx=" + std::to_string(c.devidx) +
           ", offset=" + std::to_string(c.offset) + ", size=" + std::to_string(c.size) + ")";
}

std::string hex016(uint64_t v) {
    char b[32];
    std::snprintf(b, sizeof b, "0x%016llx", static_cast<unsigned long long>(v));
    return b;
}

/* `a / b` / `a % b` on non-negative ints; throws "integer division or modulo by zero" for b == 0 */
uint64_t pydiv(uint64_t a, uint64_t b) {
    if (b == 0)
        throw std::runtime_error("integer division or modulo by zero");
    return a / b;
}
uint64_t pymod(uint64_t a, uint64_t b) {
    if (b == 0)
        throw std::runtime_error("integer division or modulo by zero");
    return a % b;
}
} // namespace

std::string py_hex(uint64_t v) {
    char b[32];
    std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v));
    return b;
}

std::string py_list(const std::vector<int> &v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); i++)
        s += (i ? ", " : "") + std::to_string(v[i]);
    return s + "]";
}

/* The message of an exception, for a reason string. The RAID-Z solver words a raidz::ReadError
 * "read [a:b) unreadable: <the child Gap's reason>"; here only the child's own message is kept,
 * so the prefix is dropped, and with PyFlakySource children what remains is the bad-sector
 * text "simulated bad sector: ...". */
std::string py_exc_text(const std::exception &e) {
    std::string w = e.what();
    if (dynamic_cast<const raidz::ReadError *>(&e) && w.compare(0, 6, "read [") == 0) {
        const std::string mark = ") unreadable: ";
        size_t k = w.find(mark);
        if (k != std::string::npos)
            return w.substr(k + mark.size());
    }
    return w;
}

/* ---- geometry and permutations ------------------------------------------------------------ */

const std::map<int, DraidMapEntry> &draid_maps() {
    /* DRAID_MAPS: children -> (nperms, dm_seed, dm_checksum), OpenZFS draid_maps[].
     * Only the entries for 5 and 6 children are carried.
     * children=6 (c5_zfs_draid3 = draid3:2d:6c:1s): read out of the installed OpenZFS 2.2.2
     * libzpool (libzpool5linux 2.2.2-0ubuntu9.5, libzpool.so.5.0.0 sha256 f28baf46...ba28), where
     * draid_maps[] (module/zfs/vdev_draid.c) is a .rodata array of 40-byte draid_map_t
     * {dm_children, dm_nperms, dm_seed, dm_checksum, dm_perms}: the children=6 entry is at file
     * offset 0x3302e0, right after the children=5 entry (byte-identical to the one above). Checked,
     * not trusted: every use goes through generate_perms() -> verify_perms(), which rejects the
     * table unless its fletcher-4 word 0 equals dm_checksum (vdev_draid_generate_perms' check),
     * and the [draid] tests pin the generated table's sha256 against the PERM_VECS entry. */
    static const std::map<int, DraidMapEntry> m = {
        {5, {256, 0xF46733B7F4D47DFDULL, 0x00000002A1648D74ULL}},
        {6, {256, 0x88C3C62D8585B362ULL, 0x00000003D3B0C2C4ULL}},
    };
    return m;
}

uint64_t draid_rand(std::array<uint64_t, 2> &state) {
    uint64_t s0 = state[0], s1 = state[1];
    uint64_t result = rotl(s0 + s1, 17) + s0;
    s1 ^= s0;
    state[0] = rotl(s0, 49) ^ s1 ^ (s1 << 21);
    state[1] = rotl(s1, 28);
    return result & MASK64;
}

uint64_t fletcher4_word0(const uint8_t *data, size_t len) {
    if (len % 4)
        throw RAIDZError("fletcher-4 input must be a multiple of 4 bytes, got " + std::to_string(len));
    uint64_t a = 0;
    for (size_t i = 0; i < len; i += 4)
        a += uint64_t(data[i]) | uint64_t(data[i + 1]) << 8 | uint64_t(data[i + 2]) << 16 | uint64_t(data[i + 3]) << 24;
    return a;
}

std::vector<uint8_t> flatten(const Perms &perms) {
    std::vector<uint8_t> flat;
    for (const auto &row : perms)
        flat.insert(flat.end(), row.begin(), row.end());
    return flat;
}

void verify_perms(const Perms &perms, int children, std::optional<uint64_t> checksum) {
    for (size_t i = 0; i < perms.size(); i++) {
        std::vector<int> sorted_row(perms[i].begin(), perms[i].end());
        std::sort(sorted_row.begin(), sorted_row.end());
        bool ok = int(sorted_row.size()) == children;
        for (int k = 0; ok && k < children; k++)
            ok = sorted_row[size_t(k)] == k;
        if (!ok)
            throw RAIDZError("dRAID permutation row " + std::to_string(i) + " is not a permutation of 0.." +
                             std::to_string(children - 1) + ": " +
                             py_list(std::vector<int>(perms[i].begin(), perms[i].end())));
    }
    if (checksum && *checksum) {
        auto flat = flatten(perms);
        uint64_t got = fletcher4_word0(flat.data(), flat.size());
        if (got != *checksum)
            throw RAIDZError("dRAID permutation table failed its own fletcher-4 check: got " + hex016(got) +
                             ", draid_maps[] records " + hex016(*checksum) +
                             ". The table is wrong, and any placement derived from it would address the wrong disks.");
    }
}

Perms generate_perms(int children, uint64_t nperms, uint64_t dm_seed, std::optional<uint64_t> checksum) {
    if (children < 0 || children > 256)
        throw RAIDZError("dRAID children must be 0..256 for a byte table, got " + std::to_string(children));
    std::array<uint64_t, 2> state = {VDEV_DRAID_SEED, dm_seed};
    std::vector<uint8_t> previous(size_t(std::max(children, 0)));
    for (int i = 0; i < children; i++)
        previous[size_t(i)] = uint8_t(i);
    Perms perms;
    perms.reserve(size_t(nperms));
    for (uint64_t n = 0; n < nperms; n++) {
        std::vector<uint8_t> current = previous;
        for (int j = children - 1; j > 0; j--) {
            uint64_t k = draid_rand(state) % uint64_t(j + 1);
            std::swap(current[size_t(j)], current[size_t(k)]);
        }
        perms.push_back(current);
        previous = std::move(current);
    }
    verify_perms(perms, children, checksum);
    return perms;
}

std::vector<DraidColumn> DraidMap::data_columns() const {
    std::vector<DraidColumn> v;
    for (const auto &c : columns)
        if (c.map_index >= nparity)
            v.push_back(c);
    return v;
}

std::vector<DraidColumn> DraidMap::parity_columns() const {
    std::vector<DraidColumn> v;
    for (const auto &c : columns)
        if (c.map_index < nparity)
            v.push_back(c);
    return v;
}

DraidConfig::DraidConfig(int children_, int nparity_, int ndata_, int nspares_, int ngroups_, int ashift_)
    : children(children_), nparity(nparity_), ndata(ndata_), nspares(nspares_), ngroups(ngroups_), ashift(ashift_) {
    if (nparity < 1 || nparity > 3)
        throw RAIDZError("Unsupported dRAID nparity: " + std::to_string(nparity) + " (must be 1, 2 or 3)");
    if (ndata < 1)
        throw RAIDZError("dRAID ndata must be >= 1, got " + std::to_string(ndata));
    if (nspares < 0)
        throw RAIDZError("dRAID nspares must be >= 0, got " + std::to_string(nspares));
    if (groupwidth() > ndisks())
        throw RAIDZError("dRAID group width " + std::to_string(groupwidth()) + " (ndata " + std::to_string(ndata) +
                         " + nparity " + std::to_string(nparity) + ") exceeds the " + std::to_string(ndisks()) +
                         " non-spare children (" + std::to_string(children) + " - " + std::to_string(nspares) +
                         " spares)");
    if (!draid_maps().count(children)) {
        std::vector<int> keys;
        for (const auto &kv : draid_maps())
            keys.push_back(kv.first);
        throw RAIDZError("no verified dRAID permutation map for " + std::to_string(children) +
                         " children. dRAID supports 2..255; this package carries seeds only for " + py_list(keys) +
                         ", because a wrong seed yields a wrong table silently. Add the children=" +
                         std::to_string(children) +
                         " entry of OpenZFS draid_maps[] (seed AND checksum) to DRAID_MAPS.");
    }
}

uint64_t DraidConfig::nperms() const { return draid_maps().at(children).nperms; }

Perms DraidConfig::perms() const {
    const auto &e = draid_maps().at(children);
    return generate_perms(children, e.nperms, e.seed, e.checksum);
}

std::pair<const std::vector<uint8_t> *, uint64_t> get_perm(const DraidConfig &config, const Perms &perms,
                                                           uint64_t pindex) {
    const uint64_t ncols = uint64_t(config.children);
    const uint64_t poff = pymod(pindex, config.nperms() * ncols);
    return {&perms.at(size_t(poff / ncols)), poff % ncols};
}

int permute_id(const DraidConfig &config, const std::vector<uint8_t> &base, uint64_t iteration, int index) {
    return int((uint64_t(base.at(size_t(index))) + iteration) % uint64_t(config.children));
}

std::tuple<uint64_t, uint64_t, int> logical_to_physical(const DraidConfig &config, uint64_t logical_offset) {
    const uint64_t sector = uint64_t(1) << config.ashift;
    if (logical_offset % sector)
        throw RAIDZError("logical offset " + std::to_string(logical_offset) + " is not a multiple of the sector size " +
                         std::to_string(sector));
    uint64_t b_offset = logical_offset >> config.ashift;
    const uint64_t rowheight_sectors = VDEV_DRAID_ROWHEIGHT >> config.ashift;
    const uint64_t groupwidth = uint64_t(config.groupwidth()), ngroups = uint64_t(config.ngroups),
                   ndisks = uint64_t(config.ndisks());

    const uint64_t group = logical_offset / config.groupsz();
    const int groupstart = int(pymod(group * groupwidth, ndisks));

    b_offset = b_offset % (rowheight_sectors * groupwidth);
    const uint64_t perm = pydiv(group, ngroups);
    const uint64_t row = (perm * pydiv(groupwidth * ngroups, ndisks)) + pydiv(pymod(group, ngroups) * groupwidth, ndisks);
    const uint64_t physical = ((rowheight_sectors * row) + (b_offset / groupwidth)) << config.ashift;
    return {physical, perm, groupstart};
}

DraidMap compute_row_map(const DraidConfig &config, uint64_t logical_offset, uint64_t size, const Perms *perms) {
    const uint64_t sector = uint64_t(1) << config.ashift;
    if (size != uint64_t(config.ndata) * sector)
        throw RAIDZError("dRAID rows are fixed width: a row carries exactly ndata (" + std::to_string(config.ndata) +
                         ") sectors of " + std::to_string(sector) + " bytes = " +
                         std::to_string(uint64_t(config.ndata) * sector) + ", got size=" + std::to_string(size) +
                         ". Split the block into whole rows before mapping it.");
    const uint64_t row_stride = uint64_t(config.groupwidth()) * sector;
    if (logical_offset % row_stride)
        throw RAIDZError("logical offset " + std::to_string(logical_offset) +
                         " does not start a dRAID row: rows begin every " + std::to_string(row_stride) +
                         " bytes (groupwidth " + std::to_string(config.groupwidth()) + " x sector " +
                         std::to_string(sector) + "), because the vdev's logical space counts parity sectors too");
    Perms own;
    if (!perms) {
        own = config.perms();
        perms = &own;
    }
    auto [physical, perm, groupstart] = logical_to_physical(config, logical_offset);
    auto [base, iteration] = get_perm(config, *perms, perm);
    DraidMap m;
    m.children = config.children;
    m.nparity = config.nparity;
    m.perm = perm;
    m.iter = iteration;
    m.groupstart = groupstart;
    for (int i = 0; i < config.groupwidth(); i++) {
        int c = (groupstart + i) % config.ndisks();
        m.columns.push_back(DraidColumn{i, permute_id(config, *base, iteration, c), physical, sector});
    }
    return m;
}

/* ---- block rows and the file stream ------------------------------------------------------- */

uint64_t draid_asize(const DraidConfig &config, uint64_t psize) {
    if (psize == 0)
        throw RAIDZError("psize must be > 0, got " + std::to_string(psize));
    const uint64_t rows = ((psize - 1) / (uint64_t(config.ndata) << config.ashift)) + 1;
    return (rows * uint64_t(config.groupwidth())) << config.ashift;
}

uint64_t draid_asize_to_psize(const DraidConfig &config, uint64_t asize) {
    return (((asize >> config.ashift) / uint64_t(config.groupwidth())) * uint64_t(config.ndata)) << config.ashift;
}

namespace {

/* vdev_draid_map_alloc_row() */
DraidBlockRow alloc_row(const DraidConfig &config, const Perms &perms, uint64_t io_offset, uint64_t abd_offset,
                        uint64_t abd_size) {
    const int ashift = config.ashift;
    const uint64_t sector = uint64_t(1) << ashift;
    uint64_t io_size = abd_size;
    const uint64_t io_asize = draid_asize(config, io_size);
    const uint64_t group = io_offset / config.groupsz();
    const uint64_t next_group_offset = (group + 1) * config.groupsz();

    /* Limit the row to what remains of this group; the caller makes a second row for the rest. */
    if (io_offset + io_asize > next_group_offset) {
        io_size = draid_asize_to_psize(config, next_group_offset - io_offset);
        if (io_size == 0)
            throw RAIDZError("block at logical " + std::to_string(io_offset) +
                             " leaves no whole row before the group boundary at " + std::to_string(next_group_offset) +
                             "; OpenZFS never allocates that");
    }

    auto [physical, perm, groupstart] = logical_to_physical(config, io_offset);
    auto [base, iteration] = get_perm(config, perms, perm);

    const int ndisks = config.ndisks(), groupwidth = config.groupwidth();
    int wrap = groupwidth;
    if (groupstart + groupwidth > ndisks)
        wrap = ndisks - groupstart;

    const uint64_t psize_sectors = io_size >> ashift;
    const uint64_t q = psize_sectors / uint64_t(config.ndata), r = psize_sectors % uint64_t(config.ndata);
    const uint64_t bc = r == 0 ? 0 : r + uint64_t(config.nparity);
    if (bc >= uint64_t(groupwidth))
        throw RAIDZError("big-column count " + std::to_string(bc) + " >= group width " + std::to_string(groupwidth) +
                         "; impossible geometry");

    raidz::RaidzMap rmap;
    rmap.dcols = groupwidth;
    rmap.nparity = config.nparity;
    std::set<int> devs;
    for (int i = 0; i < groupwidth; i++) {
        int c = (groupstart + i) % ndisks;
        if (i == wrap)
            physical += VDEV_DRAID_ROWHEIGHT;
        const uint64_t size = uint64_t(i) < bc ? (q + 1) * sector : q * sector;
        raidz::RaidzColumn col{i, permute_id(config, *base, iteration, c), physical, size};
        rmap.columns.push_back(col);
        devs.insert(col.devidx);
    }
    if (int(devs.size()) != groupwidth) {
        std::string s = "[";
        for (size_t i = 0; i < rmap.columns.size(); i++)
            s += (i ? ", " : "") + column_repr(rmap.columns[i]);
        throw RAIDZError("row at logical " + std::to_string(io_offset) + " maps two columns onto one child: " + s + "]");
    }
    return DraidBlockRow{abd_offset, io_size, io_offset, perm, iteration, groupstart, std::move(rmap)};
}

} // namespace

std::vector<DraidBlockRow> compute_block_rows(const DraidConfig &config, uint64_t logical_offset, uint64_t psize,
                                              const Perms *perms) {
    const uint64_t sector = uint64_t(1) << config.ashift;
    if (psize == 0 || psize % sector)
        throw RAIDZError("psize " + std::to_string(psize) + " must be a positive multiple of the sector size " +
                         std::to_string(sector));
    const uint64_t row_stride = uint64_t(config.groupwidth()) * sector;
    if (logical_offset % row_stride)
        throw RAIDZError("logical offset " + std::to_string(logical_offset) + " does not start a dRAID row (rows begin every " +
                         std::to_string(row_stride) + " bytes); a DVA that is not so aligned is not a dRAID block pointer");
    Perms own;
    if (!perms) {
        own = config.perms();
        perms = &own;
    }
    std::vector<DraidBlockRow> rows;
    rows.push_back(alloc_row(config, *perms, logical_offset, 0, psize));
    const uint64_t first_size = rows[0].data_size;
    if (first_size < psize) {
        const uint64_t io_offset = logical_offset + draid_asize(config, first_size);
        DraidBlockRow second = alloc_row(config, *perms, io_offset, first_size, psize - first_size);
        if (second.data_size != psize - first_size)
            throw RAIDZError("block at logical " + std::to_string(logical_offset) + " spans more than two groups");
        rows.push_back(std::move(second));
    }
    return rows;
}

/* ---- PyFlakySource ------------------------------------------------------------------------ */

PyFlakySource::PyFlakySource(std::shared_ptr<MemberSource> member, uint64_t base, uint64_t size)
    : m_member(std::move(member)), m_base(base), m_size(size) {
    if (m_size == TO_END)
        m_size = m_member->image_size() > m_base ? m_member->image_size() - m_base : 0;
}

std::string PyFlakySource::describe() const { return m_member->path() + "@" + std::to_string(m_base); }

/* The bad-sector check: end = start + size if size > 0 else start; the first bad range (sorted,
 * merged) with start < bad_end and end > bad_start. */
std::optional<std::string> PyFlakySource::overlap(uint64_t start, uint64_t n) const {
    const uint64_t end = n > 0 ? start + n : start;
    for (const auto &b : m_member->bad_ranges()) {
        const uint64_t bs = b.off, be = b.off + b.len;
        if (start < be && end > bs)
            return "simulated bad sector: read [" + std::to_string(start) + ":" + std::to_string(end) + ") overlaps [" +
                   std::to_string(bs) + ":" + std::to_string(be) + ")";
    }
    return std::nullopt;
}

std::vector<uint8_t> PyFlakySource::py_read(uint64_t off, uint64_t n) {
    const uint64_t abs = m_base + off;
    if (auto why = overlap(abs, n))
        throw raidz::ReadError(*why);
    /* short at the window end and at the image end */
    uint64_t avail = off < m_size ? std::min(n, m_size - off) : 0;
    const uint64_t img = m_member->image_size();
    avail = abs < img ? std::min(avail, img - abs) : 0;
    if (avail == 0)
        return {};
    PartialRead pr = m_member->read_partial(abs, size_t(avail));
    if (!pr.failures.empty()) /* an I/O error on the image itself */
        throw raidz::ReadError(pr.failures.front().reason);
    return std::move(pr.data);
}

PartialRead PyFlakySource::read_partial(uint64_t off, size_t len) {
    PartialRead out;
    out.data.assign(len, 0);
    if (len == 0)
        return out;
    if (auto why = overlap(m_base + off, len)) {
        out.failures.push_back(Gap{off, len, *why});
        return out;
    }
    try {
        std::vector<uint8_t> got = py_read(off, len);
        std::copy(got.begin(), got.end(), out.data.begin());
        if (got.size() < len)
            out.failures.push_back(Gap{off + got.size(), len - got.size(), "read past end of member image"});
    } catch (const raidz::ReadError &e) {
        out.failures.push_back(Gap{off, len, e.what()});
    }
    return out;
}

/* ---- DraidStream -------------------------------------------------------------------------- */

DraidStream::DraidStream(const DraidConfig &config, const raidz::Children &children, std::vector<DraidBlock> blocks,
                         std::shared_ptr<const Perms> perms)
    : m_config(config), m_blocks(std::move(blocks)), m_perms(std::move(perms)) {
    for (const auto &kv : children)
        if (kv.second)
            m_children[kv.first] = kv.second;
    if (!m_perms)
        m_perms = std::make_shared<const Perms>(config.perms());
    uint64_t pos = 0;
    for (const auto &b : m_blocks) {
        m_starts.push_back(pos);
        pos += b.psize;
    }
    m_size = pos;
    /* every block's geometry eagerly: a bad block pointer is a caller error, not a failure range */
    for (const auto &b : m_blocks)
        m_rows.push_back(compute_block_rows(m_config, b.dva_offset, b.psize, m_perms.get()));
}

/* read_exact(fh, offset, size): exactly size bytes; a short read throws RAIDZError */
std::vector<uint8_t> DraidStream::read_exact(int devidx, const SourcePtr &fh, uint64_t offset, uint64_t size) {
    (void)devidx;
    std::vector<uint8_t> data;
    if (auto *pf = dynamic_cast<PyFile *>(fh.get())) {
        data = pf->py_read(offset, size);
    } else {
        PartialRead pr = fh->read_partial(offset, size_t(size));
        if (!pr.failures.empty())
            throw raidz::ReadError(pr.failures.front().reason);
        data = std::move(pr.data);
    }
    if (data.size() != size)
        throw RAIDZError("short read at " + std::to_string(offset) + ": wanted " + std::to_string(size) + ", got " +
                         std::to_string(data.size()));
    return data;
}

/* Known zeros past EOF: the plain read, then, only with
 * set_eof_known and a gap in it, the block re-read with the known zeros past EOF (block_known). */
PartialRead DraidStream::read_block_partial(size_t index) {
    PartialRead first = read_block_partial_base(index);
    if (!m_eof || index >= m_eof_blocks.size() || first.failures.empty())
        return first;
    const DraidBlock &blk = m_blocks.at(index);
    const BlockEof &be = m_eof_blocks[index];
    if (be.file_off + blk.psize <= m_eof_size)
        return first;
    if (!be.uncompressed) {
        m_eof_tally.blocks_not_uncompressed++;
        return first;
    }
    std::vector<std::pair<uint64_t, uint64_t>> gaps;
    for (const auto &f : first.failures)
        gaps.emplace_back(f.off, f.len);
    const auto &rows = m_rows.at(index);
    BlockKnown bk = block_known(rows, m_children, uint64_t(1) << m_config.ashift, blk.psize, be.file_off, m_eof_size,
                                be.cksum, gaps, be.unencrypted);
    m_eof_tally.add(std::to_string(index), bk.oc);
    if (bk.oc.served) {
        /* served: the re-read's bytes, no gap, its rebuilt_out ranges as the recovered list */
        PartialRead out;
        out.data = std::move(bk.data);
        for (size_t j = 0; j < rows.size(); j++) {
            const auto &row = rows[j];
            const std::string where = "block " + std::to_string(index) + " (DVA " + py_hex(blk.dva_offset) +
                                      ") row at logical " + py_hex(row.io_offset) + " perm " + std::to_string(row.perm);
            const std::string how =
                where + ": " + (bk.rows[j].detail ? *bk.rows[j].detail : std::string("None")) + "; " +
                (bk.oc.unverified ? raidz::known_unverified_note(bk.oc.n_unreadable, bk.oc.unsolved_bytes)
                                  : raidz::known_detail_note(bk.oc.n_unreadable));
            if (bk.oc.unverified) {
                /* step 7: the gaps left stay gaps; each rebuilt range keeps its parity verdict */
                for (const auto &f : bk.rows[j].failures) {
                    const uint64_t lo = f.off, hi = std::min<uint64_t>(f.off + f.len, row.data_size);
                    if (hi > lo)
                        out.failures.push_back(Gap{row.abd_offset + lo, hi - lo, f.reason});
                }
                for (const auto &l : raidz::rebuilt_labels(bk.rows[j], bk.served[j])) {
                    const uint64_t lo = l.off, hi = std::min<uint64_t>(l.off + l.len, row.data_size);
                    if (hi > lo)
                        out.recovered.push_back(Rebuilt{row.abd_offset + lo, hi - lo, l.verdict, how});
                }
                continue;
            }
            for (const auto &s : bk.served[j]) {
                const uint64_t lo = s.first, hi = std::min<uint64_t>(s.first + s.second, row.data_size);
                if (hi > lo)
                    out.recovered.push_back(Rebuilt{row.abd_offset + lo, hi - lo, Verdict::BlockChecksumVerified, how});
            }
        }
        return out;
    }
    if (bk.oc.attempted)
        for (auto &f : first.failures)
            if (raidz::known_overlaps(f.off, f.len, bk.oc.closable))
                f.reason = raidz::known_mark(f.reason, bk.oc.why);
    return first;
}

PartialRead DraidStream::read_block_partial_base(size_t index) {
    const DraidBlock &blk = m_blocks.at(index);
    PartialRead out;
    out.data.assign(size_t(blk.psize), 0);
    for (const auto &row : m_rows.at(index)) {
        const raidz::RaidzMap &rmap = row.rmap;
        const std::string where = "block " + std::to_string(index) + " (DVA " + py_hex(blk.dva_offset) +
                                  ") row at logical " + py_hex(row.io_offset) + " perm " + std::to_string(row.perm);
        std::vector<int> missing, missing_data;
        for (const auto &c : rmap.columns)
            if (!m_children.count(c.devidx))
                missing.push_back(c.devidx);
        std::sort(missing.begin(), missing.end());
        const auto data_cols = rmap.data_columns();
        for (const auto &c : data_cols)
            if (!m_children.count(c.devidx))
                missing_data.push_back(c.devidx);
        std::string reason;
        try {
            /* Deliberate: the write-hole-aware raidz read_row (see the file comment); same as the
             * original for nparity 1. */
            std::vector<uint8_t> data = raidz::read_row(rmap, m_children);
            if (data.size() < row.data_size)
                throw RAIDZError("row returned " + std::to_string(data.size()) + " bytes, wanted " +
                                 std::to_string(row.data_size));
            std::copy(data.begin(), data.begin() + long(row.data_size), out.data.begin() + long(row.abd_offset));
            /* column-granular provenance: only the spans on a missing child were reconstructed */
            int64_t pos = int64_t(row.abd_offset);
            const int64_t end = int64_t(row.abd_offset + row.data_size);
            for (const auto &col : data_cols) {
                const int64_t take = std::min<int64_t>(int64_t(col.size), end - pos);
                if (take > 0 && std::find(missing_data.begin(), missing_data.end(), col.devidx) != missing_data.end())
                    out.recovered.push_back(Rebuilt{uint64_t(pos), uint64_t(take), Verdict::UnverifiableRebuild,
                                                    where + ": data column on child " + std::to_string(col.devidx) +
                                                        " reconstructed from parity (missing children " +
                                                        py_list(missing) + ")"});
                pos += take;
            }
            continue;
        } catch (const RAIDZError &e) {
            reason = py_exc_text(e);
        } catch (const raidz::ReadError &e) {
            reason = py_exc_text(e);
        }

        /* Fallback when the whole-row read fails: sector-granular.
         * A present child that fails to READ is not "missing" to read_row, so one
         * unreadable sector on one column used to fail the whole column here (the old
         * column-granular partial credit) although parity covers it. raidz::read_row_tolerant
         * (the merged one) probes each column, rebuilds around the unreadable ones, and past nparity solves every
         * sector position (and 512-byte piece) from the columns readable THERE, returning the
         * readable data columns' literal bytes where a position is unsolvable. A data byte fails iff
         * its own column is unreadable over its piece and more than nparity of the row's columns are
         * unreadable over that same piece. Missing children are still missing: with no read error
         * the outcome is the old column-granular partial credit, byte for byte (only the failure
         * wording changed). */
        /* raidz::read_row_tolerant: the write-hole-aware function with the 512-byte re-solve
         * and the zero-length-column fix, no verifier (three arguments) */
        const raidz::RowResult tol = raidz::read_row_tolerant(rmap, m_children, uint64_t(1) << m_config.ashift);
        const uint64_t n = row.data_size;
        {
            const size_t nc = size_t(std::min<uint64_t>(n, tol.data.size()));
            std::copy(tol.data.begin(), tol.data.begin() + long(nc), out.data.begin() + long(row.abd_offset));
        }
        const std::string detail = tol.detail ? *tol.detail : "None";
        std::vector<std::pair<uint64_t, uint64_t>> fails;
        for (const auto &f : tol.failures) {
            const uint64_t lo = f.off, hi = std::min<uint64_t>(f.off + f.len, n);
            if (hi > lo) {
                fails.emplace_back(lo, hi);
                out.failures.push_back(Gap{row.abd_offset + lo, hi - lo,
                                           where + ": " + f.reason + " (missing children " + py_list(missing) +
                                               ", nparity " + std::to_string(rmap.nparity) +
                                               "; whole-row read: " + reason + ")"});
            }
        }
        std::sort(fails.begin(), fails.end());
        /* provenance, column-granular as above: the served bytes of every data column whose child
         * is missing or did not read whole were reconstructed (or, past the limit at a position,
         * are absent from this list because they are in the failures) */
        uint64_t pos = 0;
        for (const auto &col : data_cols) {
            const int64_t take_s = std::min<int64_t>(int64_t(col.size), int64_t(n) - int64_t(pos));
            if (take_s <= 0)
                break;
            const uint64_t take = uint64_t(take_s);
            auto it = m_children.find(col.devidx);
            bool unavailable = it == m_children.end();
            if (!unavailable) {
                try {
                    read_exact(col.devidx, it->second, col.offset, take);
                } catch (const RAIDZError &) {
                    unavailable = true;
                } catch (const raidz::ReadError &) {
                    unavailable = true;
                }
            }
            if (unavailable) {
                const Verdict rv = raidz::row_verdict(tol);
                const std::string how = where + ": data column on child " + std::to_string(col.devidx) +
                                        " rebuilt around unreadable sectors (" + detail + ")";
                uint64_t cur = pos;
                for (const auto &lh : fails) {
                    if (lh.second <= cur || lh.first >= pos + take)
                        continue;
                    if (lh.first > cur)
                        out.recovered.push_back(Rebuilt{row.abd_offset + cur, lh.first - cur, rv, how});
                    cur = std::max(cur, lh.second);
                }
                if (cur < pos + take)
                    out.recovered.push_back(Rebuilt{row.abd_offset + cur, pos + take - cur, rv, how});
            }
            pos += take;
        }
    }
    return out;
}

void DraidStream::set_eof_known(uint64_t file_size, std::vector<BlockEof> blocks) {
    m_eof = true;
    m_eof_size = file_size;
    m_eof_blocks = std::move(blocks);
}

BlockKnown block_known(const std::vector<DraidBlockRow> &rows, const raidz::Children &children, uint64_t sector,
                       uint64_t psize, uint64_t file_off, uint64_t file_size,
                       const std::optional<raidz::CksumWords> &cksum,
                       const std::vector<std::pair<uint64_t, uint64_t>> &first_gaps, bool allow_unverified) {
    BlockKnown bk;
    raidz::KnownOutcome &oc = bk.oc;
    if (first_gaps.empty())
        return bk;
    std::vector<uint8_t> buf(size_t(psize), 0);
    std::vector<raidz::RowResult> r1(rows.size());
    std::vector<std::vector<std::pair<uint64_t, uint64_t>>> s1(rows.size());
    std::vector<std::pair<uint64_t, uint64_t>> unsolved;
    std::vector<std::string> rejected;
    uint64_t unsolved_bytes = 0;
    for (size_t j = 0; j < rows.size(); j++) {
        const auto &row = rows[j];
        const raidz::KnownSectors known =
            raidz::eof_known_sectors(row.rmap, file_off + row.abd_offset, row.data_size, file_size);
        oc.n_known += known.size();
        oc.n_unreadable += known.empty() ? 0 : raidz::known_unreadable(row.rmap, children, known);
        const raidz::Children ch = known.empty() ? children : raidz::known_zero_children(row.rmap, children, known);
        r1[j] = raidz::read_row_tolerant(row.rmap, ch, sector, nullptr, &s1[j]);
        const uint64_t n = row.data_size;
        const uint64_t nc =
            std::min<uint64_t>({n, uint64_t(r1[j].data.size()), psize > row.abd_offset ? psize - row.abd_offset : 0});
        std::copy(r1[j].data.begin(), r1[j].data.begin() + long(nc), buf.begin() + long(row.abd_offset));
        for (const auto &f : r1[j].failures) {
            const uint64_t lo = f.off, hi = std::min<uint64_t>(f.off + f.len, n);
            if (hi <= lo)
                continue;
            if (raidz::known_is_rejection(f.reason)) {
                rejected.push_back(f.reason);
            } else {
                unsolved.emplace_back(row.abd_offset + lo, hi - lo);
                unsolved_bytes += hi - lo;
            }
        }
    }
    if (oc.n_unreadable == 0)
        return bk;
    oc.closable = raidz::known_ranges_minus(first_gaps, unsolved);
    if (oc.closable.empty())
        return bk;
    oc.attempted = true;
    std::optional<bool> ok;
    if (!unsolved_bytes && rejected.empty() && cksum) {
        raidz::BlkptrVerifier verify(*cksum, std::nullopt);
        ok = verify.verify(buf.data(), buf.size());
        if (ok && *ok) {
            oc.served = true;
            bk.data = std::move(buf);
            bk.rows = std::move(r1);
            bk.served = std::move(s1);
            return bk;
        }
    }
    oc.unsolved_bytes = unsolved_bytes;
    if (unsolved_bytes && rejected.empty() && allow_unverified && raidz::SERVE_UNVERIFIED_EOF_PADDING) {
        /* raidz contract step 7: the block checksum cannot decide; serve the re-read rows with their
         * parity verdicts if every readable known sector of the block is zero */
        size_t nonzero = 0;
        for (const auto &row : rows)
            nonzero += raidz::readable_known_nonzero(
                row.rmap, children, raidz::eof_known_sectors(row.rmap, file_off + row.abd_offset, row.data_size, file_size));
        if (!nonzero) {
            oc.served = true;
            oc.unverified = true;
            bk.data = std::move(buf);
            bk.rows = std::move(r1);
            bk.served = std::move(s1);
            return bk;
        }
        oc.why = std::to_string(nonzero) + " readable padding pieces of the block are not zero";
        return bk;
    }
    oc.why = raidz::known_why(unsolved_bytes, rejected, bool(cksum), ok);
    return bk;
}

PartialRead DraidStream::read_partial_py(uint64_t offset, uint64_t length) {
    PartialRead out;
    if (length == 0 || offset >= m_size)
        return out;
    length = std::min(length, m_size - offset);
    const uint64_t end = offset + length;
    out.data.assign(size_t(length), 0);
    for (size_t index = 0; index < m_blocks.size(); index++) {
        const uint64_t bstart = m_starts[index], bend = bstart + m_blocks[index].psize;
        if (bend <= offset || bstart >= end)
            continue;
        PartialRead res = read_block_partial(index);
        const uint64_t lo = std::max(offset, bstart), hi = std::min(end, bend);
        std::copy(res.data.begin() + long(lo - bstart), res.data.begin() + long(hi - bstart),
                  out.data.begin() + long(lo - offset));
        for (const auto &f : res.failures) {
            const uint64_t a = std::max(lo, bstart + f.off), b = std::min(hi, bstart + f.off + f.len);
            if (b > a)
                out.failures.push_back(Gap{a, b - a, f.reason});
        }
        for (const auto &r : res.recovered) {
            const uint64_t a = std::max(lo, bstart + r.off), b = std::min(hi, bstart + r.off + r.len);
            if (b > a)
                out.recovered.push_back(Rebuilt{a, b - a, r.verdict, r.how});
        }
    }
    return out;
}

PartialRead DraidStream::read_partial(uint64_t off, size_t len) {
    PartialRead out = read_partial_py(off, len);
    if (out.data.size() < len) {
        const uint64_t have = out.data.size();
        out.data.resize(len, 0);
        out.failures.push_back(Gap{off + have, len - have, "read past end of source"});
    }
    return out;
}

/* Elimination check: check_child_by_checksums (see draid.hpp) */
namespace {
uint64_t data_bytes_on_child(const DraidBlockRow &row, int child) {
    uint64_t n = 0;
    int64_t pos = 0;
    for (const auto &col : row.rmap.data_columns()) {
        const int64_t take = std::min<int64_t>(int64_t(col.size), int64_t(row.data_size) - pos);
        if (take <= 0)
            break;
        if (col.devidx == child)
            n += uint64_t(take);
        pos += take;
    }
    return n;
}
} // namespace

ChildChecksumCheck check_child_by_checksums(DraidStream &stream, int child,
                                            const std::vector<std::optional<std::array<uint64_t, 4>>> &checksums) {
    if (checksums.size() != stream.blocks().size())
        throw std::invalid_argument(std::to_string(checksums.size()) + " checksums for " +
                                    std::to_string(stream.blocks().size()) + " blocks");
    ChildChecksumCheck r;
    r.child = child;
    r.n_blocks = stream.blocks().size();
    for (size_t i = 0; i < stream.blocks().size(); i++) {
        bool carries = false;
        for (const auto &row : stream.block_rows(i))
            if (data_bytes_on_child(row, child)) {
                carries = true;
                break;
            }
        if (!carries)
            continue;
        r.contributed++;
        if (!checksums[i] || stream.blocks()[i].psize % 4)
            continue;
        PartialRead res = stream.read_block_partial(i);
        if (!res.failures.empty())
            continue;
        r.checked++;
        const auto w = raidz::fletcher4(res.data.data(), res.data.size());
        if (w == *checksums[i]) {
            r.verified++;
        } else {
            r.failed++;
            r.failed_blocks.push_back(uint64_t(i));
        }
    }
    return r;
}

/* ---- gpt_first_partition ------------------------------------------------------------------- */

namespace {
struct Fd {
    int fd;
    ~Fd() {
        if (fd >= 0)
            ::close(fd);
    }
};

std::vector<uint8_t> pread_raw(int fd, uint64_t off, size_t n) {
    std::vector<uint8_t> b(n);
    size_t done = 0;
    while (done < n) {
        ssize_t r = ::pread(fd, b.data() + done, n - done, off_t(off + done));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            throw std::runtime_error(std::string("read failed: ") + std::strerror(errno));
        }
        if (r == 0)
            break;
        done += size_t(r);
    }
    b.resize(done);
    return b;
}

uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}
uint32_t le32(const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
} // namespace

std::pair<uint64_t, uint64_t> gpt_first_partition(const std::string &image) {
    const uint64_t SECTOR = 512;
    Fd f{::open(image.c_str(), O_RDONLY | O_CLOEXEC)};
    if (f.fd < 0)
        throw std::runtime_error("[Errno " + std::to_string(errno) + "] " + std::strerror(errno) + ": '" + image + "'");
    std::vector<uint8_t> hdr = pread_raw(f.fd, SECTOR, SECTOR);
    if (hdr.size() < 8 || std::memcmp(hdr.data(), "EFI PART", 8) != 0)
        throw std::runtime_error(image + ": no GPT header at LBA 1");
    if (hdr.size() < 88)
        throw std::runtime_error("unpack_from requires a buffer of at least 88 bytes");
    const uint64_t pt_lba = le64(hdr.data() + 72);
    const uint32_t n_ent = le32(hdr.data() + 80), ent_sz = le32(hdr.data() + 84);
    std::vector<uint8_t> ents = pread_raw(f.fd, pt_lba * SECTOR, size_t(uint64_t(n_ent) * ent_sz));
    if (ents.size() < 48)
        throw std::runtime_error("unpack_from requires a buffer of at least 48 bytes");
    const uint64_t first = le64(ents.data() + 32), last = le64(ents.data() + 40);
    if (!first || last <= first)
        throw std::runtime_error(image + ": implausible first partition " + std::to_string(first) + ".." +
                                 std::to_string(last));
    return {first * SECTOR, (last - first + 1) * SECTOR};
}

} // namespace draid

/* ================================================================================ backend */

namespace {

constexpr uint64_t VDEV_LABEL_START_SIZE = 4ULL << 20;
constexpr uint64_t VDEV_LABEL_VDEV_PHYS_OFFSET = 16 * 1024; /* VDEV_PAD_SIZE * 2 */
constexpr uint64_t VDEV_PHYS_SIZE = 112 * 1024;
constexpr uint64_t NVLIST_XDR_HEADER = 4; /* nvs_header_t: encoding, endian, 2 reserved */

const char *const READER_MODULE = "tsk/raid/draid.cpp + tsk/raid/raidz.cpp";

/*
 * The blockmap's fletcher-4 words, exactly. They are 64-bit unsigned and routinely exceed 2^63,
 * which json.cpp keeps only as a Double (lossy; json.hpp promises exact uint64).
 * So the words are read by a second minimal scan of the same
 * text that keeps every number as its literal digits (RawJ), and compared as exact integers.
 * A word that is not an exact non-negative decimal integer < 2^64 compares unequal, never
 * rounded.
 */
struct RawJ {
    enum Kind { Null, Bool, Num, Str, Arr, Obj } kind = Null;
    std::string text;                                  /* Num: the literal; Str: raw contents */
    std::vector<RawJ> items;                           /* Arr */
    std::vector<std::pair<std::string, RawJ>> members; /* Obj (raw key text) */
    const RawJ *get(const std::string &k) const {      /* a duplicate key: the last value wins */
        const RawJ *r = nullptr;
        for (const auto &m : members)
            if (m.first == k)
                r = &m.second;
        return r;
    }
};

struct RawScan {
    const std::string &s;
    size_t i = 0;
    void ws() {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
            ++i;
    }
    [[noreturn]] void fail() { throw std::runtime_error("draid blocks: blockmap is not valid JSON (exact scan)"); }
    std::string str() {
        if (i >= s.size() || s[i] != '"')
            fail();
        const size_t st = ++i;
        while (i < s.size() && s[i] != '"')
            i += (s[i] == '\\') ? 2 : 1;
        if (i >= s.size())
            fail();
        return s.substr(st, i++ - st);
    }
    RawJ value() {
        ws();
        if (i >= s.size())
            fail();
        RawJ r;
        const char c = s[i];
        if (c == '{') {
            r.kind = RawJ::Obj;
            ++i;
            ws();
            if (i < s.size() && s[i] == '}') {
                ++i;
                return r;
            }
            for (;;) {
                ws();
                std::string k = str();
                ws();
                if (i >= s.size() || s[i++] != ':')
                    fail();
                r.members.emplace_back(std::move(k), value());
                ws();
                if (i < s.size() && s[i] == ',') {
                    ++i;
                    continue;
                }
                if (i < s.size() && s[i] == '}') {
                    ++i;
                    return r;
                }
                fail();
            }
        }
        if (c == '[') {
            r.kind = RawJ::Arr;
            ++i;
            ws();
            if (i < s.size() && s[i] == ']') {
                ++i;
                return r;
            }
            for (;;) {
                r.items.push_back(value());
                ws();
                if (i < s.size() && s[i] == ',') {
                    ++i;
                    continue;
                }
                if (i < s.size() && s[i] == ']') {
                    ++i;
                    return r;
                }
                fail();
            }
        }
        if (c == '"') {
            r.kind = RawJ::Str;
            r.text = str();
            return r;
        }
        const size_t st = i;
        while (i < s.size() && std::strchr(",]} \t\n\r", s[i]) == nullptr)
            ++i;
        r.text = s.substr(st, i - st);
        if (r.text.empty())
            fail();
        r.kind = (r.text == "null") ? RawJ::Null : (r.text == "true" || r.text == "false") ? RawJ::Bool : RawJ::Num;
        return r;
    }
};

/* a literal that is an exact non-negative decimal integer < 2^64, else nullopt */
std::optional<uint64_t> exact_u64_literal(const RawJ &j) {
    if (j.kind != RawJ::Num || j.text.empty() || j.text.size() > 20)
        return std::nullopt;
    if (j.text.size() > 1 && j.text[0] == '0')
        return std::nullopt;
    uint64_t v = 0;
    for (char ch : j.text) {
        if (ch < '0' || ch > '9')
            return std::nullopt;
        const uint64_t d = uint64_t(ch - '0');
        if (v > (UINT64_MAX - d) / 10)
            return std::nullopt;
        v = v * 10 + d;
    }
    return v;
}

/* fletcher4(data) equals the entry's "fletcher4" words, compared exactly */
bool fletcher4_equals(const RawJ *entry, const std::array<uint64_t, 4> &w) {
    const RawJ *want = entry ? entry->get("fletcher4") : nullptr;
    if (!want || want->kind != RawJ::Arr || want->items.size() != 4)
        return false;
    for (size_t k = 0; k < 4; k++) {
        auto v = exact_u64_literal(want->items[k]);
        if (!v || *v != w[k])
            return false;
    }
    return true;
}

uint64_t ju64(const Json &j, const char *what) {
    switch (j.type()) {
    case Json::Type::Int:
        return uint64_t(j.as_int()); /* fits int64 (json.cpp makes anything larger a Double) */
    case Json::Type::String:
        return std::stoull(j.as_string(), nullptr, 0);
    default:
        throw std::runtime_error(std::string("draid blocks: ") + what + " is not an exact integer");
    }
}

std::vector<draid::DraidBlock> blocks_of(const Json &zb) {
    std::vector<draid::DraidBlock> v;
    for (const auto &b : zb.at("blocks").items())
        v.push_back({ju64(b.at("dva_offset"), "dva_offset"), ju64(b.at("psize"), "psize")});
    return v;
}

std::string sha256_hex(const uint8_t *p, size_t n) {
    auto d = raidz::sha256(p, n);
    static const char *hx = "0123456789abcdef";
    std::string s;
    for (uint8_t b : d) {
        s += hx[b >> 4];
        s += hx[b & 15];
    }
    return s;
}

std::string file_bytes(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        throw std::runtime_error("cannot read " + path);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

Json int_list(const std::vector<int> &v) {
    Json a = Json::array();
    for (int x : v)
        a.push_back(x);
    return a;
}

/* "unverified: N of M rebuilt sector positions had a single reconstruction" -> N, else 0 */
uint64_t single_count_of(const std::string &detail) {
    static const std::regex re("unverified: (\\d+) of (\\d+) rebuilt sector positions had a single reconstruction");
    std::smatch m;
    if (std::regex_search(detail, m, re))
        return std::stoull(m[1].str());
    return 0;
}

std::vector<std::pair<uint64_t, uint64_t>> merge_pairs(std::vector<std::pair<uint64_t, uint64_t>> v) {
    /* sorted, exactly adjacent ranges joined */
    std::sort(v.begin(), v.end());
    std::vector<std::pair<uint64_t, uint64_t>> out;
    for (const auto &p : v) {
        if (!out.empty() && out.back().first + out.back().second == p.first)
            out.back().second += p.second;
        else
            out.push_back(p);
    }
    return out;
}

} // namespace

/*
 * File mode. Children: devidx -> member window at its largest GPT partition +
 * 4 MiB, from the --zfs-blocks listing (zfs_children_from_blocks, shared with the RAID-Z backend,
 * on the --e2-raidz path, whose reasons the RAID-Z solver words; PyFlakySource on the DraidStream
 * path, whose reasons carry the child's read-error text verbatim).
 */
FileResult draid_read_file(const Request &req) {
    if (req.zfs_blocks.empty())
        throw Refusal("arguments", "draid file mode needs --zfs-blocks (the zdb block listing)");
    if (req.images.size() != req.mapfiles.size())
        throw Refusal("arguments", "--images and --mapfiles must pair up (use '-' for no mapfile)");
    const Json zb = Json::parse_file(req.zfs_blocks);
    const int ashift = int(zb.at("ashift").as_int());
    const draid::DraidConfig cfg(int(zb.at("ndisks").as_int()), int(zb.at("nparity").as_int()),
                                 int(zb.at("draid_ndata").as_int()), int(zb.at("draid_nspares").as_int()),
                                 int(zb.at("draid_ngroups").as_int()), ashift);
    auto members = open_members(req.images, req.mapfiles);
    const bool e2 = req.opts.count("e2_raidz") > 0;
    raidz::Children children;
    if (e2) {
        children = zfs_children_from_blocks(zb, members, req.images);
    } else {
        for (const auto &c : zb.at("children").items()) {
            const size_t ii = size_t(c.at("image_index").as_int());
            if (ii >= members.size())
                throw std::runtime_error("draid blocks: image_index " + std::to_string(ii) + " has no --images entry");
            const uint64_t part_off = gpt_largest_partition(req.images[ii]).first;
            children[int(c.at("devidx").as_int())] =
                std::make_shared<draid::PyFlakySource>(members[ii], part_off + VDEV_LABEL_START_SIZE);
        }
    }
    draid::DraidStream stream(cfg, children, blocks_of(zb));

    FileResult r;
    r.reader_module = READER_MODULE;
    uint64_t total = apply_window(r, ju64(zb.at("file_size"), "file_size"), req.read_window,
                                  "object size from zdb over the same ddrescued images");
    total = std::min(total, stream.size());

    /* Known zeros past EOF: --eof-known (opts["eof_known"]); without it nothing below differs from
     * the plain read */
    const bool eof_known = req.opts.count("eof_known") > 0;
    const uint64_t eof_size = ju64(zb.at("file_size"), "file_size");
    std::vector<std::optional<raidz::CksumWords>> eof_cksums;
    if (eof_known)
        eof_cksums = zfs_listing_cksums(req.zfs_blocks, zb.at("blocks").items().size());
    auto uncompressed = [&](const Json &b) {
        return b.has("lsize") && ju64(b.at("lsize"), "lsize") == ju64(b.at("psize"), "psize");
    };
    Json sources = Json::array();
    if (!e2) {
        if (eof_known) {
            std::vector<draid::DraidStream::BlockEof> be;
            const auto &bl = zb.at("blocks").items();
            for (size_t bi = 0; bi < bl.size(); bi++)
                be.push_back({ju64(bl[bi].at("file_off"), "file_off"), uncompressed(bl[bi]), eof_cksums[bi],
                              listing_block_unencrypted(bl[bi])});
            stream.set_eof_known(eof_size, std::move(be));
        }
        r.pr = stream.read_partial_py(0, total);
        if (eof_known)
            r.stats["zfs_eof_known"] = stream.eof_tally().json();
        if (r.pr.data.size() < total) /* never: total <= stream.size() */
            r.pr.data.resize(size_t(total), 0);
        sources.push_back("read_partial RecoveredRange list, rebased to file offsets as failures are rebased");
        r.stats["_rl_sources"] = sources;
        mix::write_not_run(r.stats); /* member set: children from the block listing, not the labels */
        return r;
    }

    /* the --e2-raidz path: each block row through read_row_tolerant(row.rmap, stream.children,
     * 1 << ashift) -- no verifier; the served-rebuilt list is passed as well (only appended
     * to, so the output is unchanged) */
    r.pr.data.assign(size_t(total), 0);
    uint64_t n_recovered_ranges = 0, recovered_bytes = 0;
    uint64_t calls = 0, split_calls = 0;
    bool served_eq = true, single_eq = true;
    Json mismatches = Json::array();
    bool any_source = false;
    const auto &zblocks = zb.at("blocks").items();
    EofKnownTally eof_tally;
    for (size_t bi = 0; bi < zblocks.size(); bi++) {
        const uint64_t file_off = ju64(zblocks[bi].at("file_off"), "file_off");
        if (file_off >= total)
            break;
        const auto &brows = stream.block_rows(bi);
        std::vector<raidz::RowResult> bres(brows.size());
        std::vector<std::vector<std::pair<uint64_t, uint64_t>>> bserved(brows.size());
        for (size_t j = 0; j < brows.size(); j++) {
            bres[j] = raidz::read_row_tolerant(brows[j].rmap, stream.children(), uint64_t(1) << ashift, nullptr,
                                               &bserved[j]);
            calls++;
        }
        if (eof_known) {
            /* Known zeros past EOF: the rule over the whole block (rows re-solved only where the plain
             * read left a gap) */
            const uint64_t psize = ju64(zblocks[bi].at("psize"), "psize");
            std::vector<std::pair<uint64_t, uint64_t>> gaps; /* block-relative, each row's clipped to its data */
            for (size_t j = 0; j < brows.size(); j++)
                for (const auto &f : bres[j].failures) {
                    const uint64_t lo = f.off, hi = std::min<uint64_t>(f.off + f.len, brows[j].data_size);
                    if (hi > lo)
                        gaps.emplace_back(brows[j].abd_offset + lo, hi - lo);
                }
            if (file_off + psize > eof_size && !gaps.empty()) {
                if (uncompressed(zblocks[bi])) {
                    draid::BlockKnown bk = draid::block_known(brows, stream.children(), uint64_t(1) << ashift, psize,
                                                              file_off, eof_size, eof_cksums[bi], gaps,
                                                              listing_block_unencrypted(zblocks[bi]));
                    eof_tally.add(std::to_string(bi), bk.oc);
                    if (bk.oc.served) {
                        for (size_t j = 0; j < brows.size(); j++) {
                            bres[j] = std::move(bk.rows[j]);
                            if (!bk.served[j].empty() || bres[j].detail)
                                bres[j].detail =
                                    bk.oc.unverified
                                        ? raidz::known_add_unverified_note(bres[j].detail, bk.oc.n_unreadable,
                                                                           bk.oc.unsolved_bytes)
                                        : raidz::known_add_note(bres[j].detail, bk.oc.n_unreadable);
                            bserved[j] = std::move(bk.served[j]);
                        }
                    } else if (bk.oc.attempted) {
                        for (size_t j = 0; j < brows.size(); j++)
                            for (auto &f : bres[j].failures)
                                if (raidz::known_overlaps(brows[j].abd_offset + f.off, f.len, bk.oc.closable))
                                    f.reason = raidz::known_mark(f.reason, bk.oc.why);
                    }
                } else {
                    eof_tally.blocks_not_uncompressed++;
                }
            }
        }
        for (size_t j = 0; j < brows.size(); j++) {
            const auto &row = brows[j];
            const std::vector<std::pair<uint64_t, uint64_t>> &served = bserved[j];
            const raidz::RowResult &res = bres[j];
            const uint64_t fo = file_off + row.abd_offset;
            const int64_t n = std::min<int64_t>(int64_t(row.data_size), int64_t(total) - int64_t(fo));
            if (n <= 0) {
                continue;
            }
            const uint64_t un = uint64_t(n);
            const size_t ncopy = size_t(std::min<uint64_t>(un, res.data.size()));
            std::copy(res.data.begin(), res.data.begin() + long(ncopy), r.pr.data.begin() + long(fo));
            for (const auto &f : res.failures) {
                const uint64_t s = f.off, e = std::min<uint64_t>(f.off + f.len, un);
                if (e > s)
                    r.pr.failures.push_back(Gap{fo + s, e - s, "block " + std::to_string(bi) + ": " + f.reason});
            }
            if (!res.detail) {
                if (!served.empty())
                    mismatches.push_back([&] {
                        Json m = Json::array();
                        m.push_back("rebuilt_out without detail");
                        m.push_back(fo);
                        return m;
                    }());
                continue;
            }
            n_recovered_ranges++;
            recovered_bytes += un;
            /* the rebuilt labels of a dRAID row
             * (fo = blk.file_off + row.abd_offset, n = min(row.data_size, total - fo)) */
            any_source = true;
            const std::string &detail = *res.detail;
            if (detail.find("block checksum verified") == std::string::npos) {
                split_calls++;
                std::vector<std::pair<uint64_t, uint64_t>> per;
                std::set<size_t> single_entries;
                for (const auto &sp : res.served) {
                    per.emplace_back(sp.off, sp.len);
                    if (!sp.cross_checked)
                        single_entries.insert(sp.entry);
                }
                if (merge_pairs(per) != merge_pairs(served)) {
                    served_eq = false;
                    Json m = Json::array();
                    m.push_back("served");
                    m.push_back(fo);
                    m.push_back(uint64_t(per.size()));
                    m.push_back(uint64_t(served.size()));
                    mismatches.push_back(m);
                }
                const uint64_t want = single_count_of(detail);
                if (detail.find("have disagreeing parity rebuilds") == std::string::npos &&
                    single_entries.size() != want) {
                    single_eq = false;
                    Json m = Json::array();
                    m.push_back("single");
                    m.push_back(fo);
                    m.push_back(uint64_t(single_entries.size()));
                    m.push_back(want);
                    mismatches.push_back(m);
                }
            }
            for (const auto &l : raidz::rebuilt_labels(res, served)) {
                const uint64_t s = l.off, e = std::min<uint64_t>(l.off + l.len, un);
                if (e > s)
                    r.pr.recovered.push_back(Rebuilt{fo + s, e - s, l.verdict, detail});
            }
        }
    }
    if (eof_known)
        r.stats["zfs_eof_known"] = eof_tally.json();
    r.stats["n_recovered_ranges"] = n_recovered_ranges;
    r.stats["recovered_bytes"] = recovered_bytes;
    if (any_source)
        sources.push_back("read_row_tolerant rebuilt_out: the reader's served-rebuilt ranges per dRAID row");
    r.stats["_rl_sources"] = sources;
    Json checks = Json::object();
    checks["read_row_tolerant_calls"] = calls;
    checks["per_position_split_calls"] = split_calls;
    checks["served_equals_rebuilt_out"] = served_eq;
    checks["single_count_equals_detail"] = single_eq;
    checks["mismatches"] = mismatches;
    r.stats["_rl_self_checks"] = checks;
    mix::write_not_run(r.stats); /* member set: children from the block listing, not the labels */
    return r;
}

/*
 * Volume mode: one survivor set. images = the survivors only (a missing member
 * is not passed at all); --slots N... = the image index each one is labelled with in the output
 * (default 0..k-1); --zfs-blocks = the blockmap (blocks
 * [{dva_offset, psize, fletcher4}], file_size, optional indirect). The volume is the file:
 * DraidStream over the blockmap's blocks, min(file_size, stream size) bytes.
 */
VolumeHandle draid_open_volume(const Request &req) {
    if (req.zfs_blocks.empty())
        throw Refusal("arguments", "draid volume mode needs --zfs-blocks (the blockmap: the file's L0 block list)");
    const std::string bm_text = file_bytes(req.zfs_blocks);
    const Json doc = Json::parse(bm_text);
    std::vector<draid::DraidBlock> blocks = blocks_of(doc);
    const uint64_t file_size = ju64(doc.at("file_size"), "file_size");

    /* members: {image index: path}; labels are read in sorted index order, children in
     * insertion order (a repeated index keeps its last path, first position) */
    std::vector<std::pair<int, size_t>> order; /* (image index, position in req.images) */
    for (size_t i = 0; i < req.images.size(); i++) {
        const int idx = req.slots.empty() ? int(i) : req.slots[i];
        auto it = std::find_if(order.begin(), order.end(), [&](const auto &p) { return p.first == idx; });
        if (it != order.end())
            it->second = i;
        else
            order.emplace_back(idx, i);
    }
    auto members = open_members(req.images, req.mapfiles);
    std::vector<std::pair<int, size_t>> sorted_order = order;
    std::sort(sorted_order.begin(), sorted_order.end());

    using Geo = std::array<uint64_t, 6>;
    std::map<int, Geo> geo;
    std::map<int, int> child_of_image;
    std::map<int, std::pair<uint64_t, uint64_t>> parts;

    /* Member set (specification §1-5): every survivor's own label identity first. NVList.getIntValue
     * answers 0 for an absent key; ZFS never writes a zero guid, so 0 reads as "absent". */
    struct Lab {
        std::unique_ptr<NVList> label;
        std::string error;  /* why label 0 did not parse (unlabeled) */
        uint64_t pool_guid = 0, top_guid = 0, guid = 0, txg = 0;
        std::vector<std::pair<uint64_t, uint64_t>> children; /* (guid, id) of vdev_tree.children */
        std::optional<uint64_t> claimed;                      /* the child id its own guid names */
    };
    std::map<int, Lab> labs; /* by image index */
    std::map<int, size_t> pos_of;
    for (const auto &[img_idx, pos] : sorted_order) {
        const std::string &path = req.images[pos];
        auto part = draid::gpt_first_partition(path);
        parts[img_idx] = part;
        pos_of[img_idx] = pos;
        /* read_label_config(label 0): the nvlist at VDEV_LABEL_VDEV_PHYS_OFFSET, raw "rb" */
        std::vector<uint8_t> raw;
        {
            int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0)
                throw std::runtime_error("cannot open " + path + ": " + std::strerror(errno));
            raw.assign(size_t(VDEV_PHYS_SIZE), 0);
            ssize_t got = ::pread(fd, raw.data(), raw.size(), off_t(part.first + VDEV_LABEL_VDEV_PHYS_OFFSET));
            ::close(fd);
            if (got < 0)
                throw std::runtime_error("read failed: " + path);
        }
        Lab &l = labs[img_idx];
        try {
            l.label.reset(new NVList(TSK_BIG_ENDIAN, raw.data() + NVLIST_XDR_HEADER));
        } catch (const char *e) {
            l.error = "Label at offset 0x0 has no valid config nvlist: " + std::string(e);
            continue;
        } catch (const std::exception &e) {
            l.error = "Label at offset 0x0 has no valid config nvlist: " + std::string(e.what());
            continue;
        }
        l.pool_guid = l.label->getIntValue("pool_guid");
        l.top_guid = l.label->getIntValue("top_guid");
        l.guid = l.label->getIntValue("guid");
        l.txg = l.label->getIntValue("txg");
        if (!l.label->getNVListArray("vdev_tree").empty()) {
            NVList *tree = l.label->getNVListArray("vdev_tree").at(0);
            for (NVList *k : tree->getNVListArray("children")) {
                l.children.emplace_back(k->getIntValue("guid"), k->getIntValue("id"));
                if (!l.claimed && l.guid && k->getIntValue("guid") == l.guid)
                    l.claimed = k->getIntValue("id");
            }
        }
    }
    /* Member set §1-5: the ZFS member-set selection (slot = the child's id,
     * inputs named by their image index) */
    mix::Info info;
    std::vector<int> order_idx;
    std::vector<mix::ZfsLabel> zl;
    for (const auto &[img_idx, pos] : sorted_order) {
        (void)pos;
        order_idx.push_back(img_idx);
        const Lab &l = labs[img_idx];
        mix::ZfsLabel z;
        if (l.label) {
            z.readable = true;
            if (l.pool_guid) z.pool_guid = l.pool_guid;
            if (l.top_guid) z.top_guid = l.top_guid;
            if (l.guid) z.guid = l.guid;
            if (l.txg) z.txg = l.txg;
            for (const auto &c : l.children)
                z.children.push_back({c.first ? std::optional<uint64_t>(c.first) : std::nullopt, int64_t(c.second)});
        }
        zl.push_back(z);
    }
    mix::ZfsSelection sel;
    try {
        sel = mix::zfs_select_members(zl, mix::requested_configuration(req), true, order_idx, info);
    } catch (const mix::MemberSetError &) {
        throw;
    } catch (const std::runtime_error &e) {
        /* no survivor has a readable label 0: the first one's own error, as without the member-set check */
        throw Refusal("draid_label", labs[order_idx.front()].error.empty() ? std::string(e.what())
                                                                            : labs[order_idx.front()].error);
    }
    const Lab &A = labs[order_idx[size_t(sel.anchor)]];
    for (const auto &[slot, p] : sel.roles) {
        const int img_idx = order_idx[size_t(p)];
        const Lab &own = labs[img_idx];
        NVList *lab = own.label ? own.label.get() : A.label.get(); /* eliminated: the anchor's label */
        if (lab->getNVListArray("vdev_tree").empty())
            throw Refusal("draid_label", "member image " + std::to_string(img_idx) + ": label has no vdev_tree");
        /* the earlier dRAID support's topology recognition */
        ZFSVdev vdev(lab);
        if (vdev.getType() != "draid")
            throw Refusal("draid_label", "member image " + std::to_string(img_idx) + ": vdev_tree type '" +
                                             vdev.getType() + "' is not draid");
        const uint64_t nparity = vdev.getParity(), ndata = vdev.getDraidNdata(), nspares = vdev.getDraidNspares(),
                       ngroups = vdev.getDraidNgroups(), nchildren = vdev.getNoChildren();
        /* validate the label's geometry */
        if (nparity < 1 || nparity > 3)
            throw Refusal("draid_label", "Unsupported/invalid dRAID nparity: " + std::to_string(nparity) +
                                             " (must be 1, 2 or 3)");
        if (ndata < 1)
            throw Refusal("draid_label", "dRAID vdev reports ndata=" + std::to_string(ndata) + " (must be >= 1)");
        if (ngroups < 1)
            throw Refusal("draid_label", "dRAID vdev reports ngroups=" + std::to_string(ngroups) + " (must be >= 1)");
        const int64_t ndisks_l = int64_t(nchildren) - int64_t(nspares);
        if (int64_t(ndata + nparity) > ndisks_l)
            throw Refusal("draid_label", "dRAID group width " + std::to_string(ndata + nparity) + " (ndata " +
                                             std::to_string(ndata) + " + nparity " + std::to_string(nparity) +
                                             ") exceeds the " + std::to_string(ndisks_l) +
                                             " non-spare children of " + std::to_string(nchildren) + " (" +
                                             std::to_string(nspares) + " spares)");
        geo[img_idx] = Geo{nchildren, nparity, ndata, nspares, ngroups, vdev.getAshift()};
        child_of_image[img_idx] = int(slot);
    }
    if (geo.empty())
        throw Refusal("arguments", "draid volume mode needs at least one survivor image");
    {
        std::set<Geo> distinct;
        for (const auto &kv : geo)
            distinct.insert(kv.second);
        if (distinct.size() != 1) {
            std::string s = "{";
            bool first = true;
            for (const auto &kv : geo) {
                s += (first ? "" : ", ") + std::to_string(kv.first) + ": (";
                for (size_t i = 0; i < 6; i++)
                    s += (i ? ", " : "") + std::to_string(kv.second[i]);
                s += ")";
                first = false;
            }
            throw Refusal("draid_label", "survivors disagree on the dRAID geometry: " + s + "}");
        }
    }
    const Geo g = geo.begin()->second;
    const draid::DraidConfig config{int(g[0]), int(g[1]), int(g[2]), int(g[3]), int(g[4]), int(g[5])};
    auto perms = std::make_shared<const draid::Perms>(config.perms()); /* throws unless the table verifies */
    const std::vector<uint8_t> flat = draid::flatten(*perms);

    raidz::Children children;
    for (const auto &[img_idx, pos] : order) {
        if (!child_of_image.count(img_idx)) /* member set: excluded, never read */
            continue;
        const auto &part = parts.at(img_idx);
        /* window: [off + 4 MiB, off + size) */
        const uint64_t wsize = part.second > VDEV_LABEL_START_SIZE ? part.second - VDEV_LABEL_START_SIZE : 0;
        children[child_of_image.at(img_idx)] =
            std::make_shared<draid::PyFlakySource>(members[pos], part.first + VDEV_LABEL_START_SIZE, wsize);
    }
    auto stream = std::make_shared<draid::DraidStream>(config, children, blocks, perms);

    /* Elimination check: a member placed by elimination carries no identity; it stays
     * only if every complete block it holds data for matches the blockmap's fletcher-4. Otherwise it is
     * read as ABSENT (rebuilt from parity where the other members allow, else a gap), and the meta says
     * so. Runs only when the selection placed a member by elimination. --opt elimination_check=off keeps
     * the placement unchecked. */
    for (const auto &[pos_e, slot_e] : sel.eliminated) {
        const int img_e = order_idx[size_t(pos_e)];
        auto oit = req.opts.find("elimination_check");
        if (oit != req.opts.end() && oit->second == "off") {
            mix::elimination_check_not_run(info, slot_e, img_e, "--opt elimination_check=off");
            continue;
        }
        RawScan cscan{bm_text};
        const RawJ craw = cscan.value();
        const RawJ *crb = craw.get("blocks");
        std::vector<std::optional<std::array<uint64_t, 4>>> cks(blocks.size());
        for (size_t i = 0; i < blocks.size() && crb && i < crb->items.size(); i++) {
            const RawJ *w = crb->items[i].get("fletcher4");
            if (!w || w->kind != RawJ::Arr || w->items.size() != 4)
                continue;
            std::array<uint64_t, 4> a{};
            bool ok = true;
            for (size_t k = 0; k < 4 && ok; k++) {
                auto v = exact_u64_literal(w->items[k]);
                ok = bool(v);
                if (v)
                    a[k] = *v;
            }
            if (ok)
                cks[i] = a;
        }
        const draid::ChildChecksumCheck c = draid::check_child_by_checksums(*stream, int(slot_e), cks);
        Json chk = Json::object();
        chk["child"] = c.child;
        chk["n_blocks"] = c.n_blocks;
        chk["contributed"] = c.contributed;
        chk["checked"] = c.checked;
        chk["verified"] = c.verified;
        chk["failed"] = c.failed;
        chk["unchecked"] = c.unchecked();
        chk["verdict"] = c.verdict();
        Json fb = Json::array();
        for (size_t k = 0; k < c.failed_blocks.size() && k < 64; k++)
            fb.push_back(c.failed_blocks[k]);
        chk["failed_blocks_first"] = fb;
        chk["checksum_source"] = std::string("blockmap fletcher4 (the oracle block list)");
        if (!mix::apply_elimination_check(info, slot_e, img_e, chk)) {
            children.erase(int(slot_e));
            child_of_image.erase(img_e);
            geo.erase(img_e);
            stream = std::make_shared<draid::DraidStream>(config, children, blocks, perms);
        }
    }

    /* the file through stream->read_partial from 0 to file_size, block by block (the same ranges, the same order),
     * keeping per block only what the meta needs; the CLI then reads the volume itself */
    const uint64_t length = std::min(file_size, stream->size());
    Json failures = Json::array(), recovered = Json::array();
    std::vector<bool> failed(blocks.size(), false);
    std::vector<std::vector<uint8_t>> block_data_ck(blocks.size()); /* fletcher-4 words per complete block */
    const auto &docblocks = doc.at("blocks").items();
    RawScan scan{bm_text};
    const RawJ raw_doc = scan.value();
    static const std::vector<RawJ> no_items;
    const RawJ *rb = raw_doc.get("blocks"), *ri = raw_doc.get("indirect");
    const std::vector<RawJ> &raw_blocks = rb ? rb->items : no_items, &raw_ind = ri ? ri->items : no_items;
    uint64_t n_complete = 0, n_ck_ok = 0;
    Json ck_bad = Json::array();
    bool any_fail = false, any_rec = false;
    for (size_t i = 0; i < blocks.size(); i++) {
        const uint64_t bstart = stream->starts()[i], bend = bstart + blocks[i].psize;
        std::vector<uint8_t> slice; /* res.data[starts[i] : starts[i] + psize] */
        if (length > 0 && bend > 0 && bstart < length) {
            PartialRead res = stream->read_block_partial(i);
            const uint64_t lo = bstart, hi = std::min(length, bend);
            slice.assign(res.data.begin(), res.data.begin() + long(hi - lo));
            for (const auto &f : res.failures) {
                const uint64_t a = std::max(lo, bstart + f.off), b = std::min(hi, bstart + f.off + f.len);
                if (b > a) {
                    Json x = Json::array();
                    x.push_back(a);
                    x.push_back(b - a);
                    x.push_back(f.reason);
                    failures.push_back(x);
                    failed[i] = true; /* a failure lies inside this block's own span */
                    any_fail = true;
                }
            }
            for (const auto &rr : res.recovered) {
                const uint64_t a = std::max(lo, bstart + rr.off), b = std::min(hi, bstart + rr.off + rr.len);
                if (b > a) {
                    Json x = Json::array();
                    x.push_back(a);
                    x.push_back(b - a);
                    x.push_back(rr.how);
                    recovered.push_back(x);
                    any_rec = true;
                }
            }
        }
        if (failed[i])
            continue;
        n_complete++;
        bool ok = false;
        if (slice.size() % 4 == 0 && i < docblocks.size() && docblocks[i].has("fletcher4")) {
            auto w = raidz::fletcher4(slice.data(), slice.size());
            ok = fletcher4_equals(i < raw_blocks.size() ? &raw_blocks[i] : nullptr, {w[0], w[1], w[2], w[3]});
        } else if (slice.size() % 4) {
            throw raidz::RAIDZError("fletcher-4 input must be a multiple of 4 bytes, got " + std::to_string(slice.size()));
        }
        if (ok)
            n_ck_ok++;
        else
            ck_bad.push_back(uint64_t(i));
    }

    /* the file's L1 indirect block(s), read through the same children and checked against the
     * checksum the parent pointer records */
    Json l1 = Json::array();
    if (doc.has("indirect")) {
        size_t ind_i = size_t(-1);
        for (const auto &ind : doc.at("indirect").items()) {
            ind_i++;
            const uint64_t dva = ju64(ind.at("dva_offset"), "dva_offset"), psize = ju64(ind.at("psize"), "psize");
            draid::DraidStream s1(config, children, {{dva, psize}}, perms);
            PartialRead r1 = s1.read_partial_py(0, psize);
            const auto &rows1 = s1.block_rows(0);
            if (rows1.size() != 1)
                throw std::runtime_error(rows1.size() > 1 ? "too many values to unpack (expected 1)"
                                                          : "not enough values to unpack (expected 1, got 0)");
            const auto &row1 = rows1[0];
            std::vector<int> par, dat;
            for (const auto &c : row1.rmap.parity_columns())
                par.push_back(c.devidx);
            for (const auto &c : row1.rmap.data_columns())
                dat.push_back(c.devidx);
            bool verified = false;
            if (r1.failures.empty()) {
                auto w = raidz::fletcher4(r1.data.data(), r1.data.size());
                verified = fletcher4_equals(ind_i < raw_ind.size() ? &raw_ind[ind_i] : nullptr, {w[0], w[1], w[2], w[3]});
            }
            Json e = Json::object();
            e["level"] = ind.at("level");
            e["dva_offset"] = dva;
            e["psize"] = psize;
            e["perm"] = row1.perm;
            e["parity_children"] = int_list(par);
            e["data_children"] = int_list(dat);
            e["failed_bytes"] = r1.failed_bytes();
            e["checksum_verified"] = verified;
            l1.push_back(e);
        }
    }

    Json rows_by_perm = Json::object();
    for (size_t i = 0; i < blocks.size(); i++) {
        for (const auto &row : stream->block_rows(i)) {
            const std::string key = std::to_string(row.perm);
            if (!rows_by_perm.has(key)) {
                std::set<int> used;
                std::vector<int> par, dat, spare;
                for (const auto &c : row.rmap.columns)
                    used.insert(c.devidx);
                for (const auto &c : row.rmap.parity_columns())
                    par.push_back(c.devidx);
                for (const auto &c : row.rmap.data_columns())
                    dat.push_back(c.devidx);
                for (int c = 0; c < config.children; c++)
                    if (!used.count(c))
                        spare.push_back(c);
                Json ent = Json::object();
                ent["parity_children"] = int_list(par);
                ent["data_children"] = int_list(dat);
                ent["spare_children"] = int_list(spare);
                ent["data_bytes"] = uint64_t(0);
                rows_by_perm[key] = ent;
            }
            Json &ent = rows_by_perm[key];
            ent["data_bytes"] = ent.at("data_bytes").as_uint() + row.data_size;
        }
    }

    VolumeHandle h;
    h.volume = std::make_shared<OffsetSource>(stream, 0, length);
    Json &m = h.meta;
    m["format"] = "draid";
    m["stream_class"] = "DraidStream";
    m["layers"] = Json::array();
    m["recovered_kind"] = "parity_reconstruction";
    m["reader_module"] = READER_MODULE;
    m["read_length_bytes"] = file_size;
    m["failures"] = failures;
    m["recovered"] = recovered;
    set_read_outcome(m, any_fail ? "partial" : any_rec ? "recovered" : "normal");
    Json geometry = Json::object();
    geometry["children"] = config.children;
    geometry["nparity"] = config.nparity;
    geometry["ndata"] = config.ndata;
    geometry["nspares"] = config.nspares;
    geometry["ngroups"] = config.ngroups;
    geometry["ashift"] = config.ashift;
    geometry["groupwidth"] = config.groupwidth();
    geometry["ndisks"] = config.ndisks();
    m["geometry"] = geometry;
    std::vector<int> from;
    for (const auto &kv : geo)
        from.push_back(kv.first);
    m["geometry_read_from_images"] = int_list(from);
    Json coi = Json::object();
    for (const auto &kv : child_of_image)
        coi[std::to_string(kv.first)] = kv.second;
    m["child_of_image"] = coi;
    {
        char b[32];
        std::snprintf(b, sizeof b, "0x%016llx",
                      static_cast<unsigned long long>(draid::fletcher4_word0(flat.data(), flat.size())));
        m["perm_table_checksum"] = std::string(b);
        std::snprintf(b, sizeof b, "0x%016llx",
                      static_cast<unsigned long long>(draid::draid_maps().at(config.children).checksum));
        m["perm_table_checksum_expected"] = std::string(b);
    }
    m["perm_table_sha256"] = sha256_hex(flat.data(), flat.size());
    m["rows_by_perm"] = rows_by_perm;
    m["n_blocks_total"] = uint64_t(blocks.size());
    m["n_blocks_complete"] = n_complete;
    m["n_blocks_checksum_verified"] = n_ck_ok;
    m["blocks_complete_but_checksum_bad"] = ck_bad;
    m["indirect"] = l1;
    m["blockmap_sha256"] = sha256_hex(reinterpret_cast<const uint8_t *>(bm_text.data()), bm_text.size());
    info.write(m);
    return h;
}

} // namespace tsk_raid
