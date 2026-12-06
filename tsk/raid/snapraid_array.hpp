/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * SnapRAID array recovery: SnapraidArray.recover_file_partial (the parity-past-limit reader),
 * and the legacy control reader (Mode::Legacy9d3f933).
 *
 * The data disks and the parity file are reached through two small interfaces (DiskReader,
 * ParityReader) so the algorithm is independent of how the bytes are read: snapraid.cpp backs them
 * with TSK's ext4 code over MemberSources, the [snapraid] unit tests with in-memory files. A read
 * that fails carries an error string (an I/O error or a recovery error); that string is what goes
 * into a failure reason.
 *
 * Modes (Mode):
 *   PastLimit  parity rebuild past the single-parity limit ("reconstructed_partial"),
 *              whole-block rebuilds checked against the content file's spooky2 block hash, deleted
 *              blocks still in parity treated as unknown contributions.
 *   WithinLimit (the default; tsk_raidread without --past-limit) PastLimit with the past-limit branch
 *              switched off: a position with any other unknown contribution fails as a whole block,
 *              with the reason of a failed co-owner read (its first error). Hash check
 *              and deleted-block handling as in PastLimit.
 *   Legacy9d3f933  the legacy control mode (no hash check, no deleted-block unknowns, no
 *              past-limit, detail "XOR-reconstructed from parity + N other disk(s)"), so the
 *              control arm can be compared string for string.
 *
 * Only parity level 0 is used (RecoveryError when the content file records no level 0).
 * Levels >= 1 are parsed (content parser) but never read: there is no multi-parity
 * (Cauchy / RAID-6) recovery.
 *
 * PastLimit with granule 512 (the default of snapraid.cpp's --past-limit) is the
 * per-sector rebuild: a block whose whole-block path leaves bytes unreturned is redone
 * per byte range (recover_block_ranges); a byte is lost only where the target and a second contribution
 * are unreadable at that byte.
 */
#ifndef TSK_RAID_SNAPRAID_ARRAY_HPP
#define TSK_RAID_SNAPRAID_ARRAY_HPP

#include "snapraid_content.hpp"
#include "snapraid_hash.hpp"

#include <algorithm>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace tsk_raid {
namespace snapraid {

/* The outcome of one read: bytes, or the error message. */
struct ReadOutcome {
    bool ok = false;
    std::vector<uint8_t> data;
    std::string error;
    static ReadOutcome good(std::vector<uint8_t> d) {
        ReadOutcome r;
        r.ok = true;
        r.data = std::move(d);
        return r;
    }
    static ReadOutcome bad(std::string e) {
        ReadOutcome r;
        r.error = std::move(e);
        return r;
    }
};

/* DiskReader::read_block: the block_idx-th block_size-byte block of `path` as it sits on the disk
 * now, zero-padded to block_size (the file's bytes are min(block_size, file_size - offset), with
 * file_size the CONTENT FILE's size; a live file shorter than that reads short and is padded). */
/* (data, unreadable block-relative [start, end) ranges) of one ranged read */
using Ranges = std::vector<std::pair<uint64_t, uint64_t>>;

class DiskReader {
  public:
    virtual ~DiskReader() = default;
    virtual ReadOutcome read_block(const std::string &path, uint64_t block_idx, uint64_t block_size,
                                   uint64_t file_size) = 0;
    /* read_block_ranges: read_block that does not give up
     * on the whole block when part of it is unreadable. ok: data = the block zero-padded to
     * block_size (zero over `bad`), bad = the block-relative byte ranges (within the file's bytes of
     * this block) that could not be read, exact to `granule` (block-relative granules). Not ok: a
     * metadata error (inode / extent map), as read_block reports it. The default (a reader without
     * ranged reads, e.g. the in-memory test disks): the whole block, or nothing. */
    virtual ReadOutcome read_block_ranges(const std::string &path, uint64_t block_idx, uint64_t block_size,
                                          uint64_t file_size, uint64_t granule, Ranges &bad) {
        (void)granule;
        bad.clear();
        return read_block(path, block_idx, block_size, file_size);
    }
};

/* ParityReader::read_block: block_size bytes at position * block_size; past the end -> zeros, short
 * -> zero padded. */
class ParityReader {
  public:
    virtual ~ParityReader() = default;
    virtual ReadOutcome read_block(uint64_t position) = 0;
    /* as DiskReader::read_block_ranges, for the parity file's block `position` */
    virtual ReadOutcome read_block_ranges(uint64_t position, uint64_t granule, Ranges &bad) {
        (void)granule;
        bad.clear();
        return read_block(position);
    }
};

/* The parity file, opened lazily; on failure returns nullptr and sets err. */
using ParityOpener = std::function<std::shared_ptr<ParityReader>(std::string &err)>;

struct UnrecoverableBlock {
    uint64_t position;
    std::string reason;
    uint64_t start = 0;
    std::optional<uint64_t> end; /* nullopt: to the end of the file's bytes in this block */
};

struct RecoveredBlock {
    uint64_t position;
    std::string source; /* "direct" | "reconstructed" | "reconstructed_partial" */
    std::string detail;
    uint64_t start = 0;
    std::optional<uint64_t> end;
    std::optional<bool> verified;
};

struct PartialRecovery {
    std::vector<uint8_t> data;
    std::vector<UnrecoverableBlock> failures;
    std::vector<RecoveredBlock> recovered;
    /* The read-level outcome: "normal" | "recovered" | "partial". Not the per-range verdict of a RecoveredBlock. */
    std::string outcome() const {
        if (!failures.empty())
            return "partial";
        for (const auto &r : recovered)
            if (r.source != "direct")
                return "recovered";
        return "normal";
    }
    /* Deprecated alias of outcome(); it is the read-level outcome, not a range verdict. */
    [[deprecated("use outcome()")]] std::string verdict() const { return outcome(); }
};

enum class Mode { WithinLimit, PastLimit, Legacy9d3f933 };

inline std::string join(const std::vector<std::string> &v, const std::string &sep) {
    std::string o;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i)
            o += sep;
        o += v[i];
    }
    return o;
}

inline void xor_into(std::vector<uint8_t> &acc, const std::vector<uint8_t> &d) {
    /* acc ^= d, byte by byte; acc keeps its length (a shorter d XORs only its own bytes) */
    size_t n = std::min(acc.size(), d.size());
    for (size_t i = 0; i < n; ++i)
        acc[i] ^= d[i];
}

class SnapraidArray {
  public:
    SnapraidArray(const ContentFile &content, std::map<std::string, std::shared_ptr<DiskReader>> disks,
                  ParityOpener parity_opener)
        : m_c(content), m_disks(std::move(disks)), m_open_parity(std::move(parity_opener)) {}

    const ContentFile &content() const { return m_c; }
    bool has_disk(const std::string &name) const { return m_disks.count(name) != 0; }

    /* granule (PastLimit only): 0 = whole blocks only;
     * 512 = whenever the whole-block path would leave a byte of a block unreturned (the parity does
     * not read, or another contribution is unknown), the block is redone per byte range
     * (recover_block_ranges). */
    PartialRecovery recover_file_partial(const std::string &disk_name, const std::string &path,
                                         Mode mode = Mode::WithinLimit, uint64_t granule = 0) {
        if (mode != Mode::PastLimit)
            granule = 0;
        const FileEntry *target = m_c.get_file(disk_name, path);
        if (!target)
            throw RecoveryError("Content file has no record of '" + disk_name + ":" + path + "'");
        if (!m_c.parity_levels.count(0))
            throw RecoveryError("Content file records no parity level 0 -- nothing to recover from");

        const uint64_t bs = m_c.block_size;
        std::map<uint64_t, const DiskMapping *> disks_by_index;
        for (const auto &d : m_c.disks)
            disks_by_index[d.mapping_index] = &d;
        PartialRecovery res;
        std::vector<uint8_t> out(target->blocks.size() * bs, 0);
        std::shared_ptr<ParityReader> parity; /* opened lazily -- only if a block actually needs it */

        for (size_t i = 0; i < target->blocks.size(); ++i) {
            const Block &block = target->blocks[i];
            const uint64_t base = i * bs;
            const uint64_t tlen = target->size > base ? std::min(bs, target->size - base) : 0;

            ReadOutcome direct = read_disk(disk_name, target->path, i, bs, target->size);
            if (direct.ok) {
                std::copy(direct.data.begin(), direct.data.begin() + bs, out.begin() + base);
                res.recovered.push_back({block.position, "direct",
                                         "read directly from " + disk_name + ":" + target->path, 0, std::nullopt,
                                         std::nullopt});
                continue;
            }

            ReadOutcome pb;
            if (!parity) {
                std::string err;
                parity = m_open_parity ? m_open_parity(err) : nullptr;
                if (!parity) {
                    if (granule) {
                        take_ranges(res, out, *target, disk_name, i, block, granule, parity, disks_by_index);
                        continue;
                    }
                    res.failures.push_back({block.position, err, 0, std::nullopt});
                    continue;
                }
            }
            pb = parity->read_block(block.position);
            if (!pb.ok) {
                if (granule) {
                    take_ranges(res, out, *target, disk_name, i, block, granule, parity, disks_by_index);
                    continue;
                }
                res.failures.push_back({block.position, pb.error, 0, std::nullopt});
                continue;
            }
            std::vector<uint8_t> parity_bytes = pb.data;
            parity_bytes.resize(bs, 0);

            if (mode == Mode::Legacy9d3f933) {
                legacy_block(*target, block, base, parity_bytes, disks_by_index, out, res);
                continue;
            }

            /* every other contribution to this parity row: known (read) or unknown (with how far
             * its file bytes reach into the block -- beyond that it is zero padding) */
            struct Known {
                std::string label;
                const Block *blk;
                std::vector<uint8_t> live;
                uint64_t olen;
            };
            std::vector<Known> known;
            std::vector<std::pair<std::string, uint64_t>> unknown;
            std::optional<std::string> first_error;
            for (const auto &own : owners_at(block.position)) {
                const FileEntry *of = own.file;
                if (of == target)
                    continue;
                const DiskMapping *od = disks_by_index.at(own.disk_index);
                std::string label = od->name + ":" + of->path;
                uint64_t ob = own.block_idx * bs;
                uint64_t olen = of->size > ob ? std::min(bs, of->size - ob) : 0;
                ReadOutcome lv = read_disk(od->name, of->path, own.block_idx, bs, of->size);
                if (!lv.ok) {
                    if (!first_error)
                        first_error = lv.error;
                    unknown.emplace_back(label, olen);
                    continue;
                }
                known.push_back({label, &of->blocks[own.block_idx], std::move(lv.data), olen});
            }
            for (uint64_t d_idx : deleted_at(block.position)) {
                if (d_idx != target->disk_index) {
                    auto it = disks_by_index.find(d_idx);
                    std::string name = it != disks_by_index.end() ? it->second->name
                                                                  : "disk index " + std::to_string(d_idx);
                    unknown.emplace_back(name + ": deleted block still in parity", bs);
                    if (!first_error)
                        first_error = "disk " + name + " has a deleted block at position " +
                                      std::to_string(block.position) + " whose old data parity still holds";
                }
            }

            if (unknown.empty()) {
                std::vector<uint8_t> acc = parity_bytes;
                for (const auto &k : known)
                    xor_into(acc, k.live);
                auto v = verify(block, acc.data(), tlen);
                if (v.first.has_value() && !*v.first) {
                    res.failures.push_back(
                        {block.position,
                         "XOR rebuild from parity + " + std::to_string(known.size()) + " other disk(s) rejected: " +
                             v.second + " (parity or a co-owner's live block is not the data SnapRAID synced)",
                         0, std::nullopt});
                    continue;
                }
                std::copy(acc.begin(), acc.begin() + bs, out.begin() + base);
                res.recovered.push_back({block.position, "reconstructed",
                                         "XOR-reconstructed from parity + " + std::to_string(known.size()) +
                                             " other disk(s); " + v.second,
                                         0, std::nullopt, v.first});
                continue;
            }

            if (mode == Mode::WithinLimit) {
                /* --past-limit not given: two or more unknowns at this position under single parity;
                 * the whole block fails with the reason of a failed co-owner read. */
                res.failures.push_back({block.position, *first_error, 0, std::nullopt});
                continue;
            }

            /* Past the limit: bytes at or beyond `lo` have no unknown but the target. A known
             * co-owner reaching into that range must pass its own hash check (else it is unknown). */
            std::vector<std::string> rejected;
            std::set<size_t> rejected_idx, checked;
            int n_checked = 0, n_ok = 0;
            uint64_t lo = 0;
            while (true) {
                lo = 0;
                for (const auto &u : unknown)
                    lo = std::max(lo, u.second);
                if (lo >= tlen)
                    break;
                bool moved = false;
                for (size_t k = 0; k < known.size(); ++k) {
                    if (checked.count(k) || known[k].olen <= lo)
                        continue;
                    checked.insert(k);
                    auto ok = verify(*known[k].blk, known[k].live.data(), known[k].olen);
                    ++n_checked;
                    if (ok.first.has_value() && !*ok.first) {
                        rejected.push_back(known[k].label + " (" + ok.second + ")");
                        rejected_idx.insert(k);
                        unknown.emplace_back(known[k].label, known[k].olen);
                        moved = true;
                    } else if (ok.first.has_value() && *ok.first) {
                        ++n_ok;
                    }
                }
                if (!moved)
                    break;
            }
            std::vector<Known> kept;
            for (size_t k = 0; k < known.size(); ++k)
                if (!rejected_idx.count(k))
                    kept.push_back(std::move(known[k]));
            known.swap(kept);
            std::vector<std::string> ulabels;
            for (const auto &u : unknown)
                ulabels.push_back(u.first);
            std::string unknown_labels = join(ulabels, ", ");
            if (granule) { /* some byte of this block is not returned whole-block: redo it per sector */
                take_ranges(res, out, *target, disk_name, i, block, granule, parity, disks_by_index);
                continue;
            }
            if (lo >= tlen) {
                res.failures.push_back({block.position,
                                        (first_error && rejected.empty())
                                            ? *first_error
                                            : "co-owner(s) " + unknown_labels + " unknown; rejected: " +
                                                  join(rejected, "; "),
                                        0, std::nullopt});
                continue;
            }

            std::vector<uint8_t> acc = parity_bytes;
            int n_used = 0;
            for (const auto &k : known)
                if (k.olen > lo) { /* a co-owner that ends at or before `lo` is zero in [lo, tlen) */
                    xor_into(acc, k.live);
                    ++n_used;
                }
            std::copy(acc.begin() + lo, acc.begin() + tlen, out.begin() + base + lo);
            std::string fe = first_error ? *first_error : "None";
            res.failures.push_back({block.position,
                                    "bytes [0:" + std::to_string(lo) +
                                        ") of this block: two or more unknowns under single parity (co-owner(s) " +
                                        unknown_labels + " unknown; first error: " + fe + ")" +
                                        (rejected.empty() ? std::string()
                                                          : "; rejected by their own hash: " + join(rejected, "; ")),
                                    0, lo});
            res.recovered.push_back(
                {block.position, "reconstructed_partial",
                 "bytes [" + std::to_string(lo) + ":" + std::to_string(tlen) + ") of this block XOR-rebuilt from parity + " +
                     std::to_string(n_used) + " other disk(s): every unknown co-owner (" + unknown_labels +
                     ") ends at or before byte " + std::to_string(lo) +
                     " of this block (zero padding beyond); co-owners reaching into the range hash-verified: " +
                     std::to_string(n_ok) + " of " + std::to_string(n_checked) +
                     "; UNVERIFIED: a partial block cannot be checked against its block hash",
                 lo, tlen, std::nullopt});
        }
        out.resize(target->size);
        res.data = std::move(out);
        return res;
    }

    /* (true or false, why) when the stored hash decides, (nullopt, why) when it cannot */
    std::pair<std::optional<bool>, std::string> verify(const Block &block, const uint8_t *data, uint64_t n) const {
        if (!block.hash)
            return {std::nullopt, "UNVERIFIED: no hash stored for this block (state " + py_repr_str(block.state) + ")"};
        if (block.state != "blk")
            return {std::nullopt, "UNVERIFIED: block state " + py_repr_str(block.state) +
                                      ", so its stored hash need not be of the data parity holds"};
        if (std::all_of(block.hash->begin(), block.hash->end(), [](uint8_t b) { return b == 0; }))
            return {std::nullopt, "UNVERIFIED: the stored hash is all zero"};
        auto h = block_hash(m_c.hash_algo, m_c.hash_seed, data, n, block.hash->size());
        if (!h)
            return {std::nullopt, "UNVERIFIED: " + hash_unavailable_reason(m_c.hash_algo, m_c.hash_seed)};
        std::string algo = m_c.hash_algo ? *m_c.hash_algo : "None";
        if (*h == *block.hash)
            return {true, "hash-verified (" + algo + " == the content file's block hash)"};
        return {false, algo + " does NOT match the content file's block hash"};
    }

  private:
    /* ---- per-sector reconstruction (recover_block_ranges) ------------------------------------ */
    struct Ranged {
        std::vector<uint8_t> data;
        Ranges bad;
        std::optional<std::string> err; /* a wholly unreadable block's error */
    };

    static bool hit(const Ranges &r, uint64_t a, uint64_t b) {
        for (const auto &x : r)
            if (x.first < b && x.second > a)
                return true;
        return false;
    }

    /* one data block of `path` on `disk`, by byte ranges: zero-padded data and the unreadable ranges */
    Ranged ranges_of(const std::string &disk, const std::string &path, uint64_t idx, uint64_t size, uint64_t granule) {
        const uint64_t bs = m_c.block_size;
        const uint64_t want = size > idx * bs ? std::min(bs, size - idx * bs) : 0;
        Ranged r;
        auto it = m_disks.find(disk);
        ReadOutcome o = (it == m_disks.end() || !it->second)
                            ? ReadOutcome::bad("No disk image registered for disk '" + disk + "'")
                            : it->second->read_block_ranges(path, idx, bs, size, granule, r.bad);
        if (!o.ok) {
            r.data.assign(bs, 0);
            r.bad.clear();
            if (want)
                r.bad.emplace_back(0, want);
            r.err = o.error;
            return r;
        }
        r.data = std::move(o.data);
        r.data.resize(bs, 0);
        return r;
    }

    /* the parity block at `position`, by byte ranges */
    Ranged parity_ranges(std::shared_ptr<ParityReader> &parity, uint64_t position, uint64_t granule) {
        const uint64_t bs = m_c.block_size;
        Ranged r;
        if (!parity) {
            std::string err;
            parity = m_open_parity ? m_open_parity(err) : nullptr;
            if (!parity) {
                r.data.assign(bs, 0);
                r.bad.emplace_back(0, bs);
                r.err = err;
                return r;
            }
        }
        ReadOutcome o = parity->read_block_ranges(position, granule, r.bad);
        if (!o.ok) {
            r.data.assign(bs, 0);
            r.bad.assign(1, {0, bs});
            r.err = o.error;
            return r;
        }
        r.data = std::move(o.data);
        r.data.resize(bs, 0);
        return r;
    }

    void take_ranges(PartialRecovery &res, std::vector<uint8_t> &out, const FileEntry &target,
                     const std::string &disk_name, size_t i, const Block &block, uint64_t granule,
                     std::shared_ptr<ParityReader> &parity, const std::map<uint64_t, const DiskMapping *> &disks_by_index) {
        const uint64_t bs = m_c.block_size;
        std::vector<uint8_t> data;
        recover_block_ranges(target, disk_name, i, block, granule, parity, disks_by_index, data, res);
        std::copy(data.begin(), data.begin() + long(bs), out.begin() + long(i * bs));
    }

    /* rebuild block i of target, byte range by byte range */
    void recover_block_ranges(const FileEntry &target, const std::string &disk_name, size_t i, const Block &block,
                              uint64_t granule, std::shared_ptr<ParityReader> &parity,
                              const std::map<uint64_t, const DiskMapping *> &disks_by_index, std::vector<uint8_t> &out,
                              PartialRecovery &res) {
        const uint64_t bs = m_c.block_size;
        const uint64_t pos = block.position;
        const uint64_t tlen = target.size > i * bs ? std::min(bs, target.size - i * bs) : 0;

        Ranged T = ranges_of(disk_name, target.path, i, target.size, granule);
        Ranged P = parity_ranges(parity, pos, granule);
        struct Co {
            std::string label;
            const Block *blk;
            std::vector<uint8_t> data;
            Ranges bad;
            uint64_t olen;
            std::optional<std::string> err;
        };
        std::vector<Co> cos;
        for (const auto &own : owners_at(pos)) {
            if (own.file == &target)
                continue;
            const std::string name = disks_by_index.at(own.disk_index)->name;
            const uint64_t ob = own.block_idx * bs;
            const uint64_t olen = own.file->size > ob ? std::min(bs, own.file->size - ob) : 0;
            Ranged R = ranges_of(name, own.file->path, own.block_idx, own.file->size, granule);
            cos.push_back({name + ":" + own.file->path, &own.file->blocks[own.block_idx], std::move(R.data),
                           std::move(R.bad), olen, R.err});
        }
        for (uint64_t d_idx : deleted_at(pos)) {
            if (d_idx == target.disk_index)
                continue;
            auto it = disks_by_index.find(d_idx);
            const std::string name = it != disks_by_index.end() ? it->second->name : "disk index " + std::to_string(d_idx);
            cos.push_back({name + ": deleted block still in parity", nullptr, std::vector<uint8_t>(bs, 0),
                           Ranges{{0, bs}}, bs,
                           "disk " + name + " has a deleted block at position " + std::to_string(pos) +
                               " whose old data parity still holds"});
        }
        std::vector<uint8_t> acc = P.data;
        for (const auto &c : cos)
            xor_into(acc, c.data); /* beyond a co-owner's file end its bytes are zero padding */

        enum Kind { Direct, Rebuild, Fail };
        struct Span {
            uint64_t a, b;
            Kind kind;
            std::vector<std::string> unk;
        };
        std::vector<std::string> rejected;
        std::set<size_t> checked;
        int n_checked = 0, n_ok = 0;
        std::vector<Span> spans;
        bool complete = true;
        std::vector<std::pair<uint64_t, uint64_t>> rebuilt;
        while (true) {
            std::set<uint64_t> cuts{0, tlen};
            auto add = [&](const Ranges &rs) {
                for (const auto &x : rs) {
                    cuts.insert(std::min(x.first, tlen));
                    cuts.insert(std::min(x.second, tlen));
                }
            };
            add(T.bad);
            add(P.bad);
            for (const auto &c : cos)
                add(c.bad);
            for (const auto &c : cos)
                cuts.insert(std::min(c.olen, tlen));
            std::vector<uint64_t> cv(cuts.begin(), cuts.end());
            spans.clear();
            for (size_t k = 0; k + 1 < cv.size(); ++k) {
                const uint64_t a = cv[k], b = cv[k + 1];
                if (b <= a)
                    continue;
                Kind kind;
                std::vector<std::string> unk;
                if (!hit(T.bad, a, b)) {
                    kind = Direct;
                } else {
                    if (hit(P.bad, a, b))
                        unk.push_back("parity");
                    for (const auto &c : cos)
                        if (a < c.olen && hit(c.bad, a, b))
                            unk.push_back(c.label);
                    kind = unk.empty() ? Rebuild : Fail;
                }
                if (!spans.empty() && spans.back().kind == kind && spans.back().b == a) {
                    spans.back().b = b;
                    for (const auto &u : unk)
                        if (std::find(spans.back().unk.begin(), spans.back().unk.end(), u) == spans.back().unk.end())
                            spans.back().unk.push_back(u);
                } else {
                    spans.push_back({a, b, kind, unk});
                }
            }
            complete = true;
            rebuilt.clear();
            for (const auto &sp : spans) {
                if (sp.kind == Fail)
                    complete = false;
                if (sp.kind == Rebuild)
                    rebuilt.emplace_back(sp.a, sp.b);
            }
            if (complete || rebuilt.empty())
                break;
            /* an incomplete block: a fully read co-owner that a rebuilt range uses must pass its own hash */
            bool moved = false;
            for (size_t k = 0; k < cos.size(); ++k) {
                Co &c = cos[k];
                if (!c.blk || !c.bad.empty() || c.err || checked.count(k))
                    continue;
                bool uses = false;
                for (const auto &rb : rebuilt)
                    uses = uses || rb.first < c.olen;
                if (!uses)
                    continue;
                checked.insert(k);
                auto ok = verify(*c.blk, c.data.data(), c.olen);
                ++n_checked;
                if (ok.first.has_value() && !*ok.first) {
                    rejected.push_back(c.label + " (" + ok.second + ")");
                    c.bad.assign(1, {0, c.olen});
                    moved = true;
                } else if (ok.first.has_value() && *ok.first) {
                    ++n_ok;
                }
            }
            if (!moved)
                break;
        }

        out.assign(bs, 0);
        std::copy(T.data.begin(), T.data.begin() + long(tlen), out.begin());
        int n_co = 0;
        for (const auto &c : cos)
            n_co += c.blk ? 1 : 0;
        const bool whole = spans.size() == 1; /* one kind over the block's whole file bytes: past-limit shapes */
        const std::string nco = std::to_string(n_co);
        auto rng = [](uint64_t a, uint64_t b) { return "bytes [" + std::to_string(a) + ":" + std::to_string(b) + ")"; };
        if (complete && !rebuilt.empty()) {
            for (const auto &rb : rebuilt)
                std::copy(acc.begin() + long(rb.first), acc.begin() + long(rb.second), out.begin() + long(rb.first));
            auto v = verify(block, out.data(), tlen);
            if (v.first.has_value() && !*v.first) {
                out.assign(bs, 0);
                res.failures.push_back({pos,
                                        "XOR rebuild from parity + " + nco + " other disk(s) rejected: " + v.second +
                                            " (parity or a co-owner's live block is not the data SnapRAID synced)",
                                        0, std::nullopt});
                return;
            }
            for (const auto &sp : spans) {
                if (sp.kind == Direct)
                    res.recovered.push_back({pos, "direct",
                                             rng(sp.a, sp.b) + " read directly from " + disk_name + ":" + target.path +
                                                 " (sector-granular)",
                                             sp.a, sp.b, std::nullopt});
                else if (whole)
                    res.recovered.push_back({pos, "reconstructed",
                                             "XOR-reconstructed from parity + " + nco + " other disk(s); " + v.second, 0,
                                             std::nullopt, v.first});
                else
                    res.recovered.push_back(
                        {pos, "reconstructed",
                         rng(sp.a, sp.b) + " XOR-rebuilt from parity + " + nco +
                             " other disk(s), sector-granular (the target is unreadable there, every other contribution "
                             "readable); whole block " + v.second,
                         sp.a, sp.b, v.first});
            }
            return;
        }
        const std::string rej = rejected.empty() ? "" : "; rejected by their own hash: " + join(rejected, "; ");
        std::vector<std::string> partial_co, errs;
        for (const auto &c : cos)
            if (!c.bad.empty() && !c.err && !(c.bad.size() == 1 && c.bad[0].first == 0 && c.bad[0].second == c.olen))
                partial_co.push_back(c.label);
        if (P.err)
            errs.push_back(*P.err);
        for (const auto &c : cos)
            if (c.err)
                errs.push_back(*c.err);
        for (const auto &sp : spans) {
            if (sp.kind == Direct) {
                res.recovered.push_back({pos, "direct",
                                         rng(sp.a, sp.b) + " read directly from " + disk_name + ":" + target.path +
                                             " (sector-granular)",
                                         sp.a, sp.b, std::nullopt});
            } else if (sp.kind == Rebuild) {
                std::copy(acc.begin() + long(sp.a), acc.begin() + long(sp.b), out.begin() + long(sp.a));
                res.recovered.push_back(
                    {pos, "reconstructed_partial",
                     rng(sp.a, sp.b) + " of this block XOR-rebuilt from parity + " + nco +
                         " other disk(s): the target is the only unreadable contribution there (sector-granular; an "
                         "unknown co-owner contributes zero padding past its file's end); co-owners reaching into the "
                         "range hash-verified: " + std::to_string(n_ok) + " of " + std::to_string(n_checked) + rej +
                         "; UNVERIFIED: an incomplete block cannot be checked against its block hash" +
                         (partial_co.empty() ? std::string()
                                             : "; co-owner(s) only partly readable, used unverified: " + join(partial_co, ", ")),
                     sp.a, sp.b, std::nullopt});
            } else {
                const std::string reason = rng(sp.a, sp.b) +
                                           " of this block: two or more unknowns under single parity (the target and " +
                                           join(sp.unk, ", ") + " unreadable there; first error: " +
                                           (errs.empty() ? std::string("None") : errs[0]) + ")" + rej;
                if (whole)
                    res.failures.push_back({pos, (!errs.empty() && rejected.empty()) ? errs[0] : reason, 0, std::nullopt});
                else
                    res.failures.push_back({pos, reason, sp.a, sp.b});
            }
        }
    }

    struct Owner {
        uint64_t disk_index;
        const FileEntry *file;
        size_t block_idx;
    };

    ReadOutcome read_disk(const std::string &disk, const std::string &path, uint64_t idx, uint64_t bs,
                          uint64_t fsize) {
        auto it = m_disks.find(disk);
        if (it == m_disks.end() || !it->second)
            return ReadOutcome::bad("No disk image registered for disk '" + disk + "'");
        ReadOutcome r = it->second->read_block(path, idx, bs, fsize);
        if (r.ok)
            r.data.resize(bs, 0);
        return r;
    }

    /* the owners (data disk, file, block index) of parity position `position`, from an index built once over the content file (content-file order) */
    const std::vector<Owner> &owners_at(uint64_t position) {
        if (!m_owner_built) {
            for (const auto &f : m_c.files)
                for (size_t idx = 0; idx < f.blocks.size(); ++idx)
                    m_owner_index[f.blocks[idx].position].push_back({f.disk_index, &f, idx});
            m_owner_built = true;
        }
        static const std::vector<Owner> none;
        auto it = m_owner_index.find(position);
        return it == m_owner_index.end() ? none : it->second;
    }

    std::vector<uint64_t> deleted_at(uint64_t position) {
        if (!m_deleted_built) {
            for (const auto &dp : m_c.deleted_blocks)
                m_deleted_index[dp.second].push_back(dp.first);
            m_deleted_built = true;
        }
        auto it = m_deleted_index.find(position);
        return it == m_deleted_index.end() ? std::vector<uint64_t>() : it->second;
    }

    /* Legacy9d3f933: the reconstruction part of recover_file_partial in the legacy control mode */
    void legacy_block(const FileEntry &target, const Block &block, uint64_t base, std::vector<uint8_t> acc,
                      const std::map<uint64_t, const DiskMapping *> &disks_by_index, std::vector<uint8_t> &out,
                      PartialRecovery &res) {
        const uint64_t bs = m_c.block_size;
        int n_owners = 0;
        for (const auto &own : owners_at(block.position)) {
            if (own.file == &target)
                continue;
            const DiskMapping *od = disks_by_index.at(own.disk_index);
            ReadOutcome lv = read_disk(od->name, own.file->path, own.block_idx, bs, own.file->size);
            if (!lv.ok) {
                res.failures.push_back({block.position, lv.error, 0, std::nullopt});
                return;
            }
            xor_into(acc, lv.data);
            ++n_owners;
        }
        std::copy(acc.begin(), acc.begin() + bs, out.begin() + base);
        res.recovered.push_back({block.position, "reconstructed",
                                 "XOR-reconstructed from parity + " + std::to_string(n_owners) + " other disk(s)", 0,
                                 std::nullopt, std::nullopt});
    }

    const ContentFile &m_c;
    std::map<std::string, std::shared_ptr<DiskReader>> m_disks;
    ParityOpener m_open_parity;
    std::map<uint64_t, std::vector<Owner>> m_owner_index;
    bool m_owner_built = false;
    std::map<uint64_t, std::vector<uint64_t>> m_deleted_index;
    bool m_deleted_built = false;
};

/* spans_of: file-relative byte spans of every failure / recovery. */
struct FailSpan {
    uint64_t off, len, position;
    std::string reason;
};
struct RecSpan {
    uint64_t off, len, position;
    std::string source;
    std::optional<bool> verified;
    std::string detail;
};

inline void spans_of(const FileEntry &f, const PartialRecovery &res, uint64_t bs, std::vector<FailSpan> &fails,
                     std::vector<RecSpan> &recs) {
    std::map<uint64_t, uint64_t> idx_of; /* position -> block index (last wins) */
    for (size_t i = 0; i < f.blocks.size(); ++i)
        idx_of[f.blocks[i].position] = i;
    for (const auto &x : res.failures) {
        uint64_t i = idx_of.at(x.position);
        uint64_t tlen = f.size > i * bs ? std::min(bs, f.size - i * bs) : 0;
        uint64_t s = x.start, e = x.end ? std::min(*x.end, tlen) : tlen;
        if (e > s)
            fails.push_back({i * bs + s, e - s, x.position, x.reason});
    }
    for (const auto &x : res.recovered) {
        uint64_t i = idx_of.at(x.position);
        uint64_t tlen = f.size > i * bs ? std::min(bs, f.size - i * bs) : 0;
        uint64_t s = x.start, e = x.end ? std::min(*x.end, tlen) : tlen;
        if (e > s)
            recs.push_back({i * bs + s, e - s, x.position, x.source, x.verified, x.detail});
    }
}

} // namespace snapraid
} // namespace tsk_raid

#endif
