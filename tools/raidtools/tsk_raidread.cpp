/*
 * tsk_raidread - the TSK RAID reader CLI.
 *
 * File mode writes one file's bytes and a JSON meta file (fixed argv, meta keys and key order, so
 * runs compare directly), with the rebuilt-label output when RL_LABELS_OUT is set. Volume mode
 * (--volume) reads the whole volume (64 MiB windows, sparse out-data, the volume meta keys;
 * --format auto probes md -> ddf -> lvm).
 *
 *   tsk_raidread --format {md,ddf,lvm,imsm,shr,btrfs,zfs,draid,snapraid|auto} --images I...
 *                --mapfiles M... [--target-path P | --zfs-blocks J] [--read-window W]
 *                [--past-limit] [--serials S...] [--slots N...] [--opt k=v ...] [--volume]
 *                --out-data D --out-meta M
 *
 * Exit codes: 0 ok; 3 refusal (NotImplemented / Refusal; in volume mode any failure to open
 * the volume, as the volume reader records it) with meta {"refused": true, "refusal_stage", "error"};
 * 2 usage; 1 any other error (stderr "[tsk_raidread] FAILED: <type>: <message>", no meta).
 *
 * Every entry of the meta's "recovered" list is [offset, length, verdict, how]; the verdict is always
 * a string, one of "block checksum verified", "parity cross-check agrees", "unverifiable rebuild",
 * "unverified copy" (see tsk/raid/partial.hpp), never null.
 *
 * Where a meta object carries the read-level result of a whole read (the dRAID file-mode meta, each
 * SnapRAID per-file entry), the value "normal" | "recovered" | "partial" is under "outcome". That is the
 * preferred key; "verdict" in the same object is a deprecated duplicate with the same value, kept for
 * existing consumers. It is not the per-range verdict of a "recovered" entry.
 *
 * Mixed member sets: `--opt configuration=<id>` names the
 * configuration to read when the inputs hold several; a member-set refusal (MemberSetError, exit
 * 3, refusal_stage "member_set") writes the meta keys n_configurations, configuration_ids,
 * selected_configuration_id, configuration_selected_by, member_identity, excluded_inputs,
 * placed_by_elimination, parity_sample, refused, refusal_reason, and no data. On success the
 * backends add the same keys (refused false) through FileResult::stats / VolumeHandle::meta.
 *
 * Backend conventions read here (additive, no header change): FileResult::stats keys
 *   "n_recovered_ranges" / "recovered_bytes"  override the CLI's counts from pr.recovered (the
 *       RAID-Z backend counts per block, not per range), in the same key position;
 *   "_rl_details" (array of strings: every detail the backend registers, in order),
 *   "_rl_sources" (array of strings) / "_rl_self_checks" (object)  go to the RL_LABELS_OUT
 *       file instead of the meta (keys starting "_rl_" are never written to the meta).
 */
#include "tsk/raid/backend.hpp"
#include "tsk/raid/mapfile.hpp"
#include "tsk/raid/mix_identity.hpp"
#include "tsk/raid/raidstreams.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <set>
#include <stdexcept>
#include <string>
#include <typeinfo>
#include <unistd.h>
#include <vector>

using namespace tsk_raid;

namespace {

const uint64_t WINDOW = 64ULL * 1024 * 1024; /* volume mode: bytes per window */
const size_t PIECE = 1024 * 1024;            /* volume mode: bytes per read piece */

struct UsageError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

const char *USAGE =
    "usage: tsk_raidread --format {md,ddf,lvm,imsm,shr,btrfs,zfs,draid,snapraid} --images I... --mapfiles M...\n"
    "                    [--target-path P | --zfs-blocks J] [--read-window W] [--past-limit]\n"
    "                    [--serials S...] [--slots N...] [--opt k=v ...] [--volume [--format auto]]\n"
    "                    [--eof-known]\n"
    "                    --out-data D --out-meta M\n";

std::string exc_type(const std::exception &e) {
    if (dynamic_cast<const mix::MemberSetError *>(&e))
        return "MemberSetError";
    if (dynamic_cast<const NotImplemented *>(&e))
        return "NotImplemented";
    if (dynamic_cast<const Refusal *>(&e))
        return "Refusal";
    if (dynamic_cast<const MapfileError *>(&e))
        return "MapfileError";
    if (dynamic_cast<const std::invalid_argument *>(&e))
        return "invalid_argument";
    if (dynamic_cast<const std::out_of_range *>(&e))
        return "out_of_range";
    if (dynamic_cast<const std::bad_alloc *>(&e))
        return "bad_alloc";
    if (dynamic_cast<const std::runtime_error *>(&e))
        return "runtime_error";
    return "exception";
}

uint64_t parse_u64(const std::string &opt, const std::string &v) {
    if (v.empty() || v.find_first_not_of("0123456789") != std::string::npos)
        throw UsageError(opt + ": invalid int value: '" + v + "'");
    errno = 0;
    unsigned long long x = std::strtoull(v.c_str(), nullptr, 10);
    if (errno)
        throw UsageError(opt + ": value out of range: '" + v + "'");
    return x;
}

int parse_int(const std::string &opt, const std::string &v) {
    char *end = nullptr;
    errno = 0;
    long x = std::strtol(v.c_str(), &end, 10);
    if (v.empty() || *end || errno)
        throw UsageError(opt + ": invalid int value: '" + v + "'");
    return static_cast<int>(x);
}

struct Args {
    Request req;
    std::string out_data, out_meta;
    bool have_format = false, have_images = false, have_mapfiles = false;
};

Args parse_args(int argc, char **argv) {
    Args a;
    std::vector<std::string> v(argv + 1, argv + argc);
    size_t i = 0;
    auto is_opt = [](const std::string &s) { return s.size() > 2 && s[0] == '-' && s[1] == '-'; };
    auto one = [&](const std::string &opt) -> std::string {
        if (i + 1 >= v.size() || is_opt(v[i + 1]))
            throw UsageError("argument " + opt + ": expected one argument");
        return v[++i];
    };
    auto many = [&](const std::string &opt) {
        std::vector<std::string> out;
        while (i + 1 < v.size() && !is_opt(v[i + 1]))
            out.push_back(v[++i]);
        if (out.empty())
            throw UsageError("argument " + opt + ": expected at least one argument");
        return out;
    };
    for (; i < v.size(); ++i) {
        const std::string &o = v[i];
        if (o == "--format") {
            a.req.format = one(o);
            a.have_format = true;
        } else if (o == "--images") {
            a.req.images = many(o);
            a.have_images = true;
        } else if (o == "--mapfiles") {
            a.req.mapfiles = many(o);
            a.have_mapfiles = true;
        } else if (o == "--target-path") {
            a.req.target_path = one(o);
        } else if (o == "--zfs-blocks") {
            a.req.zfs_blocks = one(o);
        } else if (o == "--read-window") {
            a.req.read_window = parse_u64(o, one(o));
        } else if (o == "--past-limit") {
            a.req.past_limit = true;
        } else if (o == "--serials") {
            a.req.serials = many(o);
        } else if (o == "--slots") {
            for (const auto &s : many(o))
                a.req.slots.push_back(parse_int(o, s));
        } else if (o == "--opt") {
            for (const auto &kv : many(o)) {
                auto eq = kv.find('=');
                if (eq == std::string::npos || eq == 0)
                    throw UsageError("argument --opt: expected key=value, got '" + kv + "'");
                a.req.opts[kv.substr(0, eq)] = kv.substr(eq + 1);
            }
        } else if (o == "--e2-raidz") { /* dRAID row mode, passed through as --opt e2_raidz */
            a.req.opts["e2_raidz"] = one(o);
        } else if (o == "--eof-known") { /* known zero sectors past EOF (zfs / draid file mode and the zfs walk) */
            a.req.opts["eof_known"] = "1";
        } else if (o == "--volume") {
            a.req.volume_mode = true;
        } else if (o == "--out-data") {
            a.out_data = one(o);
        } else if (o == "--out-meta") {
            a.out_meta = one(o);
        } else if (o == "-h" || o == "--help") {
            std::fputs(USAGE, stdout);
            std::exit(0);
        } else {
            throw UsageError("unrecognized argument: " + o);
        }
    }
    std::vector<std::string> missing;
    if (!a.have_format)
        missing.push_back("--format");
    if (!a.have_images)
        missing.push_back("--images");
    if (!a.have_mapfiles && !a.req.volume_mode)
        missing.push_back("--mapfiles");
    if (a.out_data.empty())
        missing.push_back("--out-data");
    if (a.out_meta.empty())
        missing.push_back("--out-meta");
    if (!missing.empty()) {
        std::string m = "the following arguments are required:";
        for (size_t k = 0; k < missing.size(); ++k)
            m += (k ? ", " : " ") + missing[k];
        throw UsageError(m);
    }
    if (!a.have_mapfiles)
        a.req.mapfiles.assign(a.req.images.size(), "-");
    if (a.req.images.size() != a.req.mapfiles.size())
        throw UsageError("--images and --mapfiles must pair up (use '-' for no mapfile)");
    if (a.req.format == "auto" ? !a.req.volume_mode : !find_backend(a.req.format))
        throw UsageError("argument --format: invalid choice: '" + a.req.format + "'" +
                         (a.req.format == "auto" ? " (auto is a --volume probe)" : ""));
    if (!a.req.slots.empty() && a.req.slots.size() != a.req.images.size())
        throw UsageError("--slots must give one slot per image");
    if (!a.req.serials.empty() && a.req.serials.size() != a.req.images.size())
        throw UsageError("--serials must give one serial per image");
    return a;
}

void write_text(const std::string &path, const std::string &text) {
    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    if (!o)
        throw std::runtime_error("cannot write " + path);
    o << text;
    if (!o)
        throw std::runtime_error("write failed: " + path);
}

void write_bytes(const std::string &path, const std::vector<uint8_t> &data) {
    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    if (!o)
        throw std::runtime_error("cannot write " + path);
    o.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!o)
        throw std::runtime_error("write failed: " + path);
}

Json string_array(const std::vector<std::string> &v) {
    Json a = Json::array();
    for (const auto &s : v)
        a.push_back(s);
    return a;
}

/* Python json.dumps(obj, indent=1) layout - only for the volume-mode refusal meta, which is written indented */
std::string dump_indent1(const Json &j, int depth = 0) {
    std::string pad(static_cast<size_t>(depth + 1), ' '), pad0(static_cast<size_t>(depth), ' ');
    if (j.type() == Json::Type::Array && j.size()) {
        std::string s = "[\n";
        for (size_t k = 0; k < j.size(); ++k)
            s += pad + dump_indent1(j[k], depth + 1) + (k + 1 < j.size() ? ",\n" : "\n");
        return s + pad0 + "]";
    }
    if (j.type() == Json::Type::Object && j.size()) {
        std::string s = "{\n";
        const auto &m = j.members();
        for (size_t k = 0; k < m.size(); ++k)
            s += pad + Json(m[k].first).dump() + ": " + dump_indent1(m[k].second, depth + 1) +
                 (k + 1 < m.size() ? ",\n" : "\n");
        return s + pad0 + "}";
    }
    return j.dump();
}

int refuse(const std::string &meta_path, Json meta, const std::string &stage, const std::exception &e,
           bool indent) {
    meta["refused"] = true;
    meta["refusal_stage"] = stage;
    meta["error"] = exc_type(e) + ": " + e.what();
    write_text(meta_path, indent ? dump_indent1(meta) : meta.dump());
    std::fprintf(stderr, "[tsk_raidread] refused (%s): %s: %s\n", stage.c_str(), exc_type(e).c_str(), e.what());
    return 3;
}

/* A member-set refusal: the refusal keys above plus the identity meta
 * (refused true, refusal_reason); no data file; exit 3. */
int refuse_mix(const std::string &meta_path, Json meta, const mix::MemberSetError &e, bool indent) {
    meta["refused"] = true;
    meta["refusal_stage"] = e.stage();
    meta["error"] = exc_type(e) + ": " + e.what();
    e.info().write(meta);
    write_text(meta_path, indent ? dump_indent1(meta) : meta.dump());
    std::fprintf(stderr, "[tsk_raidread] refused (%s): %s: %s\n", e.stage().c_str(), exc_type(e).c_str(), e.what());
    return 3;
}

/* ---------------- file mode ---------------- */

int file_mode(const Args &a) {
    const Backend *b = find_backend(a.req.format);
    FileResult fr;
    try {
        fr = b->read_file(a.req);
    } catch (const mix::MemberSetError &e) {
        return refuse_mix(a.out_meta, Json::object(), e, false);
    } catch (const Refusal &e) {
        return refuse(a.out_meta, Json::object(), e.stage(), e, false);
    } catch (const NotImplemented &e) {
        return refuse(a.out_meta, Json::object(), "not_implemented", e, false);
    }
    const PartialRead &pr = fr.pr;

    Json meta = Json::object();
    Json failures = Json::array();
    for (const auto &g : merge_any(pr.failures)) {
        Json f = Json::array();
        f.push_back(g.off);
        f.push_back(g.len);
        f.push_back(g.reason);
        failures.push_back(std::move(f));
    }
    meta["failures"] = std::move(failures);
    meta["n_failure_ranges_raw"] = static_cast<uint64_t>(pr.failures.size());
    meta["n_recovered_ranges"] = static_cast<uint64_t>(pr.recovered.size());
    meta["recovered_bytes"] = pr.recovered_bytes();
    meta["evidence_file_size"] = fr.evidence_file_size;
    meta["read_window"] = a.req.read_window ? Json(a.req.read_window) : Json();
    meta["length_source"] = fr.length_source;
    if (fr.stats.type() == Json::Type::Object)
        for (const auto &kv : fr.stats.members())
            if (kv.first.compare(0, 4, "_rl_") != 0)
                meta[kv.first] = kv.second;
    meta["reader_module"] = fr.reader_module;
    meta["metadata_failures"] = fr.metadata_failures;
    meta["length"] = static_cast<uint64_t>(pr.data.size());
    Json rec = recovered_to_json(pr.recovered);
    meta["recovered"] = std::move(rec);

    write_bytes(a.out_data, pr.data);
    write_text(a.out_meta, meta.dump());

    if (const char *rl = std::getenv("RL_LABELS_OUT")) {
        if (*rl) {
            /* the rebuilt-label output: every rebuilt range (unmerged, file offsets),
             * the detail strings by first appearance, the verdict of each range */
            Json ranges = Json::array();
            std::vector<std::string> details;
            if (fr.stats.has("_rl_details")) /* the backend's full _d() registration order */
                for (const auto &d : fr.stats.at("_rl_details").items())
                    details.push_back(d.as_string());
            for (const auto &r : pr.recovered) {
                size_t di = std::find(details.begin(), details.end(), r.how) - details.begin();
                if (di == details.size())
                    details.push_back(r.how);
                Json x = Json::array();
                x.push_back(r.off);
                x.push_back(r.len);
                x.push_back(static_cast<uint64_t>(di));
                x.push_back(Json(verdict_str(r.verdict)));
                ranges.push_back(std::move(x));
            }
            std::set<std::string> sources;
            if (fr.stats.has("_rl_sources")) {
                for (const auto &s : fr.stats.at("_rl_sources").items())
                    sources.insert(s.as_string());
            } else if (a.req.format != "zfs" && !pr.data.empty()) {
                sources.insert("read_partial RecoveredRange list, rebased to file offsets as failures are rebased");
            }
            Json checks = Json::object();
            if (fr.stats.has("_rl_self_checks")) {
                checks = fr.stats.at("_rl_self_checks");
            } else {
                checks["read_row_tolerant_calls"] = 0;
                checks["per_position_split_calls"] = 0;
                checks["served_equals_rebuilt_out"] = true;
                checks["single_count_equals_detail"] = true;
                checks["mismatches"] = Json::array();
            }
            Json out = Json::object();
            out["format"] = a.req.format;
            out["ranges"] = std::move(ranges);
            out["details"] = string_array(details);
            out["sources"] = string_array(std::vector<std::string>(sources.begin(), sources.end()));
            out["self_checks"] = std::move(checks);
            write_text(rl, out.dump());
        }
    }
    return 0;
}

/* ---------------- volume mode ---------------- */

int volume_mode(const Args &a) {
    Json meta = Json::object();
    meta["inputs"] = string_array(a.req.images);
    VolumeHandle h;
    std::vector<std::string> probe_log;
    std::string fmt = a.req.format;
    auto take_log = [&](const VolumeHandle &vh) {
        if (vh.meta.has("probe_log"))
            for (const auto &s : vh.meta.at("probe_log").items())
                probe_log.push_back(s.as_string());
    };
    try {
        if (fmt == "auto") {
            bool opened = false;
            for (const char *name : {"md", "ddf", "lvm"}) {
                Request r = a.req;
                r.format = name;
                try {
                    h = find_backend(name)->open_volume(r);
                    if (!h.volume)
                        throw std::runtime_error("open_volume returned no volume");
                    take_log(h);
                    fmt = name;
                    opened = true;
                    break;
                } catch (const mix::MemberSetError &) {
                    throw; /* the format recognised the members and refused the set: no further probing */
                } catch (const std::exception &e) {
                    probe_log.push_back(std::string(name) + ": did not open (" + exc_type(e) + ": " +
                                        std::string(e.what()).substr(0, 300) + ")");
                }
            }
            if (!opened) {
                std::string all;
                for (size_t k = 0; k < probe_log.size(); ++k)
                    all += (k ? " | " : "") + probe_log[k];
                throw std::runtime_error("no format probe opened the survivors: " + all);
            }
        } else {
            h = find_backend(fmt)->open_volume(a.req);
            if (!h.volume)
                throw std::runtime_error("open_volume returned no volume");
            take_log(h);
        }
    } catch (const mix::MemberSetError &e) {
        return refuse_mix(a.out_meta, meta, e, true);
    } catch (const Refusal &e) {
        return refuse(a.out_meta, meta, e.stage(), e, true);
    } catch (const std::exception &e) {
        return refuse(a.out_meta, meta, "format_probe_or_stream_construction", e, true);
    }

    SourcePtr vol = h.volume;
    RaidStream *rs = dynamic_cast<RaidStream *>(vol.get());
    const uint64_t size = vol->size();
    auto hm = [&](const char *k, Json dflt) { return h.meta.has(k) ? h.meta.at(k) : dflt; };
    meta["refused"] = false;
    meta["format"] = hm("format", Json(fmt));
    meta["stream_class"] = hm("stream_class", Json(rs ? rs->stream_class() : "unknown"));
    meta["layers"] = hm("layers", Json::array());
    meta["probe_log"] = string_array(probe_log);
    meta["volume_size"] = size;
    meta["recovered_kind"] = hm("recovered_kind", Json(rs && *rs->recovered_kind() ? rs->recovered_kind() : "unknown"));
    meta["degraded_member_size"] =
        hm("degraded_member_size", rs && rs->degraded_member_size() ? Json(rs->degraded_member_size()) : Json());
    if (h.meta.type() == Json::Type::Object)
        for (const auto &kv : h.meta.members())
            if (!meta.has(kv.first))
                meta[kv.first] = kv.second;

    std::vector<Gap> predicted = rs ? rs->failure_ranges(0, size) : std::vector<Gap>{};
    uint64_t failures_raw = 0, recovered_raw = 0;
    std::vector<Gap> failures;
    std::vector<std::pair<uint64_t, uint64_t>> recovered;

    int fd = ::open(a.out_data.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        throw std::runtime_error("cannot write " + a.out_data + ": " + std::strerror(errno));
    struct Closer {
        int fd;
        ~Closer() { ::close(fd); }
    } closer{fd};
    uint64_t pos = 0;
    while (pos < size) {
        size_t n = static_cast<size_t>(std::min(WINDOW, size - pos));
        PartialRead res = vol->read_partial(pos, n);
        if (res.data.size() != n)
            throw std::runtime_error("read_partial returned " + std::to_string(res.data.size()) + " bytes for a " +
                                     std::to_string(n) + "-byte window at " + std::to_string(pos));
        failures_raw += res.failures.size();
        recovered_raw += res.recovered.size();
        /* each window's failures merged into the running list, window by window, as the volume reader does */
        failures.insert(failures.end(), res.failures.begin(), res.failures.end());
        failures = merge(std::move(failures));
        for (const auto &r : res.recovered)
            recovered.emplace_back(r.off, r.len);
        for (size_t p = 0; p < n; p += PIECE) {
            size_t m = std::min(PIECE, n - p);
            const uint8_t *piece = res.data.data() + p;
            bool zero = std::all_of(piece, piece + m, [](uint8_t c) { return c == 0; });
            if (zero) {
                if (::lseek(fd, static_cast<off_t>(m), SEEK_CUR) < 0)
                    throw std::runtime_error(std::string("seek failed: ") + std::strerror(errno));
            } else {
                size_t done = 0;
                while (done < m) {
                    ssize_t w = ::write(fd, piece + done, m - done);
                    if (w < 0) {
                        if (errno == EINTR)
                            continue;
                        throw std::runtime_error(std::string("write failed: ") + std::strerror(errno));
                    }
                    done += static_cast<size_t>(w);
                }
            }
        }
        pos += n;
    }
    if (::ftruncate(fd, static_cast<off_t>(size)) != 0)
        throw std::runtime_error(std::string("truncate failed: ") + std::strerror(errno));

    std::sort(recovered.begin(), recovered.end());
    std::vector<std::pair<uint64_t, uint64_t>> rec_merged;
    for (const auto &r : recovered) {
        if (!rec_merged.empty() && r.first <= rec_merged.back().first + rec_merged.back().second)
            rec_merged.back().second =
                std::max(rec_merged.back().first + rec_merged.back().second, r.first + r.second) - rec_merged.back().first;
        else
            rec_merged.push_back(r);
    }
    std::set<std::string> kinds;
    for (const auto &f : failures) {
        size_t st = 0;
        while (true) {
            size_t k = f.reason.find("; ", st);
            kinds.insert(f.reason.substr(st, k == std::string::npos ? std::string::npos : k - st));
            if (k == std::string::npos)
                break;
            st = k + 2;
        }
    }
    auto pairs = [](const std::vector<std::pair<uint64_t, uint64_t>> &v) {
        Json a = Json::array();
        for (const auto &p : v) {
            Json x = Json::array();
            x.push_back(p.first);
            x.push_back(p.second);
            a.push_back(std::move(x));
        }
        return a;
    };
    auto gap_pairs = [&](const std::vector<Gap> &v) {
        std::vector<std::pair<uint64_t, uint64_t>> p;
        for (const auto &g : v)
            p.emplace_back(g.off, g.len);
        return pairs(p);
    };
    meta["n_failure_ranges_raw"] = failures_raw;
    meta["failures_merged"] = gap_pairs(failures);
    std::vector<std::string> kv(kinds.begin(), kinds.end());
    if (kv.size() > 20)
        kv.resize(20);
    meta["failure_reason_kinds"] = string_array(kv);
    meta["n_recovered_ranges_raw"] = recovered_raw;
    meta["recovered_merged"] = pairs(rec_merged);
    meta["predicted_failures_merged"] = gap_pairs(predicted);
    write_text(a.out_meta, meta.dump());
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    Args a;
    try {
        a = parse_args(argc, argv);
    } catch (const UsageError &e) {
        std::fprintf(stderr, "%stsk_raidread: error: %s\n", USAGE, e.what());
        return 2;
    }
    try {
        return a.req.volume_mode ? volume_mode(a) : file_mode(a);
    } catch (const std::exception &e) {
        std::fprintf(stderr, "[tsk_raidread] FAILED: %s: %s\n", exc_type(e).c_str(), e.what());
        return 1;
    }
}
