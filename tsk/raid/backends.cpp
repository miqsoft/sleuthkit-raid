/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * The backend dispatch table and shared helpers.
 */
#include "backend.hpp"
#include "fsread.hpp"
#include "member.hpp"

#include <algorithm>

namespace tsk_raid {

Json recovered_to_json(const std::vector<Rebuilt> &recovered) {
    Json rec = Json::array();
    for (const auto &r : merge(recovered)) {
        Json x = Json::array();
        x.push_back(r.off);
        x.push_back(r.len);
        x.push_back(Json(verdict_str(r.verdict)));
        x.push_back(r.how);
        rec.push_back(std::move(x));
    }
    return rec;
}

void set_read_outcome(Json &obj, const std::string &outcome) {
    obj["outcome"] = outcome;
    obj["verdict"] = outcome; /* deprecated duplicate of "outcome", kept for existing consumers */
}

/* "plain": one member image that holds the file system directly, no RAID layer. Not one of
 * the corpus formats; it is the no-redundancy baseline reader and lets the CLI, MemberSource
 * and read_file_runs be exercised end to end without any RAID backend. */
static FileResult plain_read_file(const Request &req) {
    if (req.images.size() != 1)
        throw Refusal("plain_open", "plain: exactly one image expected, got " + std::to_string(req.images.size()));
    if (req.target_path.empty())
        throw Refusal("plain_open", "plain: --target-path is required");
    auto members = open_members(req.images, req.mapfiles);
    FileResult r;
    read_file_runs(members[0], req.target_path, req.read_window, r);
    r.reader_module = "tsk/raid/backends.cpp (plain)";
    return r;
}

static VolumeHandle plain_open_volume(const Request &req) {
    if (req.images.size() != 1)
        throw Refusal("plain_open", "plain: exactly one image expected, got " + std::to_string(req.images.size()));
    VolumeHandle h;
    h.volume = open_members(req.images, req.mapfiles)[0];
    h.meta["format"] = "plain";
    h.meta["stream_class"] = "MemberSource";
    h.meta["layers"] = Json::array();
    h.meta["recovered_kind"] = "none_possible";
    return h;
}

const std::vector<Backend> &all_backends() {
    static const std::vector<Backend> table = {
        {"md", md_read_file, md_open_volume},
        {"ddf", ddf_read_file, ddf_open_volume},
        {"lvm", lvm_read_file, lvm_open_volume},
        {"imsm", imsm_read_file, imsm_open_volume},
        {"btrfs", btrfs_read_file, btrfs_open_volume},
        {"zfs", zfs_read_file, zfs_open_volume},
        {"draid", draid_read_file, draid_open_volume},
        {"snapraid", snapraid_read_file, snapraid_open_volume},
        {"shr", shr_read_file, shr_open_volume}, /* md -> LVM */
        {"plain", plain_read_file, plain_open_volume},
    };
    return table;
}

const Backend *find_backend(const std::string &format) {
    for (const auto &b : all_backends())
        if (format == b.name)
            return &b;
    return nullptr;
}

/* the file-mode length rule: length = min(window, evidence size) if window else the evidence
 * size; length_source is `source` without a window, else
 * "min(read window W, <source> = <evidence size>)". read_window itself (null when 0) is written
 * by the CLI from the Request. */
uint64_t apply_window(FileResult &r, uint64_t evidence_size, uint64_t window, const std::string &source) {
    uint64_t length = window ? std::min(window, evidence_size) : evidence_size;
    r.evidence_file_size = evidence_size;
    r.length_source = window ? "min(read window " + std::to_string(window) + ", " + source + " = " +
                                   std::to_string(evidence_size) + ")"
                             : source;
    return length;
}

} // namespace tsk_raid
