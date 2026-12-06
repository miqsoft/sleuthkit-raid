/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * The backend interface. tools/raidtools/tsk_raidread parses argv into a Request and calls
 * the format's two entry points:
 *
 *   read_file(req)    file mode: the target file's bytes (min(read window, evidence size)),
 *                     with failures/recovered in FILE offsets.
 *   open_volume(req)  whole-volume mode: the logical volume as a Source, plus the volume
 *                     meta (format, layers, probe log, member state). The CLI reads it in
 *                     fixed windows and writes the volume meta keys.
 *
 * Each backend lives in its own translation unit (tsk/raid/<fmt>.cpp); backends.cpp holds the
 * dispatch table. A backend that cannot do something throws NotImplemented (the CLI reports it
 * as a refusal, exit 3), never fakes a result.
 */
#ifndef TSK_RAID_BACKEND_HPP
#define TSK_RAID_BACKEND_HPP

#include "json.hpp"
#include "partial.hpp"

#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace tsk_raid {

class NotImplemented : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/* A refusal with a reason, in the module's own words (exit 3; meta "refused": true). Used by
 * safeguards: md event margin, missing IMSM serial/slot, --past-limit not given, etc. */
class Refusal : public std::runtime_error {
  public:
    Refusal(const std::string &stage, const std::string &reason)
        : std::runtime_error(reason), m_stage(stage) {}
    const std::string &stage() const { return m_stage; }

  private:
    std::string m_stage;
};

struct Request {
    std::string format;                 /* md ddf lvm imsm btrfs zfs draid snapraid */
    std::vector<std::string> images;    /* member images, opened "rb" only */
    std::vector<std::string> mapfiles;  /* same length; "-" = none */
    std::string target_path;            /* ext4 / Btrfs / SnapRAID path of the target file */
    std::string zfs_blocks;             /* ZFS / dRAID: zdb block listing JSON (oracle-assisted) */
    uint64_t read_window = 0;           /* 0 = whole file */
    bool past_limit = false;            /* explicit opt-in for reads past the redundancy limit */
    std::vector<std::string> serials;   /* IMSM: caller-supplied member serial per image */
    std::vector<int> slots;             /* IMSM: caller-supplied member slot per image (-1 = n/a) */
    std::map<std::string, std::string> opts; /* --opt key=value, backend-specific */
    bool volume_mode = false;
};

struct FileResult {
    PartialRead pr;                     /* FILE offsets; pr.data.size() is the output length */
    Json metadata_failures = Json::array(); /* [[vol_off, len, reason]] (StrictPartialView) */
    uint64_t evidence_file_size = 0;
    std::string length_source;          /* how the output length was set (apply_window) */
    Json stats = Json::object();        /* extra meta keys (e.g. zfs_blkptr_cksum) */
    std::string reader_module;          /* e.g. "tsk/raid/md.cpp" */
};

struct VolumeHandle {
    SourcePtr volume;
    Json meta = Json::object();         /* format, stream_class, layers, probe_log, ... */
};

struct Backend {
    const char *name;
    FileResult (*read_file)(const Request &);
    VolumeHandle (*open_volume)(const Request &);
};

/* The "recovered" list of the output contract: merge(recovered) as [offset, length, verdict, how]
 * entries; the verdict is always one of the four verdict_str strings, never null. */
Json recovered_to_json(const std::vector<Rebuilt> &recovered);

/* Record the read-level outcome of a whole read ("normal" | "recovered" | "partial", PartialRead::outcome())
 * in a meta object: under "outcome" (preferred) and, as a deprecated duplicate with the same value, under
 * "verdict" (the key older consumers read). Not the per-range verdict of a "recovered" entry. */
void set_read_outcome(Json &obj, const std::string &outcome);

/* the dispatch table (backends.cpp); nullptr for an unknown format */
const Backend *find_backend(const std::string &format);
const std::vector<Backend> &all_backends();

/* Per-format entry points; each backend implements its own pair. */
FileResult md_read_file(const Request &);
VolumeHandle md_open_volume(const Request &);
FileResult ddf_read_file(const Request &);
VolumeHandle ddf_open_volume(const Request &);
FileResult lvm_read_file(const Request &);
VolumeHandle lvm_open_volume(const Request &);
FileResult imsm_read_file(const Request &);
VolumeHandle imsm_open_volume(const Request &);
FileResult btrfs_read_file(const Request &);
VolumeHandle btrfs_open_volume(const Request &);
FileResult zfs_read_file(const Request &);
VolumeHandle zfs_open_volume(const Request &);
FileResult draid_read_file(const Request &);
VolumeHandle draid_open_volume(const Request &);
FileResult snapraid_read_file(const Request &);
VolumeHandle snapraid_open_volume(const Request &);
/* SHR = md RAID4/5/6 -> one LVM2 linear LV inside it (lvm.cpp); --format lvm falls back to it
 * when no member carries an LVM label but some carry an md superblock */
FileResult shr_read_file(const Request &);
VolumeHandle shr_open_volume(const Request &);

/* The file-mode length rule: min(window, evidence size), the
 * size always from the evidence. Fills r.evidence_file_size / r.length_source and returns the length. */
uint64_t apply_window(FileResult &r, uint64_t evidence_size, uint64_t window, const std::string &source);

namespace mix {
struct Info;
}
/* md.cpp, for SHR: the md RAID4/5/6 array of the members as md file mode builds it; the
 * selected configuration's exclusions in `excluded` (md_excluded_members) */
SourcePtr md_raid456_file_stream(const Request &req, mix::Info &info, Json &excluded);
/* md.cpp, for SHR: at least one member carries an md superblock */
bool md_any_member(const Request &req);

} // namespace tsk_raid

#endif
