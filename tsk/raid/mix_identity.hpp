/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * Member identity of a mixed member set (the member-set specification). Two arrays of the
 * same configuration handed to the reader together must never be served as one: every backend
 * computes a configuration ID per input from the format's own metadata, selects one
 * configuration (the only one, or the caller's `--opt configuration=<id>`), excludes the inputs
 * of the others (never reading them), checks every remaining member against the anchor (the
 * member of the newest generation), and refuses a slot claimed twice. Fail closed, disclose.
 *
 * The reason strings are verbatim from the specification and shared with the Dissect side,
 * because the twin comparison compares them.
 *
 * The meta keys (specification §Meta) are added to every reader's --out-meta; on a member-set
 * refusal the backend throws MemberSetError (a Refusal: exit 3, no data) carrying them.
 *
 * Purely additive: no existing header is changed.
 */
#ifndef TSK_RAID_MIX_IDENTITY_HPP
#define TSK_RAID_MIX_IDENTITY_HPP

#include "backend.hpp"
#include "json.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace tsk_raid {
namespace mix {

/* one entry of "member_identity" */
struct Member {
    int input = 0;                               /* position in --images (0-based) */
    std::optional<std::string> configuration_id; /* nullopt: unlabeled (metadata not parsable) */
    std::optional<int64_t> slot;
    std::optional<std::string> member_id;
    std::optional<uint64_t> generation;
    /* IMSM slot inference: "reader_inferred" when the reader placed the input by inference;
     * written only when set (Dissect adds the key only then) */
    std::optional<std::string> slot_source;
};

struct Info {
    std::vector<Member> members;                         /* in input order */
    std::optional<std::string> selected;                 /* selected_configuration_id */
    std::optional<std::string> selected_by;              /* "only_one" | "caller" */
    std::vector<std::pair<int, std::string>> excluded;   /* excluded_inputs */
    std::vector<std::pair<int64_t, int>> placed_by_elimination;
    Json parity_sample;                                  /* md only; null = not run */
    bool refused = false;
    std::optional<std::string> refusal_reason;
    std::vector<std::string> extra_configuration_ids;    /* IDs not carried by an input (SnapRAID oracle content) */
    Json extras = Json::object();                        /* format keys written after the §Meta keys (parity_uuid_match) */
    /* Absent member metadata: inputs whose OWN member metadata raised a read error (a gap inside it). Such an
     * input stays in `members` with every field null, as an unlabeled one, but is excluded
     * member_metadata_unreadable: an ABSENT member, rebuilt from the redundancy where the level
     * allows (dissect.volume raid.py UNREADABLE_REASON / metadata_unreadable_inputs). */
    std::set<int> metadata_unreadable;
    /* the exclusion reason of an input with a null configuration ID */
    std::string unlabeled_reason(int input) const;

    Member &member(int input);                           /* the entry of that input (added if absent) */
    std::vector<std::string> configuration_ids() const;  /* sorted, distinct, non-null */
    bool is_excluded(int input) const;
    void exclude(int input, const std::string &reason);  /* once per input; the first reason stays */

    /* the §Meta keys, in the spec's order, written into obj (existing keys of obj untouched) */
    void write(Json &obj) const;
    Json json() const;
};

/* A member-set refusal: the Refusal (exit 3, stage "member_set") whose reason is the
 * refusal_reason, carrying the identity meta for --out-meta. */
class MemberSetError : public Refusal {
  public:
    MemberSetError(const std::string &reason, Info info);
    const Info &info() const { return m_info; }

  private:
    Info m_info;
};

/* §2. The configuration the caller named (`--opt configuration=<id>`), if any. */
std::optional<std::string> requested_configuration(const Request &req);

/* §2. Select one configuration among info.members' non-null IDs:
 *   none                      -> nothing selected (selected stays nullopt), returns nullopt;
 *   one, caller named none     -> it, "only_one";
 *   caller named one present   -> it, "caller";
 *   caller named one absent    -> MemberSetError configuration_not_found(<id>; present: <ids sorted>)
 *                               (dissect.volume raid.py; the same in dissect.btrfs and the ZFS shims);
 *   several, caller named none -> MemberSetError multiple_configurations(n=<n>: <ids sorted>).
 * Every input of another (non-null) configuration is excluded with other_configuration(<id>).
 * exclude_unlabeled: an input with a null configuration ID is excluded unlabeled_unplaced
 * (dissect.volume RAID.select_configuration); no_configuration_reason: when non-empty, no
 * non-null ID at all is that refusal ("no_configuration(...)"). */
std::optional<std::string> select_configuration(Info &info, const Request &req, bool exclude_unlabeled = false,
                                                const std::string &no_configuration_reason = "");

/* The §Meta keys of a reader that did not run the selection (every key null, refused false; the
 * Dissect side's _shim_zfs_identity.null_meta): ZFS / dRAID file mode, whose children come from
 * the block listing, not from the labels. */
void write_not_run(Json &obj);

/* throw MemberSetError(reason, info) (info.refused / refusal_reason filled in) */
[[noreturn]] void refuse(Info info, const std::string &reason);

/* formatting helpers shared by the backends */
std::string hex_bytes(const uint8_t *p, size_t n);         /* lowercase, no separators */
std::string hex_u64(uint64_t v);                            /* lowercase, no 0x, no padding (Python f"{v:x}") */
std::string sha256_hex(const std::string &s);              /* lowercase hex digest */

/* ZFS / dRAID (§1): a guid as the identity strings write it (16 zero-padded lowercase hex digits,
 * Python format(v, "016x")), and the configuration ID zfs:<pool_guid>/<top_guid> */
std::string zfs_guid(uint64_t g);
std::string zfs_configuration_id(uint64_t pool_guid, uint64_t top_guid);

/* One input's own vdev label, as the ZFS member-set selection reads it. */
struct ZfsLabel {
    bool readable = false; /* false: unlabeled (no readable label) */
    std::optional<uint64_t> pool_guid, top_guid, guid, txg;
    struct Child {
        std::optional<uint64_t> guid;
        std::optional<int64_t> id;
    };
    std::vector<Child> children; /* vdev_tree.children, in order */
};

struct ZfsSelection {
    std::map<int64_t, int> roles;            /* slot -> input position */
    int anchor = -1;                         /* input position */
    std::map<int, int64_t> eliminated;       /* input position -> slot */
    std::map<int, int64_t> placed_by_label;  /* input position -> slot */
    std::vector<int> unlabeled;
    std::vector<int64_t> free;
};

/* The ZFS / dRAID member-set selection, a port of the Dissect side's
 * _shim_zfs_identity.select_members: configuration ID, selection, the newest-txg anchor,
 * pool_guid / top_guid / guid checks against it (a missing field is a mismatch), no slot
 * overwrite, elimination only for the sole unlabeled input into the sole free slot. slot_by_id:
 * the slot is the child's `id` (dRAID) instead of its index (RAID-Z). input_ids[i]: how input i is
 * named in the meta and the reasons (default: i). Fills info; throws MemberSetError on a refusal
 * and std::runtime_error("no member carried a readable vdev label; the pool geometry is unknown")
 * when no input has a readable label. */
ZfsSelection zfs_select_members(const std::vector<ZfsLabel> &labels, const std::optional<std::string> &configuration,
                                bool slot_by_id, const std::vector<int> &input_ids, Info &info);

/* Elimination check (the Dissect side's _shim_zfs_identity.apply_elimination_check): a member placed by
 * elimination is a guess until the block checksums confirm it. `check` carries at least "verdict"
 * (verified | failed | unverifiable), "contributed", "checked", "verified", "failed". On anything but
 * verified the input leaves placed_by_elimination and is excluded with the reason below (the caller then
 * reads without it, as absent); the evidence goes to the "elimination_check" key (info.extras). Returns
 * true = keep the member placed. */
std::optional<std::string> elimination_exclusion_reason(int64_t slot, const Json &check);
bool apply_elimination_check(Info &info, int64_t slot, int input, Json check);
/* the check did not run (switched off): the placement stands, as without the check; the meta says so */
void elimination_check_not_run(Info &info, int64_t slot, int input, const std::string &why);

} // namespace mix
} // namespace tsk_raid

#endif
