/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * The evidence-only ZFS file-tree walks over a RAID-Z vdev: readers that read FILES from
 * survivor member images alone --
 *
 *   the survivor-read walk         (ditto copies unioned, orphans recovered)
 *   the LZ4-prefix walk            (LZ4-prefix decode of an unreadable indirect block)
 *   the plain survivor-read walk   (the same walk with --opt ditto_union=0 --opt orphans=0)
 *   the parse walk                 (parse form: SA size, parse.jsonl, --dump-blkptrs, --probe)
 *   the survivor parse walk        (the parse walk over the survivor-read walk's DittoReader)
 *
 * and the DMU layer they share (dnode_phys_t, indirect trees, micro / fat ZAP, LZ4 / ZLE,
 * fletcher4, SurvivorReader), block pointer parsing, and the RAID-Z row reads
 * raidz.read_row_ditto / ditto_symbol_sources and raidz.read_row_tolerant.
 *
 * Entry point: tsk_raidread --format zfs ... --opt walk=all_files (zfs_read_file dispatches here).
 * The --opt keys are listed in zfs_walk.cpp's header comment; an unknown key is a Refusal
 * (stage "arguments").
 */
#ifndef TSK_RAID_ZFS_WALK_HPP
#define TSK_RAID_ZFS_WALK_HPP

#include "backend.hpp"
#include "json.hpp"
#include "mix_identity.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace tsk_raid {

/** The tolerant partition and role assignment over raw member images (read-only,
 *  no mapfile). Implemented in raidz.cpp (it needs that file's XDR nvlist decoder and GPT
 *  reader); additive, zfs_open_volume is unchanged. Throws Refusal("vdev_label_roles",
 *  "<ExceptionType>: <message>") where the roles cannot be assigned. */
struct ZfsRoles {
    std::vector<uint64_t> part_offset; /* per image index: the (own or borrowed) largest GPT partition */
    std::vector<uint64_t> part_size;
    std::map<int, size_t> roles;       /* devidx -> image index */
    int ashift = 0, nparity = 0, dcols = 0;
    /* false when the geometry label's vdev_tree has no nparity (a mirror top-level vdev);
     * geometry.nparity is then null (a missing key, not an error) */
    bool has_nparity = false;
    std::string type;
    Json geometry;                     /* {ashift, nparity, dcols, type} */
    Json provenance;                   /* {partition_geometry_source, label_used, role_source} */
    /* dRAID walk: per image index with a readable label, the tuple the parse walk's dRAID reader
     * reads off that label's vdev_tree -- (number of children, nparity, draid_ndata, draid_nspares,
     * draid_ngroups, ashift) -- or, where one of those keys is absent, a KeyError text */
    std::map<size_t, std::vector<int64_t>> draid_label;
    std::map<size_t, std::string> draid_label_error;
    mix::Info info;                    /* the member-set identity (§Meta keys) */
    /* partition fallback: "" (some member's primary GPT read: the default path), "backup_gpt" or "label_probe" */
    std::string partition_fallback;
};
/* member set: configuration = --opt configuration=<id>; a member-set refusal throws mix::MemberSetError */
ZfsRoles zfs_tolerant_roles(const std::vector<std::string> &images,
                            const std::optional<std::string> &configuration = std::nullopt);

/** --format zfs --opt walk=all_files: the walk. The blob is FileResult.pr.data, the walk's meta
 *  keys are FileResult.stats (the CLI writes them over its own file-mode keys). */
FileResult zfs_walk_read_file(const Request &req);

/** Elimination check: the survivor-read walk's pass 1 over req (walk=all_files, member images only) with the member
 *  placed by elimination at devidx elim_dev checked against the block pointers' fletcher4: returns the
 *  evidence {child, n_blocks, contributed, checked, verified, failed, unchecked, verdict,
 *  failed_blocks_first, checksum_source}. Used by zfs_open_volume, whose raw rows carry no checksums. */
Json zfs_walk_elimination_evidence(const Request &req, int elim_dev);

namespace zfswalk {
/* exposed for the [zfs_walk] tests */
std::vector<uint8_t> zle_decompress(const std::vector<uint8_t> &src, size_t dlen, int level = 64);
/** ZFS LZ4 framing (4-byte BE csize) + LZ4_decompress_safe into dlen; throws std::runtime_error
 *  ("LZ4BlockError: ...") on a corrupt stream (no caller catches it). */
std::vector<uint8_t> lz4_decompress(const std::vector<uint8_t> &src, size_t dlen);
/** lz4_decompress_truncated(): (output, why_it_stopped) */
std::pair<std::vector<uint8_t>, std::string> lz4_decompress_truncated(const std::vector<uint8_t> &src, size_t dlen);
/** UTF-8 decoding, each maximal invalid subpart replaced by one U+FFFD */
std::string utf8_replace(const std::string &raw);
} // namespace zfswalk

} // namespace tsk_raid

#endif
