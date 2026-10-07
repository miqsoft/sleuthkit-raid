/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * IMSM slot inference without identity context (opt-in, --opt
 * imsm_infer_slots=1). The C++ port of dissect.volume imsm/infer.py.
 *
 * The IMSM MPB is byte-identical on every member and names no member. When the caller supplies no
 * serial and no slot for any member and asks for inference, every injective assignment of the
 * inputs to the volume's slots is tried, and one is accepted only when it is verified UNIQUELY by
 * checksums in the volume content itself:
 *   1. ext4 metadata checksums (metadata_csum, crc32c) read through the candidate from volume
 *      offset 0: superblock, group descriptors, block/inode bitmaps, in-use inodes, extent-tree
 *      blocks, linear directory blocks (the host_content_ext4csum checks). A check whose bytes are
 *      not all readable under the candidate is not attempted. A candidate is consistent when its
 *      superblock verifies and none of the attempted checks fails.
 *   2. RAID5 parity consistency with every slot present: XOR of every member's chunk is zero on the
 *      first PARITY_ROWS stripe rows (order-independent: it confirms the set, it cannot choose).
 * Exactly one consistent candidate is accepted, and only when EVERY other candidate is contradicted
 * (at least one failing check) and parity, where it applies, holds. A candidate that reads nothing
 * checkable is not a contradiction: past the redundancy limit a wrong assignment can read a parity
 * chunk as the data it equals (the other data chunk of the row being zero), so its checks verify
 * although the placement is wrong. Anything else is refused as before, with the summary appended.
 * The accepted slots are reader_inferred.
 */
#ifndef TSK_RAID_IMSM_INFER_HPP
#define TSK_RAID_IMSM_INFER_HPP

#include "json.hpp"
#include "partial.hpp"
#include "raidstreams.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace tsk_raid {
namespace imsm {
namespace infer {

extern const char *const METHOD;      /* "ext4_metadata_csum_unique+raid5_parity_consistency" */
extern const char *const SLOT_SOURCE; /* "reader_inferred" */
constexpr uint64_t MAX_ASSIGNMENTS = 720;
constexpr uint64_t PARITY_ROWS = 64;

/* Linux crc32c(seed, buf): the un-finalised update, as ext4 computes its metadata checksums. */
uint32_t crc32c_raw(uint32_t seed, const uint8_t *p, size_t n);

struct Ext4Result {
    long long attempted = 0, passed = 0, failed = 0, unreadable = 0;
    bool sb_verified = false;
    std::string stop;
    std::map<std::string, std::pair<long long, long long>> kinds; /* kind -> (attempted, passed) */
};

/* Count the ext4 metadata checksums that verify, fail, or cannot be read through `vol`. */
Ext4Result ext4_checks(Source &vol);

struct Candidate {
    std::vector<int> slots;
    long long attempted = 0, passed = 0, failed = 0, unreadable = 0;
    bool consistent = false;
    std::string stop;
};

struct Parity {
    bool attempted = false;
    uint64_t rows_checked = 0, rows_consistent = 0;
    bool ok = false;
    std::string detail;      /* attempted */
    std::string skip_reason; /* not attempted */
};

/* XOR of every member's chunk on stripe rows 0 .. min(rows, PARITY_ROWS)-1 (RAID5, every slot
 * present). An unreadable chunk ends the check as Dissect's short read does. */
Parity parity_consistency(const std::vector<SourcePtr> &members, uint64_t data_start, uint64_t chunk, uint64_t rows);

struct Record {
    bool accepted = false;
    bool has_slots = false;
    std::vector<int> slots; /* the slot of each input, in input order (accepted only) */
    std::string reason;
    bool has_counts = false; /* n_inputs / num_members are written (infer_slots ran) */
    size_t n_inputs = 0;
    int num_members = 0;
    std::vector<Candidate> candidates;
    Parity parity;
    std::map<int, int> slot_of_input; /* input index -> slot (accepted only) */
    bool has_slot_of_input = false;
    Json json() const; /* the keys of Dissect's IMSMConfiguration.slot_inference */
};

/* A record that did not reach the enumeration (multi-volume container, migrating volume). */
Record not_reached(const std::string &reason);

/* Try every assignment of k inputs to num_members slots. open_candidate(slots) returns the
 * candidate stream (slots[i] = slot of input i). parity() is called only for RAID5 with k == n. */
Record infer_slots(size_t k, int num_members, Level level,
                   const std::function<SourcePtr(const std::vector<int> &)> &open_candidate, uint64_t volume_size,
                   const std::function<Parity()> &parity);

/* Python repr of a list of int lists, e.g. "[[0, 1], [0, 2]]" */
std::string py_int_lists_repr(const std::vector<std::vector<int>> &v);

} // namespace infer
} // namespace imsm
} // namespace tsk_raid

#endif
