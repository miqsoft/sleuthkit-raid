/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * GNU ddrescue mapfile parser, a port of raidcorpusgen/badrange.py l.395-460 (the mapfile
 * adapter): comment lines '#', the current-position line (pos status [pass]), then
 * "pos size status" data lines (hex 0x.. or decimal). Every block whose status is not '+'
 * ('?' non-tried, '*' non-trimmed, '/' non-scraped, '-' bad-sector) is unreadable.
 *
 * Same leniency/strictness as the Python original: comments ('#' anywhere) stripped, the
 * first non-comment line is the status line and skipped positionally, data lines with fewer
 * than 3 fields skipped, numbers parsed as Python int(x, 0) (0x.., 0o.., decimal), an
 * unknown status character raises MapfileError. '?' counts as unreadable (include_untried).
 *
 * FROZEN (a reader-contract header).
 */
#ifndef TSK_RAID_MAPFILE_HPP
#define TSK_RAID_MAPFILE_HPP

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace tsk_raid {

struct MapRange {
    uint64_t off;
    uint64_t len;
    char status; /* '?', '*', '/', '-' (only non-finished ranges are kept) */
};

class MapfileError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

/* status char -> name ("non-tried", "non-trimmed", "non-scraped", "bad-sector", "finished") */
const char *mapfile_status_name(char status);

/* Parse; returns the unreadable ranges sorted, overlapping/adjacent ranges merged regardless of
 * status (as mapfile_unreadable_ranges); a merged range keeps the status of its first block. */
std::vector<MapRange> parse_mapfile(const std::string &path);
std::vector<MapRange> parse_mapfile_text(const std::string &text);

} // namespace tsk_raid

#endif
