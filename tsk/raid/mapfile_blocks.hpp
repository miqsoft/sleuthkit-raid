/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * mapfile_blocks.hpp: the rest of badrange.py's mapfile adapter (l.395-460), beside
 * mapfile.hpp: every data block in file order (parse_ddrescue_mapfile), the unreadable ranges
 * with include_untried selectable (mapfile_unreadable_ranges), and the per-status byte summary
 * (mapfile_summary). A separate header; parse_mapfile() in mapfile.hpp is
 * mapfile_unreadable_ranges(parse_ddrescue_mapfile(...), true).
 */
#ifndef TSK_RAID_MAPFILE_BLOCKS_HPP
#define TSK_RAID_MAPFILE_BLOCKS_HPP

#include "mapfile.hpp"

namespace tsk_raid {

/* One data line of a ddrescue mapfile: ABSOLUTE input position, size, status character. */
struct MapfileBlock {
    uint64_t pos;
    uint64_t size;
    char status; /* '+', '?', '*', '/', '-' */
};

struct MapfileSummary {
    uint64_t finished_bytes = 0;
    uint64_t failed_bytes = 0;
    uint64_t untried_bytes = 0;
    uint64_t n_failed_blocks = 0;
};

std::vector<MapfileBlock> parse_ddrescue_mapfile_text(const std::string &text);
std::vector<MapfileBlock> parse_ddrescue_mapfile(const std::string &path);
std::vector<MapRange> mapfile_unreadable_ranges(const std::vector<MapfileBlock> &blocks, bool include_untried = true);
MapfileSummary mapfile_summary(const std::vector<MapfileBlock> &blocks);

/* Python int(text, 0) for the ASCII forms (sign, 0x/0o/0b prefixes, '_' separators, decimal
 * without leading zeros). Throws MapfileError where Python raises ValueError, and also for a
 * negative value or one that does not fit uint64 (Python would return it; no ddrescue mapfile
 * holds one). */
uint64_t python_int0(const std::string &text);

} // namespace tsk_raid

#endif
