/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * MemberSource: one member image as an evidence Source.
 *
 *   - opened read-only (open(2) O_RDONLY, or a TSK_IMG_INFO the caller opened);
 *   - every byte range its ddrescue mapfile does not mark finished ('+') becomes a Gap
 *     (reason "mapfile: <status char> <status name>"), so ddrescue's zero-fill is never
 *     mistaken for content — the C++ port of raidcorpusgen/badrange.py's mapfile adapter
 *     (flaky_from_mapfile, l.395-460);
 *   - a short read or an EIO on the image becomes a Gap ("short read" / "I/O error: ..."),
 *     never an exception;
 *   - bytes past the image's end are a Gap ("read past end of member image").
 *
 * mapfile "-" / "" means: no mapfile, every byte of the image is readable as stored.
 */
#ifndef TSK_RAID_MEMBER_HPP
#define TSK_RAID_MEMBER_HPP

#include "partial.hpp"
#include "mapfile.hpp"

namespace tsk_raid {

class MemberSource : public Source {
  public:
    /* path: the member image, opened "rb". base/size: the window of the image this Source
     * exposes (size 0 = to the end of the image). mapfile: ddrescue mapfile path or "-". */
    MemberSource(const std::string &path, uint64_t base = 0, uint64_t size = 0,
                 const std::string &mapfile = "-");
    ~MemberSource() override;
    uint64_t size() const override { return m_size; }
    PartialRead read_partial(uint64_t off, size_t len) override;
    std::string describe() const override { return m_path; }
    const std::string &path() const { return m_path; }
    uint64_t image_size() const { return m_image_size; }
    /* the unreadable ranges (image offsets) the mapfile declares */
    const std::vector<MapRange> &bad_ranges() const { return m_bad; }

  private:
    std::string m_path;
    int m_fd;
    uint64_t m_base, m_size, m_image_size;
    std::vector<MapRange> m_bad; /* sorted, image-absolute */
};

/* Open every member with its mapfile (images.size() == mapfiles.size(), "-" for none). */
std::vector<std::shared_ptr<MemberSource>> open_members(const std::vector<std::string> &images,
                                                         const std::vector<std::string> &mapfiles);

/* GPT: (offset, size) in bytes of the largest partition, exactly as
 * the harness's gpt_largest_partition_offset: reads the RAW image file "rb" (not through
 * the mapfile, as the Python does); throws std::runtime_error when there is no GPT header at
 * LBA1 or no partition. */
std::pair<uint64_t, uint64_t> gpt_largest_partition(const std::string &image_path);

} // namespace tsk_raid

#endif
