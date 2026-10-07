/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * member.cpp: MemberSource (one member image + its ddrescue mapfile as an evidence Source),
 * open_members, gpt_largest_partition.
 *
 * Relation to badrange.py's MapfileFlakyFile: there, a read() overlapping any range the mapfile
 * does not mark finished raises OSError as a whole. Here the contract is finer by design: the
 * read returns every readable byte and reports exactly the unreadable sub-ranges as Gaps. A
 * reader that must reproduce Dissect's whole-read failure (e.g. a stream that treats a member
 * read as all-or-nothing, then probes in 4096/512-byte pieces) does so on top of this, from the
 * Gap list: "any Gap in [off, off+len)" is exactly the FlakyFile overlap test, because every
 * unreadable mapfile byte inside the window becomes a Gap byte and nothing else does.
 *
 * Two corner cases where the Gap list is NOT the FlakyFile test, both unreachable from a
 * ddrescue-written mapfile: (1) a zero-size non-finished block: FlakyFile fails a read that
 * strictly straddles its position, a Gap of 0 bytes cannot be reported, so it is ignored;
 * (2) FlakyFile.read(0) never fails; read_partial(off, 0) returns nothing either.
 *
 * The image is opened O_RDONLY and read with pread(2): never writable, no shared file offset.
 */
#include "member.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace tsk_raid {

namespace {

std::string at_member(uint64_t img_off) { return " at member offset " + std::to_string(img_off); }

std::string mapfile_reason(const MapRange &r) {
    std::string s = "mapfile: '";
    s += r.status;
    s += "' ";
    s += mapfile_status_name(r.status);
    return s + at_member(r.off);
}

/* pread exactly n bytes at img_off; returns bytes read before a short read / error, sets err. */
size_t pread_full(int fd, uint8_t *buf, size_t n, uint64_t img_off, int &err) {
    size_t done = 0;
    err = 0;
    while (done < n) {
        ssize_t r = ::pread(fd, buf + done, n - done, static_cast<off_t>(img_off + done));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            err = errno;
            return done;
        }
        if (r == 0)
            return done; /* short read: err stays 0 */
        done += static_cast<size_t>(r);
    }
    return done;
}

} // namespace

MemberSource::MemberSource(const std::string &path, uint64_t base, uint64_t size, const std::string &mapfile)
    : m_path(path), m_fd(-1), m_base(base), m_size(0), m_image_size(0) {
    m_fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (m_fd < 0)
        throw std::runtime_error("cannot open member image " + path + ": " + std::strerror(errno));
    struct stat st;
    if (::fstat(m_fd, &st) != 0) {
        int e = errno;
        ::close(m_fd);
        throw std::runtime_error("cannot stat member image " + path + ": " + std::strerror(e));
    }
    if (S_ISBLK(st.st_mode)) {
        off_t end = ::lseek(m_fd, 0, SEEK_END);
        m_image_size = end > 0 ? static_cast<uint64_t>(end) : 0;
    } else {
        m_image_size = static_cast<uint64_t>(st.st_size);
    }
    m_size = size ? size : (m_image_size > m_base ? m_image_size - m_base : 0);
    if (!mapfile.empty() && mapfile != "-") {
        try {
            m_bad = parse_mapfile(mapfile);
        } catch (...) {
            ::close(m_fd);
            throw;
        }
    }
}

MemberSource::~MemberSource() {
    if (m_fd >= 0)
        ::close(m_fd);
}

PartialRead MemberSource::read_partial(uint64_t off, size_t len) {
    PartialRead pr;
    pr.data.assign(len, 0);
    if (len == 0)
        return pr;
    size_t in = off >= m_size ? 0 : static_cast<size_t>(std::min<uint64_t>(len, m_size - off));
    /* image-absolute span of the in-window part, split at the image end */
    uint64_t a0 = m_base + off, a1 = a0 + in;
    uint64_t r1 = std::min(a1, std::max(a0, m_image_size)); /* readable-by-size end */

    std::vector<Gap> gaps; /* image-absolute while collecting */
    auto add_gap = [&](uint64_t s, uint64_t e, const std::string &why) {
        if (e <= s)
            return;
        if (!gaps.empty() && gaps.back().off + gaps.back().len == s && gaps.back().reason == why)
            gaps.back().len += e - s;
        else
            gaps.push_back(Gap{s, e - s, why});
    };
    auto read_stretch = [&](uint64_t s, uint64_t e) {
        if (e <= s)
            return;
        int err = 0;
        size_t got = pread_full(m_fd, pr.data.data() + (s - a0), static_cast<size_t>(e - s), s, err);
        if (got == e - s)
            return;
        uint64_t p = s + got;
        if (err == 0) {
            /* EOF before the size fstat reported (image shrank / short file) */
            add_gap(p, e, "short read" + at_member(p));
            return;
        }
        /* a media error: probe the rest in 512-byte image sectors, keep what reads */
        std::string why = std::string("I/O error: ") + std::strerror(err) + at_member(p);
        while (p < e) {
            uint64_t q = std::min(e, (p / 512 + 1) * 512);
            int e2 = 0;
            size_t g2 = pread_full(m_fd, pr.data.data() + (p - a0), static_cast<size_t>(q - p), p, e2);
            if (g2 != q - p) {
                std::memset(pr.data.data() + (p - a0), 0, static_cast<size_t>(q - p));
                add_gap(p, q, why);
            }
            p = q;
        }
    };

    /* walk [a0, r1) against the sorted bad ranges */
    uint64_t pos = a0;
    auto it = std::upper_bound(m_bad.begin(), m_bad.end(), a0,
                               [](uint64_t v, const MapRange &r) { return v < r.off + r.len; });
    for (; it != m_bad.end() && it->off < r1 && pos < r1; ++it) {
        if (it->len == 0)
            continue;
        uint64_t bs = std::max(it->off, a0), be = std::min(it->off + it->len, r1);
        if (be <= bs)
            continue;
        read_stretch(pos, bs);
        add_gap(bs, be, mapfile_reason(*it));
        pos = std::max(pos, be);
    }
    read_stretch(pos, r1);
    add_gap(r1, a1, "read past end of member image");

    for (auto &g : gaps) {
        pr.failures.push_back(Gap{g.off - m_base, g.len, g.reason});
        std::memset(pr.data.data() + (g.off - a0), 0, static_cast<size_t>(g.len));
    }
    if (in < len) {
        bool past_image = m_base + m_size >= m_image_size;
        pr.failures.push_back(
            Gap{off + in, len - in, past_image ? "read past end of member image" : "read past end of source"});
    }
    return pr;
}

std::vector<std::shared_ptr<MemberSource>> open_members(const std::vector<std::string> &images,
                                                         const std::vector<std::string> &mapfiles) {
    if (images.size() != mapfiles.size())
        throw std::invalid_argument("--images and --mapfiles must pair up (use '-' for no mapfile)");
    std::vector<std::shared_ptr<MemberSource>> out;
    for (size_t i = 0; i < images.size(); ++i)
        out.push_back(std::make_shared<MemberSource>(images[i], 0, 0, mapfiles[i]));
    return out;
}

namespace {
uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i)
        v = (v << 8) | p[i];
    return v;
}
uint32_t le32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | (static_cast<uint32_t>(p[3]) << 24); }

std::vector<uint8_t> read_at(int fd, uint64_t off, size_t n) {
    std::vector<uint8_t> buf(n);
    int err = 0;
    size_t got = pread_full(fd, buf.data(), n, off, err);
    buf.resize(got); /* Python fh.read(n) returns what is there */
    return buf;
}
} // namespace

std::pair<uint64_t, uint64_t> gpt_largest_partition(const std::string &image_path) {
    int fd = ::open(image_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        throw std::runtime_error("cannot open " + image_path + ": " + std::strerror(errno));
    struct Closer {
        int fd;
        ~Closer() { ::close(fd); }
    } closer{fd};
    std::vector<uint8_t> hdr = read_at(fd, 512, 512);
    if (hdr.size() < 8 || std::memcmp(hdr.data(), "EFI PART", 8) != 0)
        throw std::runtime_error("no GPT header at LBA1 of " + image_path);
    if (hdr.size() < 88)
        throw std::runtime_error("truncated GPT header at LBA1 of " + image_path);
    uint64_t entry_lba = le64(hdr.data() + 72);
    uint32_t entry_count = le32(hdr.data() + 80);
    uint32_t entry_size = le32(hdr.data() + 84);
    std::vector<uint8_t> raw = read_at(fd, entry_lba * 512, static_cast<size_t>(entry_count) * entry_size);
    bool have = false;
    std::pair<uint64_t, uint64_t> best{0, 0};
    static const uint8_t zero16[16] = {0};
    for (uint32_t i = 0; i < entry_count; ++i) {
        size_t s = static_cast<size_t>(i) * entry_size;
        size_t e = std::min(raw.size(), s + entry_size);
        size_t elen = e > s ? e - s : 0;
        const uint8_t *ep = raw.data() + std::min(s, raw.size());
        /* e[:16] == b"\0" * 16 holds only for a full 16-byte zero prefix */
        if (elen >= 16 && std::memcmp(ep, zero16, 16) == 0)
            continue;
        if (elen < 48) /* struct.unpack_from("<QQ", e, 32) would raise */
            throw std::runtime_error("truncated GPT partition entry " + std::to_string(i) + " in " + image_path);
        uint64_t first = le64(ep + 32), last = le64(ep + 40);
        std::pair<uint64_t, uint64_t> cand{first * 512, (last - first + 1) * 512};
        if (!have || cand.second > best.second) {
            best = cand;
            have = true;
        }
    }
    if (!have)
        throw std::runtime_error("no GPT partitions on " + image_path);
    return best;
}

} // namespace tsk_raid
