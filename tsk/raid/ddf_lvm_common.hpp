/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * Small helpers shared by the DDF and LVM2 metadata backends (ddf.cpp, lvm.cpp).
 * Header-only, additive: it changes nothing in the frozen contract headers.
 *
 *   strict_read()  metadata is read STRICTLY, as dissect.volume reads it through badrange.py's
 *                  MapfileFlakyFile: any byte of the request that is a Gap (an unfinished
 *                  ddrescue range, an I/O error, past the end of the image) makes the read fail
 *                  (MetadataReadError), so placeholder zeros are never parsed as metadata. A
 *                  short read fails too (cstruct raises EOFError there).
 *   WindowSource   [base, base+size) of another Source, tolerant of a window that runs past the
 *                  inner Source's end (the inner Source answers that tail with its own Gap). LVM
 *                  PV data areas and rimage extents are windows of this kind: Dissect's
 *                  RunlistStream / MappingStream do not bound-check against the image either.
 *   MapSource      pieces at fixed logical offsets (Dissect's MappingStream, for an LV made of
 *                  several segments); a byte no piece maps is a Gap.
 *   vd_state()     the `_vd_state` dict of the evaluation harness's volume reader, as Json.
 */
#ifndef TSK_RAID_DDF_LVM_COMMON_HPP
#define TSK_RAID_DDF_LVM_COMMON_HPP

#include "backend.hpp"
#include "partial.hpp"
#include "raidstreams.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace tsk_raid {
namespace s3 {

/* VirtualDisk.layout value for Dissect's `layout = None` (DDF RAID0/RAID1/RAID4/CONCAT, an
 * unmapped RAID10 qualifier; LVM raid0/raid1). Reported as null in the meta, as _vd_state does. */
constexpr int LAYOUT_NONE = -1;

class MetadataReadError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

inline std::vector<uint8_t> strict_read(Source &src, uint64_t off, size_t len) {
    PartialRead pr = src.read_partial(off, len);
    if (!pr.failures.empty()) {
        throw MetadataReadError("metadata read [" + std::to_string(off) + ":" + std::to_string(off + len) +
                                ") of " + src.describe() + " unrecoverable: " + pr.failures.front().reason);
    }
    if (pr.data.size() != len) {
        throw MetadataReadError("metadata read [" + std::to_string(off) + ":" + std::to_string(off + len) +
                                ") of " + src.describe() + ": short read (" + std::to_string(pr.data.size()) +
                                " bytes)");
    }
    return std::move(pr.data);
}

inline uint16_t be16(const uint8_t *p) { return uint16_t(p[0]) << 8 | p[1]; }
inline uint32_t be32(const uint8_t *p) { return uint32_t(be16(p)) << 16 | be16(p + 2); }
inline uint64_t be64(const uint8_t *p) { return uint64_t(be32(p)) << 32 | be32(p + 4); }
inline uint16_t le16(const uint8_t *p) { return uint16_t(p[1]) << 8 | p[0]; }
inline uint32_t le32(const uint8_t *p) { return uint32_t(le16(p + 2)) << 16 | le16(p); }
inline uint64_t le64(const uint8_t *p) { return uint64_t(le32(p + 4)) << 32 | le32(p); }

inline std::string hex(const std::string &raw) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (unsigned char c : raw) {
        s += d[c >> 4];
        s += d[c & 15];
    }
    return s;
}

/* Python's "{x:#010x}" and "{x:#x}" */
inline std::string hex010(uint64_t v) {
    char b[32];
    snprintf(b, sizeof b, "0x%08llx", (unsigned long long)v);
    return b;
}
inline std::string hexx(uint64_t v) {
    char b[32];
    snprintf(b, sizeof b, "0x%llx", (unsigned long long)v);
    return b;
}

/* Python repr() of a list of ints, e.g. "[0, 1, 2]" */
inline std::string py_list(const std::vector<int> &v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i)
        s += (i ? ", " : "") + std::to_string(v[i]);
    return s + "]";
}
/* Python repr() of a str (single-quoted unless it contains a ' and no ") */
inline std::string py_repr(const std::string &v) {
    char q = (v.find('\'') != std::string::npos && v.find('"') == std::string::npos) ? '"' : '\'';
    std::string s(1, q);
    for (char c : v) {
        if (c == '\\' || c == q)
            s += '\\';
        s += c;
    }
    return s + q;
}
inline std::string py_list(const std::vector<std::string> &v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i)
        s += (i ? ", " : "") + py_repr(v[i]);
    return s + "]";
}

/* Re-anchor a PartialRead produced by `inner` at inner offset `from` to this Source's offset `to`. */
inline void reanchor(PartialRead &pr, uint64_t from, uint64_t to) {
    for (auto &g : pr.failures)
        g.off = g.off - from + to;
    for (auto &r : pr.recovered)
        r.off = r.off - from + to;
}

class WindowSource : public Source {
  public:
    WindowSource(SourcePtr inner, uint64_t base, uint64_t size, std::string name = "")
        : m_inner(std::move(inner)), m_base(base), m_size(size), m_name(std::move(name)) {}
    uint64_t size() const override { return m_size; }
    std::string describe() const override {
        return m_name.empty() ? m_inner->describe() + "@" + std::to_string(m_base) : m_name;
    }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead out;
        out.data.assign(len, 0);
        size_t in_len = off >= m_size ? 0 : (size_t)std::min<uint64_t>(len, m_size - off);
        if (in_len) {
            PartialRead pr = m_inner->read_partial(m_base + off, in_len);
            reanchor(pr, m_base, 0);
            std::copy(pr.data.begin(), pr.data.begin() + std::min(pr.data.size(), in_len), out.data.begin());
            out.failures = std::move(pr.failures);
            out.recovered = std::move(pr.recovered);
        }
        if (in_len < len)
            out.failures.push_back({off + in_len, len - in_len, "read past end of source"});
        return out;
    }

  private:
    SourcePtr m_inner;
    uint64_t m_base, m_size;
    std::string m_name;
};

class MapSource : public Source {
  public:
    struct Piece {
        uint64_t off, size;
        SourcePtr src;
    };
    explicit MapSource(std::vector<Piece> pieces, std::string name = "")
        : m_pieces(std::move(pieces)), m_name(std::move(name)) {
        std::sort(m_pieces.begin(), m_pieces.end(), [](const Piece &a, const Piece &b) { return a.off < b.off; });
        m_size = 0;
        for (auto &p : m_pieces)
            m_size = std::max(m_size, p.off + p.size);
    }
    uint64_t size() const override { return m_size; }
    std::string describe() const override { return m_name.empty() ? "mapping" : m_name; }
    PartialRead read_partial(uint64_t off, size_t len) override {
        PartialRead out;
        out.data.assign(len, 0);
        uint64_t pos = off, end = off + len;
        while (pos < end) {
            const Piece *hit = nullptr;
            uint64_t next_start = UINT64_MAX;
            for (auto &p : m_pieces) {
                if (pos >= p.off && pos < p.off + p.size) {
                    hit = &p;
                    break;
                }
                if (p.off > pos)
                    next_start = std::min(next_start, p.off);
            }
            if (!hit) {
                uint64_t stop = std::min(end, next_start);
                out.failures.push_back({pos, stop - pos, pos >= m_size ? "read past end of source"
                                                                       : "no segment maps this logical range"});
                pos = stop;
                continue;
            }
            uint64_t n = std::min(end, hit->off + hit->size) - pos;
            PartialRead pr = hit->src->read_partial(pos - hit->off, (size_t)n);
            reanchor(pr, 0, hit->off);
            std::copy(pr.data.begin(), pr.data.begin() + std::min<size_t>(pr.data.size(), n),
                      out.data.begin() + (pos - off));
            out.failures.insert(out.failures.end(), pr.failures.begin(), pr.failures.end());
            out.recovered.insert(out.recovered.end(), pr.recovered.begin(), pr.recovered.end());
            pos += n;
        }
        return out;
    }

  private:
    std::vector<Piece> m_pieces;
    uint64_t m_size;
    std::string m_name;
};

/* The VirtualDisk handed to open_stream(): Dissect's `layout = None` becomes a value the stream
 * accepts (the stream never reads .layout for these levels: LINEAR/RAID0/RAID1 ignore it, RAID4
 * puts parity on the last disk, which is PARITY_N). */
inline VirtualDisk stream_vd(const VirtualDisk &vd) {
    VirtualDisk v = vd;
    if (v.layout == LAYOUT_NONE) {
        if (v.level == Level::RAID10)
            throw std::runtime_error("RAID10 virtual disk " + vd.uuid + " (" + vd.name +
                                     ") has no layout (Dissect: layout None; RAID10Stream cannot be built)");
        v.layout = v.level == Level::RAID4 ? int(Layout::PARITY_N) : 0;
    }
    return v;
}

/* the evaluation harness's volume reader: _vd_state */
inline Json vd_state(const VirtualDisk &vd, const std::string &layer) {
    Json j = Json::object();
    j["layer"] = layer;
    j["name"] = vd.name;
    j["level"] = int(vd.level);
    j["layout"] = vd.layout == LAYOUT_NONE ? Json() : Json(vd.layout);
    j["stripe_size"] = vd.stripe_size;
    j["num_disks"] = vd.num_disks;
    j["size"] = vd.size;
    Json present = Json::array(), missing = Json::array();
    for (auto &kv : vd.disk_map)
        present.push_back(kv.first);
    for (int i = 0; i < vd.num_disks; ++i)
        if (!vd.disk_map.count(i))
            missing.push_back(i);
    j["present_roles"] = present;
    j["missing_roles"] = missing;
    j["size_inferred"] = vd.size_inferred;
    return j;
}

inline std::vector<int> roles(const VirtualDisk &vd) {
    std::vector<int> r;
    for (auto &kv : vd.disk_map)
        r.push_back(kv.first);
    return r;
}

/* the evaluation harness's volume reader: _recovered_kind for a flat stream (dynamic type of the stream) */
inline void stream_meta(const SourcePtr &stream, Json &meta) {
    auto *rs = dynamic_cast<RaidStream *>(stream.get());
    meta["stream_class"] = rs ? rs->stream_class() : "unknown";
    std::string cls = rs ? rs->stream_class() : "";
    std::string kind = rs && *rs->recovered_kind() ? rs->recovered_kind()
                       : cls == "RAID456Stream"    ? "parity_reconstruction"
                       : cls == "RAID10Stream"     ? "mirror_copy"
                       : cls == "RAID0Stream"      ? "none_possible"
                                                   : "unknown";
    meta["recovered_kind"] = kind;
    uint64_t dms = rs ? rs->degraded_member_size() : 0;
    meta["degraded_member_size"] = dms ? Json(dms) : Json();
    meta["volume_size"] = stream->size();
}

} // namespace s3
} // namespace tsk_raid

#endif
