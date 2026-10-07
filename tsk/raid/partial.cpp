/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * partial.cpp: the partial-read contract (verdicts, range merging/rebasing/splicing) and the
 * three generic Sources (OffsetSource, ConcatSource, BufferSource).
 *
 * merge(Gap) is a port of dissect.volume's raid/stream.py _merge_ranges:
 * sorted by offset (stable), a range merges into the previous one when it touches or overlaps
 * it (off <= prev_end), REGARDLESS of reason; the reasons of merged neighbours are joined with
 * "; ", deduplicated in first-seen order. merge_any(Gap) is the final merge of
 * the evaluation harness's file reader: Python list sort of [off, len, reason] (lexicographic),
 * then merge only EXACTLY adjacent ranges (prev.off + prev.len == off), keeping the first reason.
 * merge(Rebuilt) has no Dissect counterpart (Dissect never merges RecoveredRange lists); it
 * merges touching/overlapping ranges only when verdict AND how are equal, so a merged range
 * never loses the reader's own verdict.
 */
#include "partial.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <tuple>

namespace tsk_raid {

const char *verdict_str(Verdict v) {
    switch (v) {
    case Verdict::BlockChecksumVerified:
        return "block checksum verified";
    case Verdict::ParityCrossCheckAgrees:
        return "parity cross-check agrees";
    case Verdict::SingleReconstruction:
        return "single reconstruction";
    case Verdict::Unstated:
    default:
        return nullptr;
    }
}

const char *PartialRead::verdict() const {
    if (!failures.empty())
        return "partial";
    if (!recovered.empty())
        return "recovered";
    return "normal";
}

uint64_t PartialRead::failed_bytes() const {
    uint64_t n = 0;
    for (const auto &g : failures)
        n += g.len;
    return n;
}

uint64_t PartialRead::recovered_bytes() const {
    uint64_t n = 0;
    for (const auto &r : recovered)
        n += r.len;
    return n;
}

std::vector<Gap> merge(std::vector<Gap> v) {
    std::stable_sort(v.begin(), v.end(), [](const Gap &a, const Gap &b) { return a.off < b.off; });
    std::vector<Gap> out;
    std::vector<std::vector<std::string>> reasons;
    for (auto &r : v) {
        if (!out.empty() && r.off <= out.back().off + out.back().len) {
            uint64_t end = std::max(out.back().off + out.back().len, r.off + r.len);
            out.back().len = end - out.back().off;
            auto &rs = reasons.back();
            if (std::find(rs.begin(), rs.end(), r.reason) == rs.end())
                rs.push_back(r.reason);
        } else {
            out.push_back(Gap{r.off, r.len, std::string()});
            reasons.push_back({r.reason});
        }
    }
    for (size_t i = 0; i < out.size(); ++i) {
        std::string s;
        for (size_t k = 0; k < reasons[i].size(); ++k) {
            if (k)
                s += "; ";
            s += reasons[i][k];
        }
        out[i].reason = std::move(s);
    }
    return out;
}

std::vector<Rebuilt> merge(std::vector<Rebuilt> v) {
    std::stable_sort(v.begin(), v.end(), [](const Rebuilt &a, const Rebuilt &b) { return a.off < b.off; });
    std::vector<Rebuilt> out;
    for (auto &r : v) {
        if (!out.empty() && r.off <= out.back().off + out.back().len && r.verdict == out.back().verdict &&
            r.how == out.back().how) {
            uint64_t end = std::max(out.back().off + out.back().len, r.off + r.len);
            out.back().len = end - out.back().off;
        } else {
            out.push_back(std::move(r));
        }
    }
    return out;
}

std::vector<Gap> merge_any(std::vector<Gap> v) {
    std::sort(v.begin(), v.end(), [](const Gap &a, const Gap &b) {
        return std::tie(a.off, a.len, a.reason) < std::tie(b.off, b.len, b.reason);
    });
    std::vector<Gap> out;
    for (auto &g : v) {
        if (!out.empty() && out.back().off + out.back().len == g.off)
            out.back().len += g.len;
        else
            out.push_back(std::move(g));
    }
    return out;
}

void rebase(std::vector<Gap> &v, uint64_t from, uint64_t to) {
    for (auto &g : v)
        g.off = g.off - from + to;
}

void rebase(std::vector<Rebuilt> &v, uint64_t from, uint64_t to) {
    for (auto &r : v)
        r.off = r.off - from + to;
}

void splice(PartialRead &dst, size_t dst_pos, const PartialRead &src, uint64_t src_base, uint64_t dst_base) {
    if (dst.data.size() < dst_pos + src.data.size())
        dst.data.resize(dst_pos + src.data.size(), 0);
    if (!src.data.empty())
        std::memcpy(dst.data.data() + dst_pos, src.data.data(), src.data.size());
    for (const auto &g : src.failures)
        dst.failures.push_back(Gap{g.off - src_base + dst_base, g.len, g.reason});
    for (const auto &r : src.recovered)
        dst.recovered.push_back(Rebuilt{r.off - src_base + dst_base, r.len, r.verdict, r.how});
}

/* A read of [off, off+len) against a Source of `size` bytes: how many bytes are inside, and the
 * tail Gap (absolute offsets) for the rest. off >= size is not an exception: the whole request
 * is the Gap (conservative: a stray read becomes a visible failure, never a crash or a zero). */
static size_t inside_len(uint64_t size, uint64_t off, size_t len) {
    if (off >= size)
        return 0;
    return static_cast<size_t>(std::min<uint64_t>(len, size - off));
}

static void tail_gap(PartialRead &pr, uint64_t off, size_t len, size_t inside, const char *reason) {
    if (inside < len)
        pr.failures.push_back(Gap{off + inside, len - inside, reason});
}

/* ---- OffsetSource ---- */

OffsetSource::OffsetSource(SourcePtr inner, uint64_t base, uint64_t size)
    : m_inner(std::move(inner)), m_base(base), m_size(size) {
    if (!m_inner)
        throw std::invalid_argument("OffsetSource: null inner source");
}

PartialRead OffsetSource::read_partial(uint64_t off, size_t len) {
    PartialRead pr;
    pr.data.assign(len, 0);
    size_t in = inside_len(m_size, off, len);
    if (in) {
        PartialRead sub = m_inner->read_partial(m_base + off, in);
        splice(pr, 0, sub, m_base, 0);
    }
    tail_gap(pr, off, len, in, "read past end of source");
    return pr;
}

std::string OffsetSource::describe() const {
    return m_inner->describe() + "@" + std::to_string(m_base) + "+" + std::to_string(m_size);
}

/* ---- ConcatSource ---- */

ConcatSource::ConcatSource(std::vector<SourcePtr> parts) : m_parts(std::move(parts)), m_size(0) {
    for (const auto &p : m_parts) {
        if (!p)
            throw std::invalid_argument("ConcatSource: null part");
        m_starts.push_back(m_size);
        m_size += p->size();
    }
}

PartialRead ConcatSource::read_partial(uint64_t off, size_t len) {
    PartialRead pr;
    pr.data.assign(len, 0);
    size_t in = inside_len(m_size, off, len);
    size_t done = 0;
    while (done < in) {
        uint64_t pos = off + done;
        /* the last part whose start <= pos (zero-size parts are skipped naturally) */
        size_t i = static_cast<size_t>(std::upper_bound(m_starts.begin(), m_starts.end(), pos) - m_starts.begin()) - 1;
        while (i < m_parts.size() && pos >= m_starts[i] + m_parts[i]->size())
            ++i;
        if (i >= m_parts.size())
            break;
        uint64_t rel = pos - m_starts[i];
        size_t n = static_cast<size_t>(std::min<uint64_t>(in - done, m_parts[i]->size() - rel));
        PartialRead sub = m_parts[i]->read_partial(rel, n);
        splice(pr, done, sub, 0, m_starts[i]);
        done += n;
    }
    tail_gap(pr, off, len, done, "read past end of source");
    return pr;
}

/* ---- BufferSource ---- */

PartialRead BufferSource::read_partial(uint64_t off, size_t len) {
    PartialRead pr;
    pr.data.assign(len, 0);
    size_t in = inside_len(m_buf.size(), off, len);
    if (in)
        std::memcpy(pr.data.data(), m_buf.data() + off, in);
    tail_gap(pr, off, len, in, "read past end of source");
    return pr;
}

} // namespace tsk_raid
