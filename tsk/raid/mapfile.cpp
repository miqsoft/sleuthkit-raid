/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * mapfile.cpp: GNU ddrescue mapfile parser, a line-for-line port of raidcorpusgen/badrange.py
 * parse_ddrescue_mapfile / mapfile_unreadable_ranges / mapfile_summary (l.395-460).
 *
 * Python's text model is reproduced where the parse depends on it:
 *   - Path.read_text(): the file is decoded as UTF-8 (invalid UTF-8 raises, as
 *     UnicodeDecodeError would; a mapfile is ASCII in practice);
 *   - str.splitlines(): line boundaries \n \r \r\n \v \f \x1c \x1d \x1e \x85    ;
 *   - raw.split("#", 1)[0]: a comment starts at the FIRST '#' anywhere on the line;
 *   - str.strip() / str.split(): Python's str.isspace() set;
 *   - int(x, 0): sign, 0x/0o/0b (any case), '_' digit separators, decimal without leading
 *     zeros ("010" raises, "0", "00" and "0_0" are 0).
 * Deliberate differences (documented, none reachable from a ddrescue-written mapfile):
 *   - a negative number or one >= 2^64 raises MapfileError (Python would return it);
 *   - non-ASCII Unicode decimal digits (which Python's int() accepts) raise MapfileError.
 */
#include "mapfile.hpp"
#include "mapfile_blocks.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>

namespace tsk_raid {

const char *mapfile_status_name(char status) {
    switch (status) {
    case '?':
        return "non-tried";
    case '*':
        return "non-trimmed";
    case '/':
        return "non-scraped";
    case '-':
        return "bad-sector";
    case '+':
        return "finished";
    default:
        return "unknown";
    }
}

namespace {

/* UTF-8 -> code points; throws MapfileError on invalid input (UnicodeDecodeError). */
std::u32string decode_utf8(const std::string &s) {
    std::u32string out;
    out.reserve(s.size());
    size_t i = 0, n = s.size();
    while (i < n) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        char32_t cp;
        size_t extra;
        if (c < 0x80) {
            cp = c;
            extra = 0;
        } else if (c >= 0xC2 && c <= 0xDF) {
            cp = c & 0x1F;
            extra = 1;
        } else if (c >= 0xE0 && c <= 0xEF) {
            cp = c & 0x0F;
            extra = 2;
        } else if (c >= 0xF0 && c <= 0xF4) {
            cp = c & 0x07;
            extra = 3;
        } else {
            throw MapfileError("mapfile is not valid UTF-8 (byte offset " + std::to_string(i) + ")");
        }
        for (size_t k = 1; k <= extra; ++k) {
            if (i + k >= n)
                throw MapfileError("mapfile is not valid UTF-8 (truncated sequence at byte offset " +
                                   std::to_string(i) + ")");
            unsigned char cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xC0) != 0x80)
                throw MapfileError("mapfile is not valid UTF-8 (byte offset " + std::to_string(i + k) + ")");
            cp = (cp << 6) | (cc & 0x3F);
        }
        if ((extra == 2 && cp < 0x800) || (extra == 3 && (cp < 0x10000 || cp > 0x10FFFF)) ||
            (cp >= 0xD800 && cp <= 0xDFFF))
            throw MapfileError("mapfile is not valid UTF-8 (byte offset " + std::to_string(i) + ")");
        out.push_back(cp);
        i += extra + 1;
    }
    return out;
}

/* str.isspace() */
bool py_isspace(char32_t c) {
    return c == ' ' || (c >= 0x09 && c <= 0x0D) || (c >= 0x1C && c <= 0x1F) || c == 0x85 || c == 0xA0 ||
           c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F ||
           c == 0x205F || c == 0x3000;
}

/* str.splitlines() (keepends=False) */
std::vector<std::u32string> py_splitlines(const std::u32string &s) {
    std::vector<std::u32string> lines;
    size_t i = 0, start = 0, n = s.size();
    while (i < n) {
        char32_t c = s[i];
        bool brk = c == '\n' || c == '\r' || c == 0x0B || c == 0x0C || c == 0x1C || c == 0x1D || c == 0x1E ||
                   c == 0x85 || c == 0x2028 || c == 0x2029;
        if (!brk) {
            ++i;
            continue;
        }
        lines.push_back(s.substr(start, i - start));
        if (c == '\r' && i + 1 < n && s[i + 1] == '\n')
            ++i;
        ++i;
        start = i;
    }
    if (start < n)
        lines.push_back(s.substr(start));
    return lines;
}

std::u32string py_strip(const std::u32string &s) {
    size_t a = 0, b = s.size();
    while (a < b && py_isspace(s[a]))
        ++a;
    while (b > a && py_isspace(s[b - 1]))
        --b;
    return s.substr(a, b - a);
}

std::vector<std::u32string> py_split(const std::u32string &s) {
    std::vector<std::u32string> out;
    size_t i = 0, n = s.size();
    while (i < n) {
        while (i < n && py_isspace(s[i]))
            ++i;
        if (i >= n)
            break;
        size_t j = i;
        while (j < n && !py_isspace(s[j]))
            ++j;
        out.push_back(s.substr(i, j - i));
        i = j;
    }
    return out;
}

std::string to_utf8(const std::u32string &s) {
    std::string out;
    for (char32_t c : s) {
        if (c < 0x80) {
            out += static_cast<char>(c);
        } else if (c < 0x800) {
            out += static_cast<char>(0xC0 | (c >> 6));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            out += static_cast<char>(0xE0 | (c >> 12));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (c >> 18));
            out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        }
    }
    return out;
}

/* Python repr() of a short ASCII string, for error messages (status {status!r}). */
std::string py_repr(const std::string &s) {
    std::string out = "'";
    for (unsigned char c : s) {
        if (c == '\'' || c == '\\') {
            out += '\\';
            out += static_cast<char>(c);
        } else if (c >= 0x20 && c < 0x7F) {
            out += static_cast<char>(c);
        } else {
            char buf[8];
            snprintf(buf, sizeof buf, "\\x%02x", c);
            out += buf;
        }
    }
    return out + "'";
}

int digit_value(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z')
        return c - 'A' + 10;
    return 99;
}

std::string read_whole(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw MapfileError("cannot open mapfile " + path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

uint64_t python_int0(const std::string &text) {
    auto bad = [&]() { return MapfileError("invalid literal for int() with base 0: " + py_repr(text)); };
    /* int() strips surrounding whitespace itself; fields from split() carry none, but be exact */
    std::u32string u = py_strip(decode_utf8(text));
    for (char32_t c : u)
        if (c >= 0x80)
            throw bad(); /* see the file comment: Unicode digits are not accepted here */
    std::string s;
    for (char32_t c : u)
        s += static_cast<char>(c);
    size_t i = 0;
    bool neg = false;
    if (i < s.size() && (s[i] == '+' || s[i] == '-')) {
        neg = s[i] == '-';
        ++i;
    }
    int base = 10;
    bool prefixed = false;
    if (i + 1 < s.size() && s[i] == '0') {
        char p = s[i + 1];
        if (p == 'x' || p == 'X')
            base = 16, prefixed = true;
        else if (p == 'o' || p == 'O')
            base = 8, prefixed = true;
        else if (p == 'b' || p == 'B')
            base = 2, prefixed = true;
    }
    if (prefixed) {
        i += 2;
        if (i < s.size() && s[i] == '_') /* Python allows one '_' right after the prefix */
            ++i;
    }
    if (i >= s.size())
        throw bad();
    uint64_t v = 0;
    bool any = false, overflow = false, prev_us = false, all_zero = true;
    char first = s[i];
    for (; i < s.size(); ++i) {
        char c = s[i];
        if (c == '_') {
            if (!any || prev_us)
                throw bad();
            prev_us = true;
            continue;
        }
        int d = digit_value(c);
        if (d >= base)
            throw bad();
        prev_us = false;
        any = true;
        if (d)
            all_zero = false;
        if (v > (UINT64_MAX - static_cast<uint64_t>(d)) / static_cast<uint64_t>(base))
            overflow = true;
        v = v * base + d;
    }
    if (!any || prev_us)
        throw bad();
    if (!prefixed && first == '0' && !all_zero) /* "010": Python forbids leading zeros in base 0 */
        throw bad();
    if (overflow)
        throw MapfileError("mapfile number does not fit 64 bits: " + py_repr(text));
    if (neg && v != 0)
        throw MapfileError("negative number in mapfile: " + py_repr(text));
    return v;
}

std::vector<MapfileBlock> parse_ddrescue_mapfile_text(const std::string &text) {
    std::vector<MapfileBlock> blocks;
    bool seen_status_line = false;
    for (const auto &raw : py_splitlines(decode_utf8(text))) {
        std::u32string line = raw.substr(0, raw.find(U'#'));
        line = py_strip(line);
        if (line.empty())
            continue;
        if (!seen_status_line) {
            seen_status_line = true;
            continue;
        }
        auto fields = py_split(line);
        if (fields.size() < 3)
            continue;
        uint64_t pos = python_int0(to_utf8(fields[0]));
        uint64_t size = python_int0(to_utf8(fields[1]));
        std::string status = to_utf8(fields[2]);
        if (status.size() != 1 || std::string("+*/-?").find(status[0]) == std::string::npos)
            throw MapfileError("unknown ddrescue mapfile status " + py_repr(status));
        blocks.push_back(MapfileBlock{pos, size, status[0]});
    }
    return blocks;
}

std::vector<MapfileBlock> parse_ddrescue_mapfile(const std::string &path) {
    try {
        return parse_ddrescue_mapfile_text(read_whole(path));
    } catch (const MapfileError &e) {
        throw MapfileError(std::string(e.what()) + " in " + path);
    }
}

std::vector<MapRange> mapfile_unreadable_ranges(const std::vector<MapfileBlock> &blocks, bool include_untried) {
    struct R {
        uint64_t s, e;
        char st;
    };
    std::vector<R> ranges;
    for (const auto &b : blocks) {
        bool bad = b.status == '*' || b.status == '/' || b.status == '-' || (include_untried && b.status == '?');
        if (bad)
            ranges.push_back(R{b.pos, b.pos + b.size, b.status});
    }
    /* sorted((s, e)): stable, so equal (s, e) keep file order and the first block's status */
    std::stable_sort(ranges.begin(), ranges.end(),
                     [](const R &a, const R &b) { return a.s < b.s || (a.s == b.s && a.e < b.e); });
    std::vector<R> merged;
    for (const auto &r : ranges) {
        if (!merged.empty() && r.s <= merged.back().e)
            merged.back().e = std::max(merged.back().e, r.e);
        else
            merged.push_back(r);
    }
    std::vector<MapRange> out;
    out.reserve(merged.size());
    for (const auto &r : merged)
        out.push_back(MapRange{r.s, r.e - r.s, r.st});
    return out;
}

MapfileSummary mapfile_summary(const std::vector<MapfileBlock> &blocks) {
    MapfileSummary s;
    for (const auto &b : blocks) {
        if (b.status == '+') {
            s.finished_bytes += b.size;
        } else if (b.status == '*' || b.status == '/' || b.status == '-') {
            s.failed_bytes += b.size;
            s.n_failed_blocks += 1;
        } else {
            s.untried_bytes += b.size;
        }
    }
    return s;
}

std::vector<MapRange> parse_mapfile_text(const std::string &text) {
    return mapfile_unreadable_ranges(parse_ddrescue_mapfile_text(text), true);
}

std::vector<MapRange> parse_mapfile(const std::string &path) {
    return mapfile_unreadable_ranges(parse_ddrescue_mapfile(path), true);
}

} // namespace tsk_raid
