/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * LVM2 backend (dm-raid LVs).
 *
 * Metadata: the extension's own text-metadata parser (lvm_parse.hpp), a port of dissect.volume
 * lvm/. A raid segment becomes a VirtualDisk whose members are its rimage legs (each leg an
 * ordinary LV of linear extents on one PV; rmeta legs are dm-raid's superblock/bitmap and are
 * not read); a leg whose PV is not among the images is a missing member (absent from disk_map),
 * as dissect.volume's RAIDSegment.open() does. The stream is open_stream()'s.
 *
 *   lvm_open_volume  mirrors the harness volume reader's _open_lvm: exactly one visible LV
 *                    (name without _rimage_/_rmeta_), exactly one segment, seg.open().
 *   shr_read_file    SHR (md RAID4/5/6 -> one linear LV), the harness Dissect adapter's _open_shr;
 *                    lvm_read_file falls back to it when no member carries an LVM label but some
 *                    carry an md superblock.
 *   lvm_read_file    no harness Dissect reader reads a file from LVM (no file-level cell uses LVM;
 *                    the c3_lvm_raid5 rows read the whole volume through the harness volume
 *                    reader). It is the harness file reader's _read_md recipe over the same LV:
 *                    strict ext4 metadata view of the LV's size, file data through read_partial.
 *
 * Deliberate differences from Dissect (each also commented where it is made):
 *   1. raid4 / raid6_zr / raid6_nr / raid6_nc map to the layouts dm-raid actually uses, read
 *      off this host's dm-raid.ko raid_types[] table (kernel 6.8.0-139): raid4 = level 5
 *      ALGORITHM_PARITY_0 ("dedicated first parity disk"), raid6_zr/nr/nc = ROTATING_ZERO_RESTART
 *      / ROTATING_N_RESTART / ROTATING_N_CONTINUE. Dissect's _LVM_RAID_TYPE_MAP (entries marked
 *      "inferred, NOT independently verified") has raid4 -> (RAID4, PARITY_N) and raid6_zr/nr/nc
 *      -> LEFT_SYMMETRIC_6 / RIGHT_SYMMETRIC_6 / LEFT_ASYMMETRIC_6, which would serve wrong bytes
 *      with no gap. Every other entry is Dissect's and agrees with dm-raid. No corpus variant has
 *      these types, so no twin cell is affected.
 *   2. striped segments with stripe_count > 1 are dm-stripe (chunk round-robin, i.e. RAID0 over
 *      equal areas of extent_count/stripe_count extents). Dissect's StripedSegment concatenates
 *      the stripes instead ((stripe_size or extent_count) * extent_size bytes each), which does
 *      not match dm-stripe. stripe_count 1 (every rimage leg, every linear LV) is Dissect's exact
 *      mapping.
 *   3. a raid segment's `data_offset` (sectors, dm-raid reshape space) moves the data start in
 *      each rimage; Dissect ignores it. raid1 segments may omit stripe_size (Dissect requires
 *      it). A raid0 leg list without rmeta names is one image per entry (Dissect always pairs).
 *   4. volume mode serves a non-RAID visible LV (linear/striped) as a mapping of PV extents;
 *      the harness's Dissect volume reader refuses there (its StripedSegment stream has no virtual_disk).
 *   Refused exactly as Dissect refuses: raid types its map lacks ("raid", "raid6", "raid10",
 *   "raid10_near", ...): NotImplemented "LVM RAID type '<t>' is not supported".
 */
#include "backend.hpp"
#include "ddf_lvm_common.hpp"
#include "fsread.hpp"
#include "lvm_parse.hpp"
#include "member.hpp"
#include "raidstreams.hpp"

#include <algorithm>
#include <cctype>
#include <exception>
#include <tuple>

namespace tsk_raid {
namespace lvm {

/* ------------------------------------------------------------------ values */

const Value *Value::get(const std::string &key) const {
    for (auto &kv : dict)
        if (kv.first == key)
            return &kv.second;
    return nullptr;
}

Value &Value::set(const std::string &key, Value v) {
    for (auto &kv : dict)
        if (kv.first == key)
            return kv.second = std::move(v);
    dict.emplace_back(key, std::move(v));
    return dict.back().second;
}

/* ------------------------------------------------------------------ parse_metadata */

std::string strip_comments(const std::string &s) {
    /* re.sub(r"(#[^\"]+?)$", "", s, flags=re.MULTILINE): at each '#' (leftmost first), the
     * shortest run of >= 1 non-'"' characters (newlines included: [^"] matches them) that ends
     * at a $ position (end of text, or just before a '\n') is removed together with the '#';
     * scanning resumes after the removed text. No match at this '#' -> try the next one. */
    std::string out;
    size_t n = s.size(), pos = 0, scan = 0;
    while (true) {
        size_t p = s.find('#', scan);
        if (p == std::string::npos)
            break;
        size_t match_end = std::string::npos;
        for (size_t e = p + 1; e < n; ++e) {
            if (s[e] == '"')
                break;
            size_t endpos = e + 1;
            if (endpos == n || s[endpos] == '\n') {
                match_end = endpos;
                break;
            }
        }
        if (match_end == std::string::npos) {
            scan = p + 1;
            continue;
        }
        out.append(s, pos, p - pos);
        pos = scan = match_end;
    }
    out.append(s, pos, std::string::npos);
    return out;
}

static std::string py_strip(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace((unsigned char)s[a]))
        ++a;
    while (b > a && std::isspace((unsigned char)s[b - 1]))
        --b;
    return s.substr(a, b - a);
}

namespace {

struct LitParser {
    const std::string &t;
    size_t i = 0;
    explicit LitParser(const std::string &text) : t(text) {}
    [[noreturn]] void fail(const std::string &why) const {
        throw MetadataSyntaxError("malformed metadata value (" + why + "): " + t.substr(0, 200));
    }
    void ws() {
        while (i < t.size() && std::isspace((unsigned char)t[i]))
            ++i;
    }
    Value value() {
        ws();
        if (i >= t.size())
            fail("empty");
        char c = t[i];
        if (c == '"' || c == '\'')
            return str();
        if (c == '[')
            return list();
        if (c == '-' || c == '+' || std::isdigit((unsigned char)c))
            return integer();
        fail("unsupported literal");
    }
    Value str() {
        char q = t[i++];
        Value v;
        v.kind = Value::Kind::Str;
        while (true) {
            if (i >= t.size())
                fail("unterminated string");
            char c = t[i++];
            if (c == q)
                break;
            if (c != '\\') {
                v.s += c;
                continue;
            }
            if (i >= t.size())
                fail("unterminated escape");
            char e = t[i++];
            switch (e) {
            case '\\': v.s += '\\'; break;
            case '"': v.s += '"'; break;
            case '\'': v.s += '\''; break;
            case 'n': v.s += '\n'; break;
            case 't': v.s += '\t'; break;
            case 'r': v.s += '\r'; break;
            case 'a': v.s += '\a'; break;
            case 'b': v.s += '\b'; break;
            case 'f': v.s += '\f'; break;
            case 'v': v.s += '\v'; break;
            case '\n': break;
            case 'x': {
                if (i + 2 > t.size() || !std::isxdigit((unsigned char)t[i]) || !std::isxdigit((unsigned char)t[i + 1]))
                    fail("bad \\x escape");
                v.s += char(std::stoi(t.substr(i, 2), nullptr, 16));
                i += 2;
                break;
            }
            default:
                if (e >= '0' && e <= '7') {
                    int val = e - '0', k = 1;
                    while (k < 3 && i < t.size() && t[i] >= '0' && t[i] <= '7') {
                        val = val * 8 + (t[i++] - '0');
                        ++k;
                    }
                    v.s += char(val & 0xFF);
                } else { /* Python keeps an unknown escape verbatim */
                    v.s += '\\';
                    v.s += e;
                }
            }
        }
        return v;
    }
    Value integer() {
        size_t st = i;
        if (t[i] == '-' || t[i] == '+')
            ++i;
        size_t d = i;
        while (i < t.size() && (std::isdigit((unsigned char)t[i]) || t[i] == '_'))
            ++i;
        if (i == d)
            fail("sign without digits");
        std::string digits;
        for (size_t k = d; k < i; ++k)
            if (t[k] != '_')
                digits += t[k];
        Value v;
        v.kind = Value::Kind::Int;
        try {
            v.i = std::stoll(digits);
        } catch (...) {
            fail("integer out of range");
        }
        if (t[st] == '-')
            v.i = -v.i;
        return v;
    }
    Value list() {
        ++i; /* '[' */
        Value v;
        v.kind = Value::Kind::List;
        ws();
        if (i < t.size() && t[i] == ']') {
            ++i;
            return v;
        }
        while (true) {
            v.list.push_back(value());
            ws();
            if (i >= t.size())
                fail("unterminated list");
            if (t[i] == ',') {
                ++i;
                ws();
                if (i < t.size() && t[i] == ']') {
                    ++i;
                    return v;
                }
                continue;
            }
            if (t[i] == ']') {
                ++i;
                return v;
            }
            fail("expected ',' or ']'");
        }
    }
};

} // namespace

Value literal_eval(const std::string &text) {
    LitParser p(text);
    Value v = p.value();
    p.ws();
    if (p.i != text.size())
        p.fail("trailing characters");
    return v;
}

Value parse_metadata(const std::string &string) {
    Value root;
    std::vector<Value *> stack{&root};
    std::string s = strip_comments(string);
    std::vector<std::string> lines;
    {
        size_t a = 0;
        while (true) {
            size_t b = s.find('\n', a);
            lines.push_back(s.substr(a, b == std::string::npos ? std::string::npos : b - a));
            if (b == std::string::npos)
                break;
            a = b + 1;
        }
    }
    for (size_t li = 0; li < lines.size(); ++li) {
        std::string line = py_strip(lines[li]);
        if (line.empty() || line[0] == '#')
            continue;
        if (line.back() == '{') {
            std::string name = py_strip(line.substr(0, line.size() - 1));
            Value child; /* Dict */
            Value &ref = stack.back()->set(name, std::move(child));
            stack.push_back(&ref);
            continue;
        }
        if (line.back() == '}') {
            if (stack.size() == 1)
                throw MetadataSyntaxError("unbalanced '}' in metadata text (KeyError in parse_metadata)");
            stack.pop_back();
            continue;
        }
        /* _parse_key_value */
        size_t eq = line.find('=');
        if (eq == std::string::npos)
            throw MetadataSyntaxError("metadata line without '=': " + line.substr(0, 200));
        std::string key = py_strip(line.substr(0, eq));
        std::string value = py_strip(line.substr(eq + 1));
        if (value.empty())
            throw MetadataSyntaxError("empty value for key " + key + " (IndexError in _parse_key_value)");
        if (value[0] == '[' && value.back() != ']') {
            std::string joined = value;
            while (++li < lines.size()) {
                const std::string &raw = lines[li];
                joined += raw;
                if (raw.empty())
                    throw MetadataSyntaxError("empty line inside list value of " + key +
                                              " (IndexError in _parse_key_value)");
                if (raw.back() == ']')
                    break;
            }
            value = joined;
        }
        stack.back()->set(key, literal_eval(value));
    }
    Value raw;
    raw.kind = Value::Kind::Str;
    raw.s = string;
    root.set("_raw", raw);
    return root;
}

/* ------------------------------------------------------------------ device (physical.py) */

namespace {

std::vector<DiskLocn> read_disk_locns(Source &fh, uint64_t &off) {
    /* c_lvm.disk_locn[None](fh): entries until an all-zero one (consumed) */
    std::vector<DiskLocn> v;
    while (true) {
        auto b = s3::strict_read(fh, off, 16);
        off += 16;
        DiskLocn d{s3::le64(b.data()), s3::le64(b.data() + 8)};
        if (!d.offset && !d.size)
            break;
        v.push_back(d);
    }
    return v;
}

std::vector<RawLocn> read_raw_locns(Source &fh, uint64_t off) {
    std::vector<RawLocn> v;
    while (true) {
        auto b = s3::strict_read(fh, off, 24);
        off += 24;
        RawLocn r{s3::le64(b.data()), s3::le64(b.data() + 8), s3::le32(b.data() + 16), s3::le32(b.data() + 20)};
        if (!r.offset && !r.size && !r.checksum && !r.flags)
            break;
        v.push_back(r);
    }
    return v;
}

} // namespace

std::shared_ptr<Device> read_device(SourcePtr src, const std::string &name) {
    auto d = std::make_shared<Device>();
    d->src = src;
    d->name = name;
    Source &fh = *src;
    bool found = false;
    for (int i = 0; i < LABEL_SCAN_SECTORS; ++i) {
        auto b = s3::strict_read(fh, uint64_t(i) * SECTOR_SIZE, 32);
        if (std::memcmp(b.data(), "LABELONE", 8) == 0) {
            d->label_offset = uint64_t(i) * SECTOR_SIZE;
            d->label_sector = s3::le64(b.data() + 8);
            d->label_header_offset = s3::le32(b.data() + 20);
            d->label_type.assign((const char *)b.data() + 24, 8);
            found = true;
            break;
        }
    }
    if (!found)
        throw Lvm2Error("Can't find physical volume label header");
    uint64_t off = d->label_offset + d->label_header_offset;
    auto h = s3::strict_read(fh, off, 40);
    off += 40;
    d->id.assign((const char *)h.data(), 32);
    d->size = s3::le64(h.data() + 32);
    d->data_areas = read_disk_locns(fh, off);
    if (d->data_areas.size() != 1)
        throw std::runtime_error("There should be 1 data area descriptor, found " + std::to_string(d->data_areas.size()));
    d->metadata_area_descriptors = read_disk_locns(fh, off);
    for (auto &desc : d->metadata_area_descriptors) {
        MetadataArea a;
        try {
            auto m = s3::strict_read(fh, desc.offset, 40);
            a.checksum = s3::le32(m.data());
            a.magic.assign((const char *)m.data() + 4, 16);
            a.version = s3::le32(m.data() + 20);
            a.start = s3::le64(m.data() + 24);
            a.size = s3::le64(m.data() + 32);
            a.raw_locns = read_raw_locns(fh, desc.offset + 40);
        } catch (const s3::MetadataReadError &e) {
            /* metadata-area scan (physical.py): an UNREADABLE mda header (a gap, not a short read) is replaced by
             * the area's verified newest VG text; none: the header's own error, as before */
            if (std::string(e.what()).find(": short read (") != std::string::npos)
                throw;
            MdaScan sc = scan_metadata_area(fh, desc.offset, desc.size, d->id);
            if (!sc.found)
                throw;
            if (!d->mda_scan.found) {
                d->mda_scan = sc;
                d->mda_scan_error = e.what();
            }
            a = MetadataArea{};
            a.scanned = true;
            a.scan = sc;
        }
        d->metadata_areas.push_back(a);
    }
    return d;
}

namespace {
constexpr uint64_t MDA_HEADER_SIZE = 512;
constexpr uint64_t SCAN_CHUNK = 64 * 1024;

bool vg_name_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '_' ||
           c == '.' || c == '-';
}
/* re.match(rb"[A-Za-z0-9+_.-]+ \{\n", data, off) */
bool vg_text_start(const std::vector<uint8_t> &d, uint64_t off) {
    uint64_t i = off;
    while (i < d.size() && vg_name_char(char(d[i])))
        ++i;
    return i > off && i + 2 < d.size() && d[i] == ' ' && d[i + 1] == '{' && d[i + 2] == '\n';
}
/* re.search(rb"\nseqno = (\d+)\n", s): the digits of the first match, or "" */
std::string seqno_digits(const std::string &s) {
    const std::string key = "\nseqno = ";
    for (size_t p = s.find(key); p != std::string::npos; p = s.find(key, p + 1)) {
        size_t q = p + key.size(), r = q;
        while (r < s.size() && s[r] >= '0' && s[r] <= '9')
            ++r;
        if (r > q && r < s.size() && s[r] == '\n')
            return s.substr(q, r - q);
    }
    return "";
}
} // namespace

MdaScan scan_metadata_area(Source &fh, uint64_t mda_offset, uint64_t mda_size, const std::string &pv_id) {
    MdaScan out;
    const uint64_t end = mda_size - mda_size % SECTOR_SIZE;
    if (end <= MDA_HEADER_SIZE)
        return out;
    std::vector<uint8_t> data(end, 0);
    std::vector<bool> bad(end / SECTOR_SIZE, false);
    for (uint64_t pos = 0; pos < end; pos += SCAN_CHUNK) {
        const uint64_t n = std::min(SCAN_CHUNK, end - pos);
        PartialRead pr = fh.read_partial(mda_offset + pos, size_t(n));
        if (pr.data.size() != n) {
            for (uint64_t k = pos / SECTOR_SIZE; k < (pos + n) / SECTOR_SIZE; ++k)
                bad[k] = true;
            continue;
        }
        std::copy(pr.data.begin(), pr.data.end(), data.begin() + pos);
        for (auto &g : pr.failures) {
            const uint64_t a = std::max(g.off, mda_offset + pos), e = std::min(g.off + g.len, mda_offset + pos + n);
            for (uint64_t x = a - mda_offset; a < e && x < e - mda_offset; x = (x / SECTOR_SIZE + 1) * SECTOR_SIZE)
                bad[x / SECTOR_SIZE] = true;
        }
    }
    for (bool b : bad)
        out.unreadable_sectors += b ? 1 : 0;
    const uint64_t ring = end - MDA_HEADER_SIZE;
    /* the text at `start` without its NUL (false when an unreadable sector cuts it) and its size with the NUL */
    auto text_at = [&](uint64_t start, std::string &text, uint64_t &size) -> bool {
        text.clear();
        uint64_t off = start;
        for (uint64_t k = 0; k < ring / SECTOR_SIZE + 1; ++k) {
            if (bad[off / SECTOR_SIZE])
                return false;
            const uint64_t sector_end = off - off % SECTOR_SIZE + SECTOR_SIZE;
            for (uint64_t x = off; x < sector_end; ++x) {
                if (data[x] == 0) {
                    size = text.size() + 1;
                    return true;
                }
                text.push_back(char(data[x]));
            }
            off = sector_end < end ? sector_end : MDA_HEADER_SIZE;
        }
        return false;
    };
    struct Acc {
        int64_t seqno;
        uint64_t off, size;
        std::string text;
    };
    std::vector<Acc> accepted;
    bool cut_newer_unknown = false;
    std::vector<int64_t> cut_seqnos;
    const std::string want = [&] {
        std::string w;
        for (char c : pv_id)
            if (c != '-')
                w += c;
        return w;
    }();
    for (uint64_t off = MDA_HEADER_SIZE; off < end; off += SECTOR_SIZE) {
        if (bad[off / SECTOR_SIZE] || !vg_text_start(data, off))
            continue;
        ++out.candidates;
        std::string text;
        uint64_t size = 0;
        if (!text_at(off, text, size)) {
            /* a cut text whose seqno cannot be read could be the newest: it refuses the scan */
            const std::string first((const char *)data.data() + off, SECTOR_SIZE);
            const std::string dg = seqno_digits(first);
            if (dg.empty())
                cut_newer_unknown = true;
            else
                cut_seqnos.push_back(std::stoll(dg));
            continue;
        }
        const std::string dg = seqno_digits(text);
        if (dg.empty())
            continue;
        Value md;
        try {
            md = parse_metadata(text);
        } catch (const std::exception &) { /* a text that does not parse is not a candidate */
            continue;
        }
        std::vector<const Value *> vgs;
        for (auto &kv : md.dict)
            if (kv.second.is_dict())
                vgs.push_back(&kv.second);
        if (vgs.size() != 1)
            continue;
        const Value *sq = vgs[0]->get("seqno");
        if (!sq || sq->kind != Value::Kind::Int || std::to_string(sq->i) != dg)
            continue;
        bool names_pv = false;
        if (const Value *pvs = vgs[0]->get("physical_volumes"); pvs && pvs->is_dict())
            for (auto &kv : pvs->dict) {
                if (!kv.second.is_dict())
                    continue;
                const Value *id = kv.second.get("id");
                std::string w;
                if (id && id->kind == Value::Kind::Str)
                    for (char c : id->s)
                        if (c != '-')
                            w += c;
                if (w == want)
                    names_pv = true;
            }
        if (!names_pv)
            continue;
        accepted.push_back({std::stoll(dg), off, size, text});
    }
    if (accepted.empty())
        return out;
    int64_t seqno = accepted[0].seqno;
    for (auto &a : accepted)
        seqno = std::max(seqno, a.seqno);
    const Acc *best = nullptr;
    int copies = 0;
    for (auto &a : accepted)
        if (a.seqno == seqno) {
            if (best && a.text != best->text)
                return out;
            if (!best)
                best = &a;
            ++copies;
        }
    if (cut_newer_unknown)
        return out;
    for (int64_t c : cut_seqnos)
        if (c > seqno)
            return out;
    /* where the next text would start: the 512-byte boundary after this one, in the ring */
    uint64_t nxt = best->off + best->size;
    while (nxt >= end)
        nxt = nxt - end + MDA_HEADER_SIZE;
    nxt += (SECTOR_SIZE - nxt % SECTOR_SIZE) % SECTOR_SIZE;
    if (nxt >= end)
        nxt = MDA_HEADER_SIZE;
    if (bad[nxt / SECTOR_SIZE])
        return out;
    out.found = true;
    out.text = best->text;
    out.seqno = seqno;
    out.offset = best->off;
    out.size = best->size;
    out.copies = copies;
    return out;
}

std::string Device::read_metadata_text() const {
    /* metadata: the first metadata area's raw_locn[0], size - 1 bytes (the trailing NUL) */
    if (metadata_areas.empty())
        throw Lvm2Error("physical volume " + name + " has no metadata area (Dissect: metadata is None)");
    const MetadataArea &a = metadata_areas.front();
    if (a.scanned) /* metadata-area scan: the header did not read; the scan's verified text */
        return a.scan.text;
    if (a.raw_locns.empty())
        throw MetadataSyntaxError("metadata area of " + name + " has no raw location (IndexError: list index out of range)");
    const RawLocn &r = a.raw_locns.front();
    if (r.size == 0)
        throw MetadataSyntaxError("raw location of " + name + " has size 0");
    auto b = s3::strict_read(*src, a.start + r.offset, size_t(r.size - 1));
    return std::string((const char *)b.data(), b.size());
}

/* ------------------------------------------------------------------ VG/PV/LV/segments (metadata.py) */

namespace {

[[noreturn]] void missing_key(const std::string &what, const std::string &key) {
    throw MetadataSyntaxError("metadata " + what + " lacks required field '" + key + "' (KeyError)");
}
const Value &req(const Value &d, const std::string &what, const std::string &key) {
    const Value *v = d.get(key);
    if (!v)
        missing_key(what, key);
    return *v;
}
int64_t req_int(const Value &d, const std::string &what, const std::string &key) {
    const Value &v = req(d, what, key);
    if (v.kind != Value::Kind::Int)
        throw MetadataSyntaxError("metadata " + what + " field '" + key + "' is not an integer");
    return v.i;
}
std::string req_str(const Value &d, const std::string &what, const std::string &key) {
    const Value &v = req(d, what, key);
    if (v.kind != Value::Kind::Str)
        throw MetadataSyntaxError("metadata " + what + " field '" + key + "' is not a string");
    return v.s;
}
bool opt_int(const Value &d, const std::string &key, int64_t &out) {
    const Value *v = d.get(key);
    if (!v || v->kind != Value::Kind::Int)
        return false;
    out = v->i;
    return true;
}
std::vector<std::string> str_list(const Value *v) {
    std::vector<std::string> out;
    if (v && v->kind == Value::Kind::List)
        for (auto &e : v->list)
            if (e.kind == Value::Kind::Str)
                out.push_back(e.s);
    return out;
}
std::vector<std::pair<std::string, int64_t>> pairs(const Value &v, const std::string &what) {
    /* [tuple(x[i:i+2]) for i in range(0, len(x), 2)] of a ["name", int, ...] list */
    std::vector<std::pair<std::string, int64_t>> out;
    if (v.kind != Value::Kind::List)
        throw MetadataSyntaxError("metadata " + what + " is not a list");
    for (size_t i = 0; i + 1 < v.list.size(); i += 2) {
        if (v.list[i].kind != Value::Kind::Str || v.list[i + 1].kind != Value::Kind::Int)
            throw MetadataSyntaxError("metadata " + what + " is not a (name, extent) list");
        out.emplace_back(v.list[i].s, v.list[i + 1].i);
    }
    return out;
}

const char *const RAID_TYPES[] = {"raid", "raid0", "raid0_meta", "raid1", "raid10", "raid10_near", "raid4",
                                  "raid5", "raid5_n", "raid5_la", "raid5_ls", "raid5_ra", "raid5_rs", "raid6",
                                  "raid6_nc", "raid6_nr", "raid6_zr", "raid6_la_6", "raid6_ls_6", "raid6_ra_6",
                                  "raid6_rs_6", "raid6_n_6"};

Segment parse_segment(const std::string &name, const Value &obj, const std::string &lvname) {
    std::string what = "segment " + lvname + "/" + name;
    Segment s;
    s.name = name;
    s.start_extent = req_int(obj, what, "start_extent");
    s.extent_count = req_int(obj, what, "extent_count");
    std::string type = req_str(obj, what, "type");
    size_t plus = type.find('+');
    s.type = type.substr(0, plus);
    while (plus != std::string::npos) {
        size_t nx = type.find('+', plus + 1);
        s.flags.push_back(type.substr(plus + 1, nx == std::string::npos ? std::string::npos : nx - plus - 1));
        plus = nx;
    }
    if (s.is_striped()) { /* StripedSegment: stripe_count, stripes required; stripe_size optional */
        s.stripe_count = req_int(obj, what, "stripe_count");
        s.stripes = pairs(req(obj, what, "stripes"), what + " stripes");
        s.has_stripe_size = opt_int(obj, "stripe_size", s.stripe_size);
    } else if (s.is_raid()) { /* RAIDSegment */
        s.device_count = req_int(obj, what, "device_count");
        s.region_size = req_int(obj, what, "region_size");
        s.has_stripe_size = opt_int(obj, "stripe_size", s.stripe_size);
        /* Dissect requires stripe_size on every raid segment; raid1 segments need not carry one
         * (difference 3), so only the striped raid levels require it here. */
        if (!s.has_stripe_size && s.type != "raid1")
            missing_key(what, "stripe_size");
        s.has_data_copies = opt_int(obj, "data_copies", s.data_copies);
        s.has_data_offset = opt_int(obj, "data_offset", s.data_offset);
        s.raids = str_list(obj.get("raids"));
        if (s.raids.empty())
            s.raids = str_list(obj.get("raid0_lvs"));
    } else if (s.type == "mirror") {
        req_int(obj, what, "mirror_count");
        if (const Value *m = obj.get("mirrors"))
            s.mirrors = pairs(*m, what + " mirrors");
    }
    return s;
}

} // namespace

bool Segment::is_raid() const {
    for (const char *t : RAID_TYPES)
        if (type == t)
            return true;
    return false;
}

bool LogicalVolume::visible() const {
    for (auto &s : status)
        if (s == "VISIBLE")
            return true;
    return false;
}

const PhysicalVolume *VolumeGroup::pv(const std::string &n) const {
    for (auto &p : pvs)
        if (p.name == n)
            return &p;
    return nullptr;
}

const LogicalVolume *VolumeGroup::lv(const std::string &n) const {
    for (auto &l : lvs)
        if (l.name == n)
            return &l;
    return nullptr;
}

/* the volume group of l.metadata; PVs attach to the LAST of `attachable` with their id */
static void build_vg(Lvm2 &l, const std::vector<std::shared_ptr<Device>> &attachable);

Lvm2 open_lvm2(const std::vector<SourcePtr> &sources, const std::vector<std::string> &names) {
    if (sources.empty())
        throw std::runtime_error("At least one file-like object is required");
    Lvm2 l;
    for (size_t i = 0; i < sources.size(); ++i)
        l.devices.push_back(read_device(sources[i], i < names.size() ? names[i] : sources[i]->describe()));
    /* self.metadata = devices[0].metadata */
    l.metadata = parse_metadata(l.devices.front()->read_metadata_text());
    build_vg(l, l.devices);
    return l;
}

Lvm2 open_lvm2_selected(const std::vector<SourcePtr> &sources, const std::vector<std::string> &names,
                        const Request &req, mix::Info &info) {
    if (sources.empty())
        throw std::runtime_error("At least one file-like object is required");
    Lvm2 l;
    /* LVM2(..., tolerate_unlabeled=True), as the evaluation harness calls it: an input without an LVM
     * label (LVM2Error, or a short read: EOFError) is unlabeled (nullptr keeps l.devices aligned
     * with the inputs); a gap in the label or mda header (OSError) likewise, excluded
     * member_metadata_unreadable */
    bool any = false;
    std::exception_ptr first_error;
    int first_error_input = -1;
    for (size_t i = 0; i < sources.size(); ++i) {
        try {
            l.devices.push_back(read_device(sources[i], i < names.size() ? names[i] : sources[i]->describe()));
            any = true;
        } catch (const Lvm2Error &) {
            l.devices.push_back(nullptr);
            if (!first_error) {
                first_error = std::current_exception();
                first_error_input = int(i);
            }
        } catch (const s3::MetadataReadError &e) {
            /* a gap in the label / pv_header / mda header (Dissect's OSError) makes the
             * input an ABSENT PV, excluded member_metadata_unreadable (before: an error) */
            if (std::string(e.what()).find(": short read (") == std::string::npos)
                info.metadata_unreadable.insert(int(i));
            l.devices.push_back(nullptr);
            if (!first_error) {
                first_error = std::current_exception();
                first_error_input = int(i);
            }
        }
        if (!l.devices.back())
            info.member(int(i));
    }
    if (!any) /* no LVM label at all: the first input's own error */
        std::rethrow_exception(first_error);
    /* each PV's own VG (id, seqno, metadata) -- never inherited from another input */
    struct Own {
        std::string vg_id;
        int64_t seqno;
        Value metadata;
        std::string raw; /* the text (metadata["_raw"]) */
    };
    std::map<int, Own> own;
    for (size_t i = 0; i < l.devices.size(); ++i) {
        if (!l.devices[i])
            continue; /* no label: unlabeled */
        Value md;
        std::string raw;
        bool ok = true;
        try {
            raw = l.devices[i]->read_metadata_text();
            md = parse_metadata(raw);
        } catch (const std::exception &) { /* unparseable metadata makes the input unlabeled */
            ok = false;
        }
        std::vector<const std::pair<std::string, Value> *> vgs;
        if (ok)
            for (auto &kv : md.dict)
                if (kv.second.is_dict())
                    vgs.push_back(&kv);
        if (vgs.size() > 1) {
            std::vector<std::string> n;
            for (auto *kv : vgs)
                n.push_back(kv->first);
            throw Lvm2Error("Found multiple volume groups, expected only one: " + s3::py_list(n));
        }
        mix::Member &m = info.member(int(i));
        m.member_id = l.devices[i]->id;
        if (vgs.size() == 1) {
            const Value *id = vgs[0]->second.get("id");
            if (id && id->kind == Value::Kind::Str) {
                const Value *sq = vgs[0]->second.get("seqno");
                const int64_t seqno = sq && sq->kind == Value::Kind::Int ? sq->i : 0;
                own[int(i)] = Own{id->s, seqno, md, raw};
                m.configuration_id = "lvm:" + id->s;
                m.generation = uint64_t(seqno);
            }
        }
    }
    /* metadata-area scan (lvm2.py _check_scanned_texts): a scanned PV's text is used only where it equals the newest
     * text a header-read PV of its VG holds (none: every other scanned PV's of that VG); else the PV is dropped
     * member_metadata_unreadable, as before the scan. Decided for every scanned PV first, then applied. */
    {
        std::map<std::string, std::vector<int>> by_vg;
        for (const auto &kv : own)
            by_vg[kv.second.vg_id].push_back(kv.first);
        struct Decision {
            int i;
            bool agree;
            std::string why;
        };
        std::vector<Decision> decisions;
        std::map<int, std::string> scan_errors;
        for (size_t i = 0; i < l.devices.size(); ++i) {
            const auto &dev = l.devices[i];
            if (!dev || !dev->mda_scan.found)
                continue;
            scan_errors[int(i)] = dev->mda_scan_error;
            bool agree = false;
            std::string why;
            auto it = own.find(int(i));
            if (it == own.end()) {
                why = "the scanned text names no volume group";
            } else {
                const auto &peers = by_vg[it->second.vg_id];
                std::vector<int> read;
                for (int j : peers)
                    if (!l.devices[size_t(j)]->mda_scan.found)
                        read.push_back(j);
                if (!read.empty()) {
                    int ref = read.front(); /* max (seqno, -input) */
                    for (int j : read)
                        if (own[j].seqno > own[ref].seqno)
                            ref = j;
                    agree = own[ref].raw == it->second.raw;
                    why = agree ? "agrees with input " + std::to_string(ref) + " (header read)"
                                : "differs from the text input " + std::to_string(ref) +
                                      " reads through its header (seqno " + std::to_string(own[ref].seqno) + ")";
                } else {
                    size_t others = 0;
                    agree = true;
                    for (int j : peers)
                        if (j != int(i)) {
                            ++others;
                            agree = agree && own[j].raw == it->second.raw;
                        }
                    why = agree ? "agrees with every other scanned PV of the VG (" + std::to_string(others) + ")"
                                : "differs from another scanned PV of the VG";
                }
            }
            decisions.push_back({int(i), agree, why});
        }
        for (const auto &d : decisions) {
            const auto &dev = l.devices[size_t(d.i)];
            if (d.agree) {
                Json j = Json::object(); /* the harness's probe keys, sorted */
                j["check"] = d.why;
                j["copies"] = dev->mda_scan.copies;
                j["offset"] = dev->mda_scan.offset;
                j["seqno"] = dev->mda_scan.seqno;
                j["size"] = dev->mda_scan.size;
                l.scanned.emplace_back(d.i, j);
                continue;
            }
            own.erase(d.i);
            info.metadata_unreadable.insert(d.i);
            mix::Member &m = info.member(d.i);
            m.configuration_id.reset();
            m.member_id.reset();
            m.generation.reset();
            m.slot.reset();
            l.devices[size_t(d.i)] = nullptr;
        }
        bool left = false;
        for (const auto &dev : l.devices)
            left = left || dev != nullptr;
        if (!left) { /* every input dropped: the first input's own error, exactly as without the scan */
            if (first_error && (scan_errors.empty() || first_error_input < scan_errors.begin()->first))
                std::rethrow_exception(first_error);
            throw s3::MetadataReadError(scan_errors.begin()->second);
        }
    }
    const auto ids = info.configuration_ids();
    const auto want = mix::requested_configuration(req);
    std::string list;
    for (size_t k = 0; k < ids.size(); k++)
        list += (k ? ", " : "") + ids[k];
    std::string chosen;
    if (!want) {
        if (ids.size() != 1)
            mix::refuse(info, ids.empty() ? "no_configuration(no input carries parseable volume group metadata)"
                                          : "multiple_configurations(n=" + std::to_string(ids.size()) + ": " + list + ")");
        chosen = ids[0];
        info.selected_by = "only_one";
    } else {
        if (std::find(ids.begin(), ids.end(), *want) == ids.end())
            mix::refuse(info, "configuration_not_found(" + *want + "; present: " + list + ")");
        chosen = *want;
        info.selected_by = "caller";
    }
    info.selected = chosen;
    std::map<int, std::string> excluded;
    for (size_t i = 0; i < l.devices.size(); ++i) {
        const mix::Member &m = info.member(int(i));
        if (!m.configuration_id)
            excluded[int(i)] = info.unlabeled_reason(int(i));
        else if (*m.configuration_id != chosen)
            excluded[int(i)] = "other_configuration(" + *m.configuration_id + ")";
    }
    std::vector<int> members;
    for (const auto &kv : own)
        if ("lvm:" + kv.second.vg_id == chosen)
            members.push_back(kv.first);
    int anchor = members.front();
    for (int i : members)
        if (own[i].seqno > own[anchor].seqno)
            anchor = i;
    const std::string anchor_vg_id = own[anchor].vg_id;
    l.metadata = own[anchor].metadata;

    /* the anchor's volume group, with no PV attached yet */
    build_vg(l, {});
    std::map<std::string, int64_t> slot_of_pv;
    for (size_t s = 0; s < l.vg.pvs.size(); ++s) {
        std::string want_id;
        for (char c : l.vg.pvs[s].id)
            if (c != '-')
                want_id += c;
        slot_of_pv.emplace(want_id, int64_t(s));
    }
    std::map<std::string, int> claimed;
    std::vector<std::tuple<int64_t, int, int>> conflicts;
    std::vector<std::shared_ptr<Device>> attach;
    for (int i : members) {
        const auto &dev = l.devices[size_t(i)];
        if (own[i].vg_id != anchor_vg_id) { /* cannot happen after grouping by VG id; the stated check */
            excluded[i] = "foreign_member(input " + std::to_string(i) + ": vg_id " + own[i].vg_id + " != anchor " +
                          anchor_vg_id + ")";
            continue;
        }
        auto it = slot_of_pv.find(dev->id);
        if (it == slot_of_pv.end()) {
            excluded[i] = "foreign_member(input " + std::to_string(i) + ": pv_uuid " + dev->id + " not in anchor vg " +
                          anchor_vg_id + ")";
            continue;
        }
        info.member(i).slot = it->second;
        auto c = claimed.find(dev->id);
        if (c != claimed.end()) {
            conflicts.emplace_back(it->second, c->second, i);
            continue;
        }
        claimed[dev->id] = i;
        attach.push_back(dev);
    }
    for (const auto &e : excluded)
        info.exclude(e.first, e.second);
    if (!conflicts.empty()) {
        const auto m = *std::min_element(conflicts.begin(), conflicts.end());
        mix::refuse(info, "slot_claimed_twice(slot " + std::to_string(std::get<0>(m)) + ": inputs " +
                              std::to_string(std::get<1>(m)) + ", " + std::to_string(std::get<2>(m)) + ")");
    }
    /* volume_group.attach(devices): devices.get(pv.id.replace("-", "")) */
    for (auto &pv : l.vg.pvs) {
        std::string w;
        for (char ch : pv.id)
            if (ch != '-')
                w += ch;
        for (auto &d : attach)
            if (d->id == w)
                pv.dev = d;
    }
    return l;
}

static void build_vg(Lvm2 &l, const std::vector<std::shared_ptr<Device>> &attachable) {
    l.contents = req_str(l.metadata, "root", "contents");
    l.version = req_int(l.metadata, "root", "version");
    if (const Value *d = l.metadata.get("description"); d && d->kind == Value::Kind::Str)
        l.description = d->s;
    std::vector<const std::pair<std::string, Value> *> vgs;
    for (auto &kv : l.metadata.dict)
        if (kv.second.is_dict())
            vgs.push_back(&kv);
    if (vgs.size() != 1) {
        std::vector<std::string> n;
        for (auto *kv : vgs)
            n.push_back(kv->first);
        throw Lvm2Error("Found multiple volume groups, expected only one: " + s3::py_list(n));
    }
    const std::string &vgname = vgs[0]->first;
    const Value &vgv = vgs[0]->second;
    std::string what = "volume group " + vgname;
    VolumeGroup &vg = l.vg;
    vg.name = vgname;
    vg.id = req_str(vgv, what, "id");
    vg.seqno = req_int(vgv, what, "seqno");
    req(vgv, what, "status");
    req(vgv, what, "flags");
    vg.extent_size = req_int(vgv, what, "extent_size");
    req(vgv, what, "max_lv");
    req(vgv, what, "max_pv");
    const Value *pvsv_p = &req(vgv, what, "physical_volumes");
    const Value *lvsv_p = &req(vgv, what, "logical_volumes");
    const Value &pvsv = *pvsv_p, &lvsv = *lvsv_p;
    for (auto &kv : pvsv.dict) {
        if (!kv.second.is_dict())
            continue;
        std::string pw = "physical volume " + kv.first;
        PhysicalVolume pv;
        pv.name = kv.first;
        pv.id = req_str(kv.second, pw, "id");
        req(kv.second, pw, "status");
        pv.pe_start = req_int(kv.second, pw, "pe_start");
        pv.pe_count = req_int(kv.second, pw, "pe_count");
        pv.has_dev_size = opt_int(kv.second, "dev_size", pv.dev_size);
        if (const Value *dv = kv.second.get("device"); dv && dv->kind == Value::Kind::Str) {
            pv.device = dv->s;
            pv.has_device = true;
        } else {
            pv.device = "None";
        }
        /* attach(): devices.get(pv.id.replace("-", "")); the dict keeps the LAST device per id */
        std::string want;
        for (char c : pv.id)
            if (c != '-')
                want += c;
        for (auto &d : attachable)
            if (d->id == want)
                pv.dev = d;
        vg.pvs.push_back(pv);
    }
    for (auto &kv : lvsv.dict) {
        if (!kv.second.is_dict())
            continue;
        std::string lw = "logical volume " + kv.first;
        LogicalVolume lv;
        lv.name = kv.first;
        lv.id = req_str(kv.second, lw, "id");
        lv.status = str_list(&req(kv.second, lw, "status"));
        lv.flags = str_list(&req(kv.second, lw, "flags"));
        lv.segment_count = req_int(kv.second, lw, "segment_count");
        for (auto &sv : kv.second.dict)
            if (sv.second.is_dict())
                lv.segments.push_back(parse_segment(sv.first, sv.second, lv.name));
        vg.lvs.push_back(lv);
    }
}

/* ------------------------------------------------------------------ opening */

uint64_t pv_size(const VolumeGroup &vg, const PhysicalVolume &pv) {
    /* PhysicalVolume.size: dev_size * vg.extent_size when dev_size is set -- Dissect's formula
     * (dev_size is in sectors, so this overstates the size; it only ever widens the PV window,
     * which the reads below never reach), else (pe_start + pe_count * extent_size) * 512. */
    if (pv.has_dev_size && pv.dev_size)
        return uint64_t(pv.dev_size) * uint64_t(vg.extent_size);
    return (uint64_t(pv.pe_start) + uint64_t(pv.pe_count) * uint64_t(vg.extent_size)) * SECTOR_SIZE;
}

SourcePtr open_pv(const VolumeGroup &vg, const PhysicalVolume &pv) {
    if (!pv.dev)
        throw Lvm2Error("Physical volume not found: " + pv.name + " (id=" + pv.id + ", device=" + pv.device + ")");
    /* LVM2Device.open(): RunlistStream(fh, [(area.offset // 512, size // 512)], size, 512) over
     * the data area; widened to PhysicalVolume.size when that is larger. */
    const DiskLocn &area = pv.dev->data_areas.front();
    uint64_t base = area.offset / SECTOR_SIZE * SECTOR_SIZE;
    uint64_t size = std::max<uint64_t>(pv.dev->size, pv_size(vg, pv));
    return std::make_shared<s3::WindowSource>(pv.dev->src, base, size, pv.dev->name + "[pv " + pv.name + "]");
}

SourcePtr open_striped_segment(const VolumeGroup &vg, const Segment &seg) {
    uint64_t ext = vg.extent_bytes();
    auto pv_of = [&](const std::string &n) -> const PhysicalVolume & {
        const PhysicalVolume *p = vg.pv(n);
        if (!p)
            throw MetadataSyntaxError("segment " + seg.name + " names physical volume '" + n +
                                      "' that the volume group does not list (KeyError)");
        return *p;
    };
    if (seg.stripes.empty())
        throw MetadataSyntaxError("segment " + seg.name + " has no stripes");
    if (seg.stripe_count <= 1 || seg.stripes.size() == 1) {
        /* Dissect's StripedSegment.open(), exact for one stripe: [offset, offset + (stripe_size
         * or extent_count) * extent_size) -> the PV at extent_offset * extent_size. */
        std::vector<s3::MapSource::Piece> pieces;
        uint64_t offset = 0;
        for (auto &st : seg.stripes) {
            SourcePtr pv = open_pv(vg, pv_of(st.first));
            uint64_t len = uint64_t(seg.has_stripe_size && seg.stripe_size ? seg.stripe_size : seg.extent_count) * ext;
            pieces.push_back({offset, len, std::make_shared<s3::WindowSource>(pv, uint64_t(st.second) * ext, len)});
            offset += len;
        }
        if (pieces.size() == 1)
            return pieces.front().src;
        return std::make_shared<s3::MapSource>(pieces, "segment " + seg.name);
    }
    /* Difference 2: dm-stripe. Each stripe holds extent_count / stripe_count extents starting at
     * its extent offset; chunks of stripe_size sectors go round-robin -- RAID0 over equal areas. */
    if (seg.stripes.size() != size_t(seg.stripe_count) || seg.extent_count % seg.stripe_count)
        throw MetadataSyntaxError("striped segment " + seg.name + ": stripe_count " + std::to_string(seg.stripe_count) +
                                  " does not divide extent_count " + std::to_string(seg.extent_count) +
                                  " over its stripe list");
    if (!seg.has_stripe_size || seg.stripe_size <= 0)
        throw MetadataSyntaxError("striped segment " + seg.name + " with several stripes has no stripe_size");
    VirtualDisk vd;
    vd.name = seg.name;
    vd.level = Level::RAID0;
    vd.layout = 0;
    vd.stripe_size = uint64_t(seg.stripe_size) * SECTOR_SIZE;
    vd.num_disks = int(seg.stripe_count);
    vd.size = uint64_t(seg.extent_count) * ext;
    uint64_t area = uint64_t(seg.extent_count / seg.stripe_count) * ext;
    for (size_t i = 0; i < seg.stripes.size(); ++i) {
        DiskSlot slot;
        slot.offset = uint64_t(seg.stripes[i].second) * ext;
        slot.dev = open_pv(vg, pv_of(seg.stripes[i].first));
        slot.size = area;
        slot.name = seg.stripes[i].first;
        vd.disk_map[int(i)] = slot;
    }
    return open_stream(vd);
}

SourcePtr open_lv(const VolumeGroup &vg, const LogicalVolume &lv) {
    /* LogicalVolume.open(): each segment at start_extent * extent_size */
    uint64_t ext = vg.extent_bytes();
    std::vector<s3::MapSource::Piece> pieces;
    for (auto &seg : lv.segments) {
        if (!seg.is_striped())
            throw NotImplemented("LVM segment type '" + seg.type + "' of LV " + lv.name +
                                 " is not implemented (only linear/striped sub-LVs are opened)");
        pieces.push_back({uint64_t(seg.start_extent) * ext, uint64_t(seg.extent_count) * ext,
                          open_striped_segment(vg, seg)});
    }
    if (pieces.size() == 1 && pieces[0].off == 0)
        return std::make_shared<s3::WindowSource>(pieces[0].src, 0, pieces[0].size, "lv " + lv.name);
    return std::make_shared<s3::MapSource>(pieces, "lv " + lv.name);
}

namespace {

struct TypeMap {
    const char *type;
    Level level;
    int layout;
};
/* Dissect's _LVM_RAID_TYPE_MAP, except the four entries of difference 1 (dm-raid raid_types[]
 * of this host's kernel: raid4 = (5, PARITY_0), raid6_zr/nr/nc = (6, 8/9/10)). */
const TypeMap LVM_RAID_TYPE_MAP[] = {
    {"raid5", Level::RAID5, int(Layout::LEFT_SYMMETRIC)},
    {"raid5_ls", Level::RAID5, int(Layout::LEFT_SYMMETRIC)},
    {"raid4", Level::RAID5, int(Layout::PARITY_0)},       /* Dissect: (RAID4, PARITY_N) */
    {"raid5_la", Level::RAID5, int(Layout::LEFT_ASYMMETRIC)},
    {"raid5_ra", Level::RAID5, int(Layout::RIGHT_ASYMMETRIC)},
    {"raid5_rs", Level::RAID5, int(Layout::RIGHT_SYMMETRIC)},
    {"raid5_n", Level::RAID5, int(Layout::PARITY_N)},
    {"raid6_zr", Level::RAID6, int(Layout::ROTATING_ZERO_RESTART)}, /* Dissect: LEFT_SYMMETRIC_6 */
    {"raid6_nr", Level::RAID6, int(Layout::ROTATING_N_RESTART)},    /* Dissect: RIGHT_SYMMETRIC_6 */
    {"raid6_nc", Level::RAID6, int(Layout::ROTATING_N_CONTINUE)},   /* Dissect: LEFT_ASYMMETRIC_6 */
    {"raid6_la_6", Level::RAID6, int(Layout::LEFT_ASYMMETRIC_6)},
    {"raid6_ls_6", Level::RAID6, int(Layout::LEFT_SYMMETRIC_6)},
    {"raid6_ra_6", Level::RAID6, int(Layout::RIGHT_ASYMMETRIC_6)},
    {"raid6_rs_6", Level::RAID6, int(Layout::RIGHT_SYMMETRIC_6)},
    {"raid6_n_6", Level::RAID6, int(Layout::PARITY_N_6)},
    {"raid0", Level::RAID0, 0},
    {"raid0_meta", Level::RAID0, 0},
    {"raid1", Level::RAID1, 0},
};

} // namespace

RaidOpen raid_segment_vd(const VolumeGroup &vg, const LogicalVolume &lv, const Segment &seg) {
    if (seg.raids.empty())
        throw Lvm2Error("RAID segment '" + seg.name + "' has no 'raids' sub-LV list to resolve");
    const TypeMap *m = nullptr;
    for (auto &e : LVM_RAID_TYPE_MAP)
        if (seg.type == e.type)
            m = &e;
    if (!m)
        throw NotImplemented("LVM RAID type '" + seg.type + "' is not supported");
    RaidOpen ro;
    /* (rmeta_name, rimage_name) pairs. Difference 3: a list without any rmeta name (raid0) is
     * one image per entry. */
    bool has_meta = false;
    for (auto &n : seg.raids)
        if (n.find("_rmeta_") != std::string::npos)
            has_meta = true;
    if (has_meta) {
        for (size_t i = 0; i + 1 < seg.raids.size(); i += 2)
            ro.legs.emplace_back(seg.raids[i], seg.raids[i + 1]);
    } else {
        for (auto &n : seg.raids)
            ro.legs.emplace_back("", n);
    }
    uint64_t ext = vg.extent_bytes();
    VirtualDisk &vd = ro.vd;
    vd.name = seg.name;
    vd.uuid = lv.id;
    vd.size = uint64_t(seg.extent_count) * ext;
    vd.level = m->level;
    vd.layout = m->layout; /* Dissect: `layout if layout is not None else 0` */
    vd.stripe_size = uint64_t(seg.has_stripe_size ? seg.stripe_size : 0) * SECTOR_SIZE;
    vd.num_disks = int(seg.device_count);
    uint64_t data_off = seg.has_data_offset && seg.data_offset > 0 ? uint64_t(seg.data_offset) * SECTOR_SIZE : 0;
    for (size_t i = 0; i < ro.legs.size(); ++i) {
        const std::string &rimage = ro.legs[i].second;
        const LogicalVolume *leg_lv = vg.lv(rimage);
        if (!leg_lv)
            throw MetadataSyntaxError("RAID segment '" + seg.name + "' names leg '" + rimage +
                                      "' that the volume group does not list (KeyError)");
        SourcePtr leg;
        try {
            leg = open_lv(vg, *leg_lv);
        } catch (const Lvm2Error &e) {
            ro.missing_legs.emplace_back(int(i), e.what());
            continue;
        }
        DiskSlot slot;
        /* Difference 3: dm-raid's data_offset (Dissect: always 0) */
        slot.offset = data_off;
        slot.dev = leg;
        slot.size = leg->size() > data_off ? leg->size() - data_off : 0;
        slot.name = rimage;
        vd.disk_map[int(i)] = slot;
    }
    vd.extra["lvm_segment_type"] = seg.type;
    vd.extra["lvm_lv"] = lv.name;
    return ro;
}

} // namespace lvm

/* ------------------------------------------------------------------ entry points */

namespace {

struct TopLv {
    SourcePtr stream;
    Json layer = Json::object();
    bool is_raid = false;
    VirtualDisk vd;
    uint64_t view_size = 0;
};

TopLv open_top(const Request &req, Json &probe, mix::Info &info) {
    std::vector<std::string> maps = req.mapfiles;
    if (maps.empty())
        maps.assign(req.images.size(), "-");
    auto members = open_members(req.images, maps);
    std::vector<SourcePtr> srcs(members.begin(), members.end());
    lvm::Lvm2 l = lvm::open_lvm2_selected(srcs, req.images, req, info);
    if (!l.scanned.empty()) { /* metadata-area scan: the harness's probe line; none when no mda header was scanned */
        auto sc = l.scanned;
        std::sort(sc.begin(), sc.end(), [](const std::pair<int, Json> &a, const std::pair<int, Json> &b) {
            return std::to_string(a.first) < std::to_string(b.first);
        });
        Json all = Json::object();
        for (auto &kv : sc)
            all[std::to_string(kv.first)] = kv.second;
        probe.push_back("lvm: mda header unreadable, verified VG text scanned: " + all.dump());
    }
    const lvm::VolumeGroup &vg = l.vg;
    std::vector<const lvm::LogicalVolume *> visible;
    for (auto &lv : vg.lvs)
        if (lv.name.find("_rimage_") == std::string::npos && lv.name.find("_rmeta_") == std::string::npos)
            visible.push_back(&lv);
    std::vector<std::string> vn;
    for (auto *lv : visible)
        vn.push_back(lv->name);
    probe.push_back("lvm: vg=" + vg.name + " visible LVs=" + s3::py_list(vn));
    if (visible.size() != 1)
        throw std::runtime_error("lvm: expected exactly one visible LV, found " + std::to_string(visible.size()));
    const lvm::LogicalVolume &lv = *visible[0];
    if (lv.segments.size() != 1)
        throw std::runtime_error("lvm: LV " + lv.name + " has " + std::to_string(lv.segments.size()) +
                                 " segments; only single-segment LVs handled");
    const lvm::Segment &seg = lv.segments[0];
    TopLv t;
    if (seg.is_raid()) {
        lvm::RaidOpen ro = lvm::raid_segment_vd(vg, lv, seg);
        VirtualDisk vd = ro.vd;
        vd.past_limit = req.past_limit;
        try {
            t.stream = open_stream(vd);
        } catch (const NotImplemented &e) { /* RAIDSegment.open(): NotImplementedError -> RAIDError */
            throw std::runtime_error("RAID segment '" + seg.name + "' (type=" + s3::py_repr(seg.type) + "): " + e.what());
        }
        std::vector<int> ml;
        Json detail = Json::array();
        for (auto &m : ro.missing_legs) {
            ml.push_back(m.first);
            detail.push_back(m.second);
        }
        probe.push_back("lvm: segment type=" + seg.type + " legs=" + std::to_string(ro.legs.size()) +
                        " missing_legs=" + s3::py_list(ml));
        t.layer = s3::vd_state(ro.vd, "flat");
        t.layer["missing_legs_detail"] = detail;
        t.is_raid = true;
        t.vd = ro.vd;
        t.view_size = t.stream->size();
    } else if (seg.is_striped()) {
        /* Difference 4: a plain LV is served as its PV extents (the harness's Dissect volume reader refuses). */
        t.stream = lvm::open_lv(vg, lv);
        probe.push_back("lvm: segment type=" + seg.type + " legs=0 missing_legs=[] (not a RAID segment: the "
                        "LV's PV extents are mapped directly; the Dissect extension's volume reader refuses here)");
        VirtualDisk vd;
        vd.name = seg.name;
        vd.uuid = lv.id;
        vd.level = seg.stripe_count > 1 ? Level::RAID0 : Level::LINEAR;
        vd.layout = s3::LAYOUT_NONE;
        vd.stripe_size = uint64_t(seg.has_stripe_size ? seg.stripe_size : 0) * lvm::SECTOR_SIZE;
        vd.num_disks = int(std::max<int64_t>(1, seg.stripe_count));
        vd.size = t.stream->size();
        for (int i = 0; i < vd.num_disks; ++i)
            vd.disk_map[i] = DiskSlot{0, nullptr, 0, i < (int)seg.stripes.size() ? seg.stripes[i].first : ""};
        t.layer = s3::vd_state(vd, "flat");
        t.layer["missing_legs_detail"] = Json::array();
        t.vd = vd;
        t.view_size = t.stream->size();
    } else {
        throw NotImplemented(std::string("Segment") + " of type '" + seg.type + "' is not implemented yet");
    }
    return t;
}

} // namespace

/* ------------------------------------------------------------------ SHR (md -> LVM) */

namespace {

/* true when some member carries an LVM2 label (lvm::read_device opens it) */
bool any_lvm_label(const Request &req) {
    std::vector<std::string> maps = req.mapfiles;
    if (maps.empty())
        maps.assign(req.images.size(), "-");
    auto members = open_members(req.images, maps);
    for (size_t i = 0; i < members.size(); ++i) {
        try {
            lvm::read_device(members[i], req.images[i]);
            return true;
        } catch (...) {
        }
    }
    return false;
}

struct ShrLv {
    SourcePtr md;        /* the md RAID4/5/6 stream (raid456_array_size bytes) */
    SourcePtr lv;        /* the one visible LV, mapped through its PV inside the md array */
    uint64_t base = 0;   /* byte offset of the LV in the md array (PV data area + extent offset) */
    uint64_t lv_size = 0;
    std::string provenance;
    Json excluded;
    Json probe = Json::array();
};

/* _bsall_volume._open_shr: md RAID4/5/6 (one array) -> LVM2 over the md stream (PV view of
 * md_array_size bytes) -> exactly one visible LV of one linear segment at extent 0. */
ShrLv open_shr(const Request &req, mix::Info &info) {
    ShrLv t;
    t.md = md_raid456_file_stream(req, info, t.excluded);
    const uint64_t size = t.md->size();
    SourcePtr pv_view = std::make_shared<s3::WindowSource>(t.md, 0, size, "md array");
    lvm::Lvm2 l;
    try {
        l = lvm::open_lvm2({pv_view}, {"md array"});
    } catch (const std::exception &e) {
        throw Refusal("lvm_metadata", std::string("shr: no LVM2 physical volume inside the md array: ") + e.what());
    }
    const lvm::VolumeGroup &vg = l.vg;
    std::vector<const lvm::LogicalVolume *> visible;
    for (auto &lv : vg.lvs)
        if (lv.name.find("_rimage_") == std::string::npos && lv.name.find("_rmeta_") == std::string::npos)
            visible.push_back(&lv);
    std::vector<std::string> vn;
    for (auto *lv : visible)
        vn.push_back(lv->name);
    t.probe.push_back("shr: md RAID456 array of " + std::to_string(size) + " bytes -> lvm: vg=" + vg.name +
                      " visible LVs=" + s3::py_list(vn));
    if (visible.size() != 1)
        throw std::runtime_error("shr: expected one visible LV in the md array, found " + s3::py_list(vn));
    const lvm::LogicalVolume &lv = *visible[0];
    if (lv.segments.size() != 1 || !lv.segments[0].is_striped() || lv.segments[0].start_extent != 0 ||
        lv.segments[0].stripes.size() != 1)
        throw NotImplemented("shr: LV " + lv.name + " has " + std::to_string(lv.segments.size()) +
                             " segments; only one linear segment handled");
    const lvm::Segment &seg = lv.segments[0];
    const lvm::PhysicalVolume *pv = vg.pv(seg.stripes[0].first);
    if (!pv || !pv->dev)
        throw std::runtime_error("shr: LV " + lv.name + " names physical volume '" + seg.stripes[0].first +
                                 "' that is not the md array");
    const uint64_t ext = vg.extent_bytes();
    t.base = pv->dev->data_areas.front().offset / lvm::SECTOR_SIZE * lvm::SECTOR_SIZE + uint64_t(seg.stripes[0].second) * ext;
    t.lv_size = uint64_t(seg.extent_count) * ext;
    t.lv = lvm::open_lv(vg, lv);
    t.provenance = "md RAID456 -> VG " + vg.name + " LV " + lv.name +
                   " (one linear segment): PV data area + extent offset = byte " + std::to_string(t.base) +
                   " of the md array (TSK LVM2 parser over the md stream)";
    return t;
}

} // namespace

/* --format shr (and --format lvm when no member carries an LVM label but some carry an md
 * superblock): the ext4 target inside the one LV, its data read through the LV's mapping onto
 * the md stream (the Dissect adapter reads stream.read_partial(base + fs offset): the same bytes
 * and the same gaps, at file offsets). */
FileResult shr_read_file(const Request &req) {
    mix::Info info;
    ShrLv t = open_shr(req, info);
    FileResult r;
    read_file_runs(t.lv, req.target_path, req.read_window, r);
    r.reader_module = "tsk/raid/lvm.cpp (shr: md RAID456 -> LVM2 linear LV)";
    r.stats["stream_class"] = "Raid456Stream";
    r.stats["lv_offset_in_md"] = Json(t.base);
    r.stats["lv_source"] = t.provenance;
    r.stats["lvm_stacked_on"] = "md";
    r.stats["lvm_probe_log"] = t.probe;
    r.stats["md_excluded_members"] = t.excluded;
    info.write(r.stats);
    return r;
}

VolumeHandle shr_open_volume(const Request &req) {
    mix::Info info;
    ShrLv t = open_shr(req, info);
    VolumeHandle h;
    h.volume = t.lv;
    h.meta["format"] = "shr";
    h.meta["stream_class"] = "Raid456Stream";
    h.meta["lv_offset_in_md"] = Json(t.base);
    h.meta["lv_source"] = t.provenance;
    h.meta["probe_log"] = t.probe;
    h.meta["md_excluded_members"] = t.excluded;
    h.meta["layers"] = Json::array();
    h.meta["recovered_kind"] = "reconstructed_from_parity";
    info.write(h.meta);
    return h;
}

FileResult lvm_read_file(const Request &req) {
    /* SHR members carry md superblocks and no LVM label (the PV is inside the md array);
     * the evaluation harness hands TSK `lvm` for SHR */
    if (!any_lvm_label(req) && md_any_member(req))
        return shr_read_file(req);
    Json probe = Json::array();
    mix::Info info;
    TopLv t = open_top(req, probe, info);
    /* the strict ext4 metadata view spans the LV (the LV's own size, from its metadata; for a
     * raid LV equal to md_array_size of its legs on c3_lvm_raid5) */
    SourcePtr view = std::make_shared<s3::WindowSource>(t.stream, 0, t.view_size, "lvm:" + t.vd.name);
    FileResult r;
    read_file_runs(view, req.target_path, req.read_window, r);
    r.reader_module = "tsk/raid/lvm.cpp";
    Json g = t.layer;
    r.stats["lvm_segment"] = g;
    r.stats["lvm_probe_log"] = probe;
    info.write(r.stats);
    return r;
}

VolumeHandle lvm_open_volume(const Request &req) {
    Json probe = Json::array();
    mix::Info info;
    TopLv t = open_top(req, probe, info);
    VolumeHandle h;
    h.volume = t.stream;
    h.meta["format"] = "lvm";
    s3::stream_meta(h.volume, h.meta);
    if (!t.is_raid)
        h.meta["stream_class"] = "MappingStream";
    Json layers = Json::array();
    layers.push_back(t.layer);
    h.meta["layers"] = layers;
    h.meta["probe_log"] = probe;
    info.write(h.meta);
    return h;
}

} // namespace tsk_raid
