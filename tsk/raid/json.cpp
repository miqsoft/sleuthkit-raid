/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * json.cpp: a minimal JSON value. dump() writes what Python's json.dumps(obj) writes with its
 * defaults (separators ", " and ": ", ensure_ascii=True, NaN/Infinity allowed, floats as
 * repr()), so a meta file is byte-comparable with the Python shims' where the values agree.
 * parse() accepts RFC 8259 JSON plus Python's NaN / Infinity / -Infinity; a duplicate object
 * key keeps the first key's position and the last value (as a Python dict). Integers that fit
 * int64 or uint64 stay exact; only larger ones (or non-integers) become Double.
 */
#include "json.hpp"

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

namespace tsk_raid {

namespace {
[[noreturn]] void type_error(const char *want) { throw std::runtime_error(std::string("Json: not ") + want); }
} // namespace

bool Json::as_bool() const {
    if (m_type != Type::Bool)
        type_error("a bool");
    return m_b;
}

int64_t Json::as_int() const {
    if (m_type != Type::Int)
        type_error("an integer");
    if (m_u64)
        throw std::runtime_error("Json: integer exceeds int64 (use as_uint)");
    return m_i;
}

uint64_t Json::as_uint() const {
    if (m_type != Type::Int)
        type_error("an integer");
    if (m_u64)
        return static_cast<uint64_t>(m_i);
    if (m_i < 0)
        throw std::runtime_error("Json: negative integer where an unsigned one is required");
    return static_cast<uint64_t>(m_i);
}

double Json::as_double() const {
    if (m_type == Type::Double)
        return m_d;
    if (m_type == Type::Int)
        return m_u64 ? static_cast<double>(static_cast<uint64_t>(m_i)) : static_cast<double>(m_i);
    type_error("a number");
}

const std::string &Json::as_string() const {
    if (m_type != Type::String)
        type_error("a string");
    return m_s;
}

void Json::push_back(Json v) {
    if (m_type == Type::Null)
        m_type = Type::Array;
    if (m_type != Type::Array)
        type_error("an array");
    m_a.push_back(std::move(v));
}

size_t Json::size() const {
    if (m_type == Type::Array)
        return m_a.size();
    if (m_type == Type::Object)
        return m_o.size();
    type_error("an array or object");
}

const Json &Json::operator[](size_t i) const {
    if (m_type != Type::Array)
        type_error("an array");
    if (i >= m_a.size())
        throw std::out_of_range("Json: array index out of range");
    return m_a[i];
}

const std::vector<Json> &Json::items() const {
    if (m_type != Type::Array)
        type_error("an array");
    return m_a;
}

Json &Json::operator[](const std::string &key) {
    if (m_type == Type::Null)
        m_type = Type::Object;
    if (m_type != Type::Object)
        type_error("an object");
    for (auto &kv : m_o)
        if (kv.first == key)
            return kv.second;
    m_o.emplace_back(key, Json());
    return m_o.back().second;
}

const Json &Json::at(const std::string &key) const {
    if (m_type != Type::Object)
        type_error("an object");
    for (const auto &kv : m_o)
        if (kv.first == key)
            return kv.second;
    throw std::runtime_error("Json: no key '" + key + "'");
}

bool Json::has(const std::string &key) const {
    if (m_type != Type::Object)
        return false;
    for (const auto &kv : m_o)
        if (kv.first == key)
            return true;
    return false;
}

const std::vector<std::pair<std::string, Json>> &Json::members() const {
    if (m_type != Type::Object)
        type_error("an object");
    return m_o;
}

/* ---------------- dump ---------------- */

namespace {

void put_u(std::string &out, unsigned v) {
    char buf[8];
    snprintf(buf, sizeof buf, "\\u%04x", v & 0xFFFF);
    out += buf;
}

/* json.dumps(ensure_ascii=True): UTF-8 decoded; non-ASCII as \uXXXX (surrogate pairs above the
 * BMP). A byte that is not valid UTF-8 is escaped as the code point of that byte (\u00XX):
 * Python strings cannot hold one, so there is no reference behaviour to match. */
void dump_string(std::string &out, const std::string &s) {
    out += '"';
    size_t i = 0, n = s.size();
    while (i < n) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            default:
                if (c < 0x20 || c == 0x7F) /* Python escapes everything outside ' '..'~' */
                    put_u(out, c);
                else
                    out += static_cast<char>(c);
            }
            ++i;
            continue;
        }
        size_t extra = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : c >= 0xC0 ? 1 : 0;
        uint32_t cp = extra == 3 ? (c & 0x07) : extra == 2 ? (c & 0x0F) : (c & 0x1F);
        bool ok = extra > 0;
        for (size_t k = 1; ok && k <= extra; ++k) {
            if (i + k >= n || (static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80) {
                ok = false;
                break;
            }
            cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3F);
        }
        if (!ok) {
            put_u(out, c);
            ++i;
            continue;
        }
        if (cp >= 0x10000) {
            uint32_t v = cp - 0x10000;
            put_u(out, 0xD800 + (v >> 10));
            put_u(out, 0xDC00 + (v & 0x3FF));
        } else {
            put_u(out, cp);
        }
        i += extra + 1;
    }
    out += '"';
}

/* Python float.__repr__: the shortest string that round-trips, in repr's notation. */
void dump_double(std::string &out, double d) {
    if (std::isnan(d)) {
        out += "NaN";
        return;
    }
    if (std::isinf(d)) {
        out += d > 0 ? "Infinity" : "-Infinity";
        return;
    }
    char buf[64];
    int prec;
    for (prec = 1; prec <= 17; ++prec) {
        snprintf(buf, sizeof buf, "%.*e", prec - 1, d);
        if (std::strtod(buf, nullptr) == d)
            break;
    }
    /* buf = d.ddddde[+-]XX ; rebuild in repr's form */
    std::string e(buf);
    bool neg = e[0] == '-';
    if (neg)
        e = e.substr(1);
    size_t epos = e.find('e');
    std::string mant = e.substr(0, epos);
    int exp10 = std::atoi(e.c_str() + epos + 1);
    std::string digits;
    for (char ch : mant)
        if (ch != '.')
            digits += ch;
    while (digits.size() > 1 && digits.back() == '0')
        digits.pop_back();
    std::string r;
    if (exp10 >= -4 && exp10 < 16) {
        int point = exp10 + 1; /* digits before the decimal point */
        if (point <= 0) {
            r = "0." + std::string(static_cast<size_t>(-point), '0') + digits;
        } else if (static_cast<size_t>(point) >= digits.size()) {
            r = digits + std::string(static_cast<size_t>(point) - digits.size(), '0') + ".0";
        } else {
            r = digits.substr(0, static_cast<size_t>(point)) + "." + digits.substr(static_cast<size_t>(point));
        }
    } else {
        r = digits.substr(0, 1);
        if (digits.size() > 1)
            r += "." + digits.substr(1);
        char eb[16];
        snprintf(eb, sizeof eb, "e%c%02d", exp10 < 0 ? '-' : '+', std::abs(exp10));
        r += eb;
    }
    if (neg)
        out += '-';
    out += r;
}

void dump_into(std::string &out, const Json &j) {
    switch (j.type()) {
    case Json::Type::Null:
        out += "null";
        break;
    case Json::Type::Bool:
        out += j.as_bool() ? "true" : "false";
        break;
    case Json::Type::Int:
        if (j.as_double() >= 9223372036854775808.0)
            out += std::to_string(j.as_uint());
        else
            out += std::to_string(j.as_int());
        break;
    case Json::Type::Double:
        dump_double(out, j.as_double());
        break;
    case Json::Type::String:
        dump_string(out, j.as_string());
        break;
    case Json::Type::Array: {
        out += '[';
        bool first = true;
        for (const auto &v : j.items()) {
            if (!first)
                out += ", ";
            first = false;
            dump_into(out, v);
        }
        out += ']';
        break;
    }
    case Json::Type::Object: {
        out += '{';
        bool first = true;
        for (const auto &kv : j.members()) {
            if (!first)
                out += ", ";
            first = false;
            dump_string(out, kv.first);
            out += ": ";
            dump_into(out, kv.second);
        }
        out += '}';
        break;
    }
    }
}

/* ---------------- parse ---------------- */

struct Parser {
    const std::string &s;
    size_t i = 0;

    [[noreturn]] void fail(const std::string &what) const {
        throw std::runtime_error("Json parse error at offset " + std::to_string(i) + ": " + what);
    }
    void ws() {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
            ++i;
    }
    bool lit(const char *t) {
        size_t n = std::strlen(t);
        if (s.compare(i, n, t) == 0) {
            i += n;
            return true;
        }
        return false;
    }
    unsigned hex4() {
        if (i + 4 > s.size())
            fail("truncated \\u escape");
        unsigned v = 0;
        for (int k = 0; k < 4; ++k) {
            char c = s[i++];
            v <<= 4;
            if (c >= '0' && c <= '9')
                v |= c - '0';
            else if (c >= 'a' && c <= 'f')
                v |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F')
                v |= c - 'A' + 10;
            else
                fail("bad \\u escape");
        }
        return v;
    }
    static void utf8(std::string &out, uint32_t cp) {
        if (cp < 0x80) {
            out += static_cast<char>(cp);
        } else if (cp < 0x800) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }
    std::string str() {
        if (s[i] != '"')
            fail("expected string");
        ++i;
        std::string out;
        while (true) {
            if (i >= s.size())
                fail("unterminated string");
            char c = s[i++];
            if (c == '"')
                break;
            if (c == '\\') {
                if (i >= s.size())
                    fail("unterminated escape");
                char e = s[i++];
                switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    uint32_t cp = hex4();
                    if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.size() && s[i] == '\\' && s[i + 1] == 'u') {
                        size_t save = i;
                        i += 2;
                        uint32_t lo = hex4();
                        if (lo >= 0xDC00 && lo <= 0xDFFF)
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        else
                            i = save;
                    }
                    utf8(out, cp);
                    break;
                }
                default:
                    fail("bad escape");
                }
            } else if (static_cast<unsigned char>(c) < 0x20) {
                fail("control character in string");
            } else {
                out += c;
            }
        }
        return out;
    }
    Json number() {
        size_t st = i;
        if (s[i] == '-')
            ++i;
        if (lit("Infinity"))
            return Json(s[st] == '-' ? -HUGE_VAL : HUGE_VAL);
        if (i >= s.size() || !(s[i] >= '0' && s[i] <= '9'))
            fail("bad number");
        if (s[i] == '0')
            ++i;
        else
            while (i < s.size() && s[i] >= '0' && s[i] <= '9')
                ++i;
        bool is_float = false;
        if (i < s.size() && s[i] == '.') {
            is_float = true;
            ++i;
            if (i >= s.size() || !(s[i] >= '0' && s[i] <= '9'))
                fail("bad fraction");
            while (i < s.size() && s[i] >= '0' && s[i] <= '9')
                ++i;
        }
        if (i < s.size() && (s[i] == 'e' || s[i] == 'E')) {
            is_float = true;
            ++i;
            if (i < s.size() && (s[i] == '+' || s[i] == '-'))
                ++i;
            if (i >= s.size() || !(s[i] >= '0' && s[i] <= '9'))
                fail("bad exponent");
            while (i < s.size() && s[i] >= '0' && s[i] <= '9')
                ++i;
        }
        std::string t = s.substr(st, i - st);
        if (!is_float) {
            errno = 0;
            char *end = nullptr;
            long long v = std::strtoll(t.c_str(), &end, 10);
            if (errno == 0 && end && *end == 0)
                return Json(v);
            if (errno == ERANGE && t[0] != '-') {
                errno = 0;
                unsigned long long u = std::strtoull(t.c_str(), &end, 10);
                if (errno == 0 && end && *end == 0)
                    return Json(u);
            }
        }
        return Json(std::strtod(t.c_str(), nullptr));
    }
    Json value() {
        ws();
        if (i >= s.size())
            fail("unexpected end");
        char c = s[i];
        if (c == '{') {
            ++i;
            Json o = Json::object();
            ws();
            if (i < s.size() && s[i] == '}') {
                ++i;
                return o;
            }
            while (true) {
                ws();
                if (i >= s.size() || s[i] != '"')
                    fail("expected key");
                std::string k = str();
                ws();
                if (i >= s.size() || s[i] != ':')
                    fail("expected ':'");
                ++i;
                o[k] = value();
                ws();
                if (i < s.size() && s[i] == ',') {
                    ++i;
                    continue;
                }
                if (i < s.size() && s[i] == '}') {
                    ++i;
                    return o;
                }
                fail("expected ',' or '}'");
            }
        }
        if (c == '[') {
            ++i;
            Json a = Json::array();
            ws();
            if (i < s.size() && s[i] == ']') {
                ++i;
                return a;
            }
            while (true) {
                a.push_back(value());
                ws();
                if (i < s.size() && s[i] == ',') {
                    ++i;
                    continue;
                }
                if (i < s.size() && s[i] == ']') {
                    ++i;
                    return a;
                }
                fail("expected ',' or ']'");
            }
        }
        if (c == '"')
            return Json(str());
        if (lit("true"))
            return Json(true);
        if (lit("false"))
            return Json(false);
        if (lit("null"))
            return Json();
        if (lit("NaN"))
            return Json(std::nan(""));
        if (lit("Infinity"))
            return Json(HUGE_VAL);
        if (c == '-' || (c >= '0' && c <= '9'))
            return number();
        fail("unexpected character");
    }
};

} // namespace

std::string Json::dump() const {
    std::string out;
    dump_into(out, *this);
    return out;
}

Json Json::parse(const std::string &text) {
    Parser p{text};
    Json v = p.value();
    p.ws();
    if (p.i != text.size())
        p.fail("trailing data");
    return v;
}

Json Json::parse_file(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("cannot open JSON file " + path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return parse(ss.str());
}

} // namespace tsk_raid
