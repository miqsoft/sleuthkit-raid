/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * A minimal JSON value (parse + serialise), enough for --zfs-blocks input, the meta JSON,
 * and the rebuilt-label JSON. Integers are kept as int64/uint64 exactly (no double round
 * trip), because offsets exceed 2^53 in no case here but must never be silently rounded.
 *
 * FROZEN (a reader-contract header).
 */
#ifndef TSK_RAID_JSON_HPP
#define TSK_RAID_JSON_HPP

#include <climits>
#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace tsk_raid {

class Json {
  public:
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    Json() : m_type(Type::Null) {}
    Json(std::nullptr_t) : m_type(Type::Null) {}
    Json(bool b) : m_type(Type::Bool), m_b(b) {}
    Json(int v) : m_type(Type::Int), m_i(v) {}
    Json(long v) : m_type(Type::Int), m_i(v) {}
    Json(long long v) : m_type(Type::Int), m_i(v) {}
    Json(unsigned v) : m_type(Type::Int), m_i(static_cast<int64_t>(v)) {}
    Json(unsigned long v) : m_type(Type::Int), m_i(static_cast<int64_t>(v)), m_u64(v > static_cast<unsigned long>(INT64_MAX)) {}
    Json(unsigned long long v) : m_type(Type::Int), m_i(static_cast<int64_t>(v)), m_u64(v > static_cast<unsigned long long>(INT64_MAX)) {}
    Json(double d) : m_type(Type::Double), m_d(d) {}
    Json(const char *s) : m_type(Type::String), m_s(s) {}
    Json(std::string s) : m_type(Type::String), m_s(std::move(s)) {}

    static Json array() { Json j; j.m_type = Type::Array; return j; }
    static Json object() { Json j; j.m_type = Type::Object; return j; }

    Type type() const { return m_type; }
    bool is_null() const { return m_type == Type::Null; }

    /* accessors throw std::runtime_error on a type mismatch */
    bool as_bool() const;
    int64_t as_int() const;
    uint64_t as_uint() const; /* throws on negative */
    double as_double() const;
    const std::string &as_string() const;

    /* array */
    void push_back(Json v);
    size_t size() const;
    const Json &operator[](size_t i) const;
    const std::vector<Json> &items() const;

    /* object (keys kept in insertion order on output) */
    Json &operator[](const std::string &key); /* inserts Null if absent; converts Null to Object */
    const Json &at(const std::string &key) const; /* throws if absent */
    bool has(const std::string &key) const;
    const std::vector<std::pair<std::string, Json>> &members() const;

    std::string dump() const;
    static Json parse(const std::string &text);
    static Json parse_file(const std::string &path);

  private:
    Type m_type;
    bool m_b = false;
    int64_t m_i = 0;
    bool m_u64 = false; /* m_i holds the bit pattern of a uint64 > INT64_MAX (exact, never a Double) */
    double m_d = 0;
    std::string m_s;
    std::vector<Json> m_a;
    std::vector<std::pair<std::string, Json>> m_o;
};

} // namespace tsk_raid

#endif
