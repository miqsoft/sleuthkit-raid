/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * Member-set identity: see mix_identity.hpp.
 */
#include "mix_identity.hpp"
#include "raidz.hpp"

#include <algorithm>
#include <cstdio>
#include <set>
#include <stdexcept>

namespace tsk_raid {
namespace mix {

Member &Info::member(int input) {
    for (auto &m : members)
        if (m.input == input)
            return m;
    Member m;
    m.input = input;
    members.push_back(m);
    std::stable_sort(members.begin(), members.end(), [](const Member &a, const Member &b) { return a.input < b.input; });
    for (auto &x : members)
        if (x.input == input)
            return x;
    return members.back(); /* unreachable */
}

std::string Info::unlabeled_reason(int input) const {
    return metadata_unreadable.count(input) ? "member_metadata_unreadable" : "unlabeled_unplaced";
}

std::vector<std::string> Info::configuration_ids() const {
    std::set<std::string> s;
    for (const auto &m : members)
        if (m.configuration_id)
            s.insert(*m.configuration_id);
    for (const auto &x : extra_configuration_ids)
        s.insert(x);
    return std::vector<std::string>(s.begin(), s.end());
}

bool Info::is_excluded(int input) const {
    for (const auto &e : excluded)
        if (e.first == input)
            return true;
    return false;
}

void Info::exclude(int input, const std::string &reason) {
    if (!is_excluded(input))
        excluded.emplace_back(input, reason);
}

void Info::write(Json &o) const {
    const auto ids = configuration_ids();
    o["n_configurations"] = static_cast<uint64_t>(ids.size());
    Json a = Json::array();
    for (const auto &s : ids)
        a.push_back(s);
    o["configuration_ids"] = a;
    o["selected_configuration_id"] = selected ? Json(*selected) : Json();
    o["configuration_selected_by"] = selected_by ? Json(*selected_by) : Json();
    Json mi = Json::array();
    for (const auto &m : members) {
        Json e = Json::object();
        e["input"] = m.input;
        e["configuration_id"] = m.configuration_id ? Json(*m.configuration_id) : Json();
        e["slot"] = m.slot ? Json(static_cast<long long>(*m.slot)) : Json();
        e["member_id"] = m.member_id ? Json(*m.member_id) : Json();
        e["generation"] = m.generation ? Json(static_cast<unsigned long long>(*m.generation)) : Json();
        if (m.slot_source)
            e["slot_source"] = *m.slot_source;
        mi.push_back(e);
    }
    o["member_identity"] = mi;
    Json ex = Json::array();
    std::vector<std::pair<int, std::string>> sorted = excluded;
    std::stable_sort(sorted.begin(), sorted.end(), [](const auto &x, const auto &y) { return x.first < y.first; });
    for (const auto &e : sorted) {
        Json p = Json::array();
        p.push_back(e.first);
        p.push_back(e.second);
        ex.push_back(p);
    }
    o["excluded_inputs"] = ex;
    Json pe = Json::array();
    for (const auto &e : placed_by_elimination) {
        Json p = Json::array();
        p.push_back(static_cast<long long>(e.first));
        p.push_back(e.second);
        pe.push_back(p);
    }
    o["placed_by_elimination"] = pe;
    o["parity_sample"] = parity_sample;
    o["refused"] = refused;
    o["refusal_reason"] = refusal_reason ? Json(*refusal_reason) : Json();
    for (const auto &kv : extras.members())
        o[kv.first] = kv.second;
}

std::optional<std::string> elimination_exclusion_reason(int64_t slot, const Json &check) {
    const std::string v = check.has("verdict") ? check.at("verdict").as_string() : std::string();
    auto num = [&](const char *k) {
        return check.has(k) && !check.at(k).is_null() ? std::to_string(check.at(k).as_uint()) : std::string("None");
    };
    if (v == "verified")
        return std::nullopt;
    if (v == "failed")
        return "eliminated_member_checksum_failed(slot " + std::to_string(slot) + ": " + num("failed") + " of " +
               num("checked") + " checked blocks it carries data for fail their block checksum)";
    return "eliminated_member_unverifiable(slot " + std::to_string(slot) + ": " + num("contributed") +
           " blocks carry its data, " + num("checked") + " checkable)";
}

bool apply_elimination_check(Info &info, int64_t slot, int input, Json check) {
    const auto reason = elimination_exclusion_reason(slot, check);
    const bool keep = !reason;
    check["slot"] = static_cast<long long>(slot);
    check["input"] = input;
    check["attempted"] = true;
    check["action"] = std::string(keep ? "kept" : "treated_absent");
    info.extras["elimination_check"] = check;
    if (!keep) {
        auto &pe = info.placed_by_elimination;
        pe.erase(std::remove(pe.begin(), pe.end(), std::make_pair(slot, input)), pe.end());
        info.exclude(input, *reason);
    }
    return keep;
}

void elimination_check_not_run(Info &info, int64_t slot, int input, const std::string &why) {
    Json c = Json::object();
    c["attempted"] = false;
    c["skip_reason"] = why;
    c["slot"] = static_cast<long long>(slot);
    c["input"] = input;
    c["action"] = std::string("kept_unchecked");
    info.extras["elimination_check"] = c;
}

void write_not_run(Json &o) {
    for (const char *k : {"n_configurations", "configuration_ids", "selected_configuration_id",
                          "configuration_selected_by", "member_identity", "excluded_inputs", "placed_by_elimination",
                          "parity_sample"})
        o[k] = Json();
    o["refused"] = false;
    o["refusal_reason"] = Json();
}

Json Info::json() const {
    Json o = Json::object();
    write(o);
    return o;
}

static Info refused_info(Info info, const std::string &reason) {
    info.refused = true;
    info.refusal_reason = reason;
    return info;
}

MemberSetError::MemberSetError(const std::string &reason, Info info)
    : Refusal("member_set", reason), m_info(refused_info(std::move(info), reason)) {}

void refuse(Info info, const std::string &reason) { throw MemberSetError(reason, std::move(info)); }

std::optional<std::string> requested_configuration(const Request &req) {
    auto it = req.opts.find("configuration");
    if (it == req.opts.end() || it->second.empty())
        return std::nullopt;
    return it->second;
}

std::optional<std::string> select_configuration(Info &info, const Request &req, bool exclude_unlabeled,
                                                const std::string &no_configuration_reason) {
    const auto ids = info.configuration_ids();
    if (ids.empty() && !no_configuration_reason.empty() && !requested_configuration(req))
        refuse(info, no_configuration_reason);
    const auto want = requested_configuration(req);
    std::string list;
    for (size_t k = 0; k < ids.size(); k++)
        list += (k ? ", " : "") + ids[k];
    if (want) {
        if (std::find(ids.begin(), ids.end(), *want) == ids.end())
            refuse(info, "configuration_not_found(" + *want + "; present: " + list + ")");
        info.selected = *want;
        info.selected_by = "caller";
    } else if (ids.size() == 1) {
        info.selected = ids[0];
        info.selected_by = "only_one";
    } else if (ids.size() > 1) {
        refuse(info, "multiple_configurations(n=" + std::to_string(ids.size()) + ": " + list + ")");
    } else {
        return std::nullopt;
    }
    for (const auto &m : info.members) {
        if (!m.configuration_id) {
            if (exclude_unlabeled)
                info.exclude(m.input, info.unlabeled_reason(m.input));
        } else if (*m.configuration_id != *info.selected) {
            info.exclude(m.input, "other_configuration(" + *m.configuration_id + ")");
        }
    }
    return info.selected;
}

std::string hex_bytes(const uint8_t *p, size_t n) {
    static const char *hx = "0123456789abcdef";
    std::string s;
    s.reserve(2 * n);
    for (size_t i = 0; i < n; i++) {
        s += hx[p[i] >> 4];
        s += hx[p[i] & 15];
    }
    return s;
}

std::string hex_u64(uint64_t v) {
    static const char *hx = "0123456789abcdef";
    if (!v)
        return "0";
    std::string s;
    while (v) {
        s += hx[v & 15];
        v >>= 4;
    }
    std::reverse(s.begin(), s.end());
    return s;
}

std::string sha256_hex(const std::string &s) {
    auto d = raidz::sha256(reinterpret_cast<const uint8_t *>(s.data()), s.size());
    return hex_bytes(d.data(), d.size());
}

std::string zfs_guid(uint64_t g) {
    char b[24];
    std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(g));
    return b;
}

std::string zfs_configuration_id(uint64_t pool_guid, uint64_t top_guid) {
    return "zfs:" + zfs_guid(pool_guid) + "/" + zfs_guid(top_guid);
}

static std::optional<int64_t> claimed_slot(const ZfsLabel &c, bool slot_by_id) {
    if (!c.guid)
        return std::nullopt;
    for (size_t i = 0; i < c.children.size(); i++)
        if (c.children[i].guid && *c.children[i].guid == *c.guid) {
            if (slot_by_id)
                return c.children[i].id ? *c.children[i].id : std::optional<int64_t>();
            return int64_t(i);
        }
    return std::nullopt;
}

ZfsSelection zfs_select_members(const std::vector<ZfsLabel> &labels, const std::optional<std::string> &configuration,
                                bool slot_by_id, const std::vector<int> &input_ids, Info &info) {
    const size_t n = labels.size();
    auto L = [&](size_t i) { return input_ids.size() == n ? input_ids[i] : int(i); };
    std::vector<std::optional<std::string>> cids(n);
    std::vector<std::optional<int64_t>> slot_of(n);
    for (size_t i = 0; i < n; i++) {
        const ZfsLabel &c = labels[i];
        if (c.readable && c.pool_guid && c.top_guid)
            cids[i] = zfs_configuration_id(*c.pool_guid, *c.top_guid);
        Member &m = info.member(L(i));
        m.configuration_id = cids[i];
        if (c.readable) {
            slot_of[i] = claimed_slot(c, slot_by_id);
            m.slot = slot_of[i];
            if (c.guid)
                m.member_id = zfs_guid(*c.guid);
            if (c.txg)
                m.generation = *c.txg;
        }
    }
    const auto ids = info.configuration_ids();
    bool any = false;
    size_t k_labeled = 0;
    for (const auto &c : labels)
        if (c.readable) {
            any = true;
            k_labeled++;
        }
    if (!any)
        throw std::runtime_error("no member carried a readable vdev label; the pool geometry is unknown");
    std::string list;
    for (size_t k = 0; k < ids.size(); k++)
        list += (k ? ", " : "") + ids[k];
    if (ids.empty())
        refuse(info, "no_configuration(" + std::to_string(k_labeled) + " labeled inputs, none with pool_guid and top_guid)");
    std::string sel;
    if (configuration) {
        if (std::find(ids.begin(), ids.end(), *configuration) == ids.end())
            refuse(info, "configuration_not_found(" + *configuration + "; present: " + list + ")");
        sel = *configuration;
        info.selected_by = "caller";
    } else if (ids.size() > 1) {
        refuse(info, "multiple_configurations(n=" + std::to_string(ids.size()) + ": " + list + ")");
    } else {
        sel = ids[0];
        info.selected_by = "only_one";
    }
    info.selected = sel;

    std::map<int, std::string> excluded; /* by position */
    std::vector<int> selected, incomplete;
    ZfsSelection out;
    for (size_t i = 0; i < n; i++) {
        if (!labels[i].readable)
            out.unlabeled.push_back(int(i));
        else if (!cids[i])
            incomplete.push_back(int(i));
        else if (*cids[i] != sel)
            excluded[int(i)] = "other_configuration(" + *cids[i] + ")";
        else
            selected.push_back(int(i));
    }
    auto flush = [&]() {
        info.excluded.clear();
        for (const auto &e : excluded)
            info.excluded.emplace_back(L(size_t(e.first)), e.second);
    };
    int anchor = selected.front();
    for (int i : selected)
        if (labels[size_t(i)].txg.value_or(0) > labels[size_t(anchor)].txg.value_or(0))
            anchor = i;
    out.anchor = anchor;
    const ZfsLabel &A = labels[size_t(anchor)];
    const auto &ach = A.children;
    for (int i : incomplete) {
        const ZfsLabel &c = labels[size_t(i)];
        const bool pool_missing = !c.pool_guid;
        excluded[i] = "foreign_member(input " + std::to_string(L(size_t(i))) + ": " +
                      (pool_missing ? "pool_guid" : "top_guid") + " missing != anchor " +
                      zfs_guid(pool_missing ? *A.pool_guid : *A.top_guid) + ")";
    }
    for (int i : selected) {
        const ZfsLabel &c = labels[size_t(i)];
        const std::string in = std::to_string(L(size_t(i)));
        std::string bad;
        const std::pair<const char *, std::pair<std::optional<uint64_t>, std::optional<uint64_t>>> fields[2] = {
            {"pool_guid", {c.pool_guid, A.pool_guid}}, {"top_guid", {c.top_guid, A.top_guid}}};
        for (const auto &f : fields) {
            if (!f.second.first)
                bad = "foreign_member(input " + in + ": " + f.first + " missing != anchor " + zfs_guid(*f.second.second) + ")";
            else if (*f.second.first != *f.second.second)
                bad = "foreign_member(input " + in + ": " + f.first + " " + zfs_guid(*f.second.first) + " != anchor " +
                      zfs_guid(*f.second.second) + ")";
            if (!bad.empty())
                break;
        }
        std::optional<int64_t> slot = slot_of[size_t(i)];
        if (bad.empty() && !c.guid)
            bad = "foreign_member(input " + in + ": guid missing != anchor children)";
        if (bad.empty() && !slot) {
            std::optional<size_t> hit;
            for (size_t s = 0; s < ach.size(); s++)
                if (ach[s].guid && *ach[s].guid == *c.guid) {
                    hit = s;
                    break;
                }
            if (hit)
                slot = slot_by_id ? ach[*hit].id.value_or(-1) : int64_t(*hit);
            else
                bad = "foreign_member(input " + in + ": guid " + zfs_guid(*c.guid) + " not in anchor children)";
        }
        if (bad.empty()) {
            std::optional<int64_t> pos = slot;
            if (slot_by_id) {
                pos.reset();
                for (size_t k = 0; k < ach.size(); k++)
                    if (ach[k].id.value_or(-1) == *slot) {
                        pos = int64_t(k);
                        break;
                    }
            }
            if (!pos || *pos < 0 || *pos >= int64_t(ach.size()))
                bad = "foreign_member(input " + in + ": slot " + std::to_string(*slot) + " not in anchor children (n=" +
                      std::to_string(ach.size()) + "))";
            else if (!ach[size_t(*pos)].guid || *ach[size_t(*pos)].guid != *c.guid)
                bad = "foreign_member(input " + in + ": guid " + zfs_guid(*c.guid) + " != anchor " +
                      (ach[size_t(*pos)].guid ? zfs_guid(*ach[size_t(*pos)].guid) : std::string("missing")) + ")";
        }
        if (!bad.empty()) {
            excluded[i] = bad;
            continue;
        }
        auto it = out.roles.find(*slot);
        if (it != out.roles.end()) {
            flush();
            refuse(info, "slot_claimed_twice(slot " + std::to_string(*slot) + ": inputs " +
                             std::to_string(L(size_t(it->second))) + ", " + in + ")");
        }
        out.roles[*slot] = i;
        out.placed_by_label[i] = *slot;
    }
    std::vector<int64_t> all_slots;
    for (size_t k = 0; k < ach.size(); k++)
        all_slots.push_back(slot_by_id ? ach[k].id.value_or(-1) : int64_t(k));
    for (int64_t s : all_slots)
        if (!out.roles.count(s))
            out.free.push_back(s);
    if (out.unlabeled.size() == 1 && out.free.size() == 1) {
        out.roles[out.free[0]] = out.unlabeled[0];
        out.eliminated[out.unlabeled[0]] = out.free[0];
        info.placed_by_elimination.emplace_back(out.free[0], L(size_t(out.unlabeled[0])));
    } else {
        for (int u : out.unlabeled)
            excluded[u] = "unlabeled_unplaced";
    }
    flush();
    return out;
}

} // namespace mix
} // namespace tsk_raid
