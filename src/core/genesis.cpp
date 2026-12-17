#include "genesis.hpp"

#include <cstring>
#include <fstream>
#include <sstream>

namespace sb {

Hash GenesisConfig::hash() const {
    Writer w;
    w.raw((const uint8_t*)"solbank-genesis", 15);
    w.u64(creation_time_ms);
    w.u64(slot_ms);
    w.u32(ticks_per_slot);
    w.u64(hashes_per_tick);
    w.u64(fee_lamports_per_signature);
    w.u32(leader_slots_per_rotation);
    w.u32((uint32_t)validators.size());
    for (auto& v : validators) {
        w.fixed(v.identity);
        w.u64(v.stake);
    }
    w.u32((uint32_t)accounts.size());
    for (auto& [k, l] : accounts) {
        w.fixed(k);
        w.u64(l);
    }
    return sha256(w.buf);
}

uint64_t GenesisConfig::total_stake() const {
    uint64_t t = 0;
    for (auto& v : validators) t += v.stake;
    return t;
}

Pubkey GenesisConfig::leader_for_slot(uint64_t slot) const {
    if (validators.empty()) throw Error("no validators");
    Hash g = hash();
    uint64_t rotation = slot / leader_slots_per_rotation;
    Hash seed = hashv({{g.data(), 32}, {&rotation, 8}});
    uint64_t r;
    memcpy(&r, seed.data(), 8);
    r %= total_stake();
    for (auto& v : validators) {
        if (r < v.stake) return v.identity;
        r -= v.stake;
    }
    return validators.back().identity;
}

std::shared_ptr<Bank> GenesisConfig::create_bank() const {
    std::map<Pubkey, Account> accts;
    for (auto& [k, l] : accounts) accts[k].lamports += l;
    BankConfig cfg;
    cfg.fee_lamports_per_signature = fee_lamports_per_signature;
    return std::make_shared<Bank>(std::move(accts), hash(), cfg);
}

int GenesisConfig::validator_index(const Pubkey& identity) const {
    for (size_t i = 0; i < validators.size(); i++)
        if (validators[i].identity == identity) return (int)i;
    return -1;
}

Json GenesisConfig::to_json() const {
    Json j = Json::object();
    j["creation_time_ms"] = Json(creation_time_ms);
    j["slot_ms"] = Json(slot_ms);
    j["ticks_per_slot"] = Json(ticks_per_slot);
    j["hashes_per_tick"] = Json(hashes_per_tick);
    j["fee_lamports_per_signature"] = Json(fee_lamports_per_signature);
    j["leader_slots_per_rotation"] = Json(leader_slots_per_rotation);
    Json vs = Json::array();
    for (auto& v : validators) {
        Json o = Json::object();
        o["identity"] = b58(v.identity);
        o["stake"] = Json(v.stake);
        o["gossip"] = v.gossip_addr;
        o["rpc"] = v.rpc_addr;
        vs.push_back(o);
    }
    j["validators"] = vs;
    Json as = Json::array();
    for (auto& [k, l] : accounts) {
        Json o = Json::object();
        o["pubkey"] = b58(k);
        o["lamports"] = Json(l);
        as.push_back(o);
    }
    j["accounts"] = as;
    return j;
}

GenesisConfig GenesisConfig::from_json(const Json& j) {
    GenesisConfig g;
    g.creation_time_ms = j["creation_time_ms"].u64();
    g.slot_ms = j["slot_ms"].u64();
    g.ticks_per_slot = (uint32_t)j["ticks_per_slot"].u64();
    g.hashes_per_tick = j["hashes_per_tick"].u64();
    g.fee_lamports_per_signature = j["fee_lamports_per_signature"].u64();
    g.leader_slots_per_rotation = (uint32_t)j["leader_slots_per_rotation"].u64();
    for (auto& v : j["validators"].items())
        g.validators.push_back({pubkey_from_b58(v["identity"].str()), v["stake"].u64(), v["gossip"].str(), v["rpc"].str()});
    for (auto& a : j["accounts"].items()) g.accounts.emplace_back(pubkey_from_b58(a["pubkey"].str()), a["lamports"].u64());
    if (g.slot_ms == 0 || g.ticks_per_slot == 0 || g.hashes_per_tick < 2 || g.leader_slots_per_rotation == 0 ||
        g.validators.empty() || g.total_stake() == 0)
        throw Error("invalid genesis config");
    return g;
}

GenesisConfig GenesisConfig::load(const std::string& path) {
    std::ifstream f(path);
    if (!f) throw Error("cannot open genesis file " + path);
    std::stringstream ss;
    ss << f.rdbuf();
    return from_json(Json::parse(ss.str()));
}

void GenesisConfig::save(const std::string& path) const {
    std::ofstream f(path);
    if (!f) throw Error("cannot write genesis file " + path);
    f << to_json().dump(2) << "\n";
}

}  // namespace sb
