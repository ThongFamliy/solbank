#pragma once
#include <memory>
#include <string>
#include <vector>

#include "bank.hpp"
#include "json.hpp"

namespace sb {

struct ValidatorInfo {
    Pubkey identity{};
    uint64_t stake = 0;
    std::string gossip_addr;  // host:port for block/vote/transaction propagation
    std::string rpc_addr;     // host:port for JSON-RPC
};

struct GenesisConfig {
    uint64_t creation_time_ms = 0;
    uint64_t slot_ms = 400;
    uint32_t ticks_per_slot = 8;
    uint64_t hashes_per_tick = 2000;
    uint64_t fee_lamports_per_signature = 5000;
    uint32_t leader_slots_per_rotation = 4;
    std::vector<ValidatorInfo> validators;
    std::vector<std::pair<Pubkey, uint64_t>> accounts;

    Hash hash() const;
    uint64_t total_stake() const;
    Pubkey leader_for_slot(uint64_t slot) const;
    std::shared_ptr<Bank> create_bank() const;
    int validator_index(const Pubkey& identity) const;

    Json to_json() const;
    static GenesisConfig from_json(const Json& j);
    static GenesisConfig load(const std::string& path);
    void save(const std::string& path) const;
};

}  // namespace sb
