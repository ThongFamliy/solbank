// JSON-RPC API of the validator (Solana-style method names where they exist).
#include <algorithm>

#include "node.hpp"

extern "C" {
#include "sha256.h"
}

namespace sb {

namespace {

const Json& param(const Json& params, size_t i) {
    static const Json null;
    return params.is_array() && i < params.size() ? params[i] : null;
}

std::string commitment_of(const Json& params) {
    if (params.is_array())
        for (auto& p : params.items())
            if (p.is_object() && p.has("commitment")) return p["commitment"].str();
    return "processed";
}

Json pool_json(const Pubkey& addr, const Account& a, uint64_t slot) {
    auto p0 = PoolState::decode(a.data);
    if (!p0 || a.owner != bank_program_id()) throw Error("not a bank pool account");
    PoolState p = p0->accrued(slot);
    Json j = Json::object();
    j["address"] = b58(addr);
    j["admin"] = b58(p.admin);
    j["name"] = p.name;
    j["liquidity"] = Json(a.lamports);
    j["total_borrows"] = Json(p.total_borrows);
    j["total_value"] = Json(p.value(a.lamports));
    j["total_shares"] = Json(p.total_shares);
    j["total_collateral"] = Json(p.total_collateral);
    j["borrow_rate_bps"] = Json(p.borrow_rate_bps);
    j["period_slots"] = Json(p.period_slots);
    j["collateral_ratio_bps"] = Json(p.collateral_ratio_bps);
    j["liquidation_bonus_bps"] = Json(p.liquidation_bonus_bps);
    j["borrow_index"] = Json((double)p.borrow_index / (double)INDEX_ONE);
    uint64_t value = p.value(a.lamports);
    j["utilization"] = Json(value ? (double)p.total_borrows / (double)value : 0.0);
    j["share_price"] = Json(p.total_shares ? (double)value / (double)p.total_shares : 1.0);
    return j;
}

}  // namespace

std::string Node::handle_http(const std::string& body) {
    Json resp = Json::object();
    resp["jsonrpc"] = "2.0";
    try {
        Json req = Json::parse(body);
        resp["id"] = req["id"];
        resp["result"] = rpc(req["method"].str(), req["params"]);
    } catch (const std::exception& e) {
        Json err = Json::object();
        err["code"] = Json(-32000);
        err["message"] = e.what();
        resp["error"] = err;
    }
    return resp.dump();
}

Json Node::rpc(const std::string& method, const Json& params) {
    if (method == "sendTransaction") {
        Transaction tx = Transaction::deserialize(from_hex(param(params, 0).str()));
        return b58(submit_transaction(tx));
    }
    if (method == "requestAirdrop") {
        if (!cfg_.faucet) throw Error("faucet not enabled on this node");
        Pubkey to = pubkey_from_b58(param(params, 0).str());
        uint64_t lamports = param(params, 1).u64();
        Hash bh = root_bank()->last_blockhash();
        // a zero-lamport transfer to a random key makes each airdrop transaction unique
        Pubkey nonce = Keypair::generate().pubkey();
        auto tx = Transaction::create(
            {system_ix::transfer(cfg_.faucet->pubkey(), to, lamports), system_ix::transfer(cfg_.faucet->pubkey(), nonce, 0)},
            {&*cfg_.faucet}, bh);
        return b58(submit_transaction(tx));
    }

    std::lock_guard<std::recursive_mutex> g(mu_);
    auto w = fork_weights();
    uint64_t head = fork_choice(w);
    auto bank_for = [&](const Json& p) {
        return commitment_of(p) == "finalized" ? forks_.at(root_).bank : forks_.at(head).bank;
    };

    if (method == "getHealth") return "ok";
    if (method == "getVersion") {
        Json j = Json::object();
        j["solbank-core"] = "0.1.0";
        j["sha256-backend"] = sb_sha256_backend();
        return j;
    }
    if (method == "getSlot") return Json(commitment_of(params) == "finalized" ? root_ : head);
    if (method == "getFinalizedSlot") return Json(root_);
    if (method == "getGenesisHash") return b58(g_.hash());
    if (method == "getTransactionCount") return Json(bank_for(params)->transaction_count());
    if (method == "getLatestBlockhash") {
        Json j = Json::object();
        j["blockhash"] = b58(forks_.at(root_).bank->last_blockhash());
        j["slot"] = Json(root_);
        return j;
    }
    if (method == "getBalance") return Json(bank_for(params)->balance(pubkey_from_b58(param(params, 0).str())));
    if (method == "getAccountInfo") {
        Pubkey k = pubkey_from_b58(param(params, 0).str());
        auto a = bank_for(params)->get_account(k);
        if (!a) return Json();
        Json j = Json::object();
        j["lamports"] = Json(a->lamports);
        j["owner"] = b58(a->owner);
        j["data"] = to_hex(a->data);
        return j;
    }
    if (method == "getSignatureStatus") {
        auto it = statuses_.find(signature_from_b58(param(params, 0).str()));
        if (it == statuses_.end()) return Json();
        Json j = Json::object();
        j["slot"] = Json(it->second.slot);
        j["err"] = it->second.err.empty() ? Json() : Json(it->second.err);
        j["confirmationStatus"] = it->second.slot <= root_ ? "finalized" : "processed";
        return j;
    }
    if (method == "getPool") {
        Pubkey k = pubkey_from_b58(param(params, 0).str());
        auto bank = bank_for(params);
        auto a = bank->get_account(k);
        if (!a) throw Error("pool not found");
        return pool_json(k, *a, bank->slot());
    }
    if (method == "getCustomer") {
        Pubkey pool = pubkey_from_b58(param(params, 0).str());
        Pubkey owner = pubkey_from_b58(param(params, 1).str());
        auto bank = bank_for(params);
        auto pa = bank->get_account(pool);
        if (!pa) throw Error("pool not found");
        auto p0 = PoolState::decode(pa->data);
        if (!p0) throw Error("not a pool account");
        PoolState p = p0->accrued(bank->slot());
        Pubkey addr = bank_ix::customer_address(pool, owner).first;
        auto ca = bank->get_account(addr);
        if (!ca) throw Error("customer account not found (run open-account first)");
        auto c = CustomerState::decode(ca->data);
        if (!c) throw Error("not a customer account");
        uint64_t debt = c->debt(p);
        unsigned __int128 max_debt = (unsigned __int128)c->collateral * 10000 / p.collateral_ratio_bps;
        Json j = Json::object();
        j["address"] = b58(addr);
        j["owner"] = b58(c->owner);
        j["pool"] = b58(c->pool);
        j["shares"] = Json(c->shares);
        j["deposit_value"] = Json(c->deposit_value(p, pa->lamports));
        j["collateral"] = Json(c->collateral);
        j["debt"] = Json(debt);
        j["available_to_borrow"] = Json((uint64_t)(max_debt > debt ? max_debt - debt : 0));
        j["healthy"] = Json(c->healthy(p));
        return j;
    }
    if (method == "getBlock") {
        uint64_t slot = param(params, 0).u64();
        auto it = block_store_.find(slot);
        if (it == block_store_.end()) return Json();
        Block b = Block::deserialize(it->second);
        Json j = Json::object();
        j["slot"] = Json(b.slot);
        j["parent_slot"] = Json(b.parent_slot);
        j["blockhash"] = b58(b.last_entry_hash());
        j["block_id"] = b58(b.id());
        j["bank_hash"] = b58(b.bank_hash);
        j["leader"] = b58(b.leader);
        j["entries"] = Json((uint64_t)b.entries.size());
        j["finalized"] = Json(slot <= root_);
        Json sigs = Json::array();
        for (auto& e : b.entries)
            for (auto& t : e.transactions) sigs.push_back(b58(t.id()));
        j["signatures"] = sigs;
        return j;
    }
    if (method == "getClusterNodes") {
        Json arr = Json::array();
        for (auto& v : g_.validators) {
            Json j = Json::object();
            j["identity"] = b58(v.identity);
            j["stake"] = Json(v.stake);
            j["gossip"] = v.gossip_addr;
            j["rpc"] = v.rpc_addr;
            auto it = latest_votes_.find(v.identity);
            j["last_vote_slot"] = it == latest_votes_.end() ? Json() : Json(it->second.slot);
            arr.push_back(j);
        }
        return arr;
    }
    if (method == "getLeaderSchedule") {
        uint64_t start = param(params, 0).is_null() ? current_slot() : param(params, 0).u64();
        uint64_t count = param(params, 1).is_null() ? 16 : std::min<uint64_t>(param(params, 1).u64(), 1000);
        Json arr = Json::array();
        for (uint64_t s = start; s < start + count; s++) {
            Json j = Json::object();
            j["slot"] = Json(s);
            j["leader"] = b58(g_.leader_for_slot(s));
            arr.push_back(j);
        }
        return arr;
    }
    if (method == "getStats") {
        Json j = Json::object();
        j["head_slot"] = Json(head);
        j["finalized_slot"] = Json(root_);
        j["clock_slot"] = Json(current_slot());
        j["live_forks"] = Json((uint64_t)forks_.size());
        j["orphans"] = Json((uint64_t)orphans_.size());
        j["transaction_count"] = Json(forks_.at(head).bank->transaction_count());
        {
            std::lock_guard<std::mutex> mg(mempool_mu_);
            j["mempool"] = Json((uint64_t)mempool_.size());
        }
        j["sha256_backend"] = sb_sha256_backend();
        return j;
    }
    throw Error("method not found: " + method);
}

}  // namespace sb
