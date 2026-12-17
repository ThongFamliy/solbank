#include "bank.hpp"

#include <atomic>
#include <set>
#include <thread>

namespace sb {

Bank::Bank(std::map<Pubkey, Account> accounts, const Hash& genesis_hash, BankConfig cfg)
    : cfg_(cfg), accounts_(std::move(accounts)) {
    blockhashes_.push_back(genesis_hash);
    parent_hash_ = genesis_hash;
    Hash ah = accounts_hash();
    bank_hash_ = hashv({{genesis_hash.data(), 32}, {ah.data(), 32}});
    frozen_ = true;
}

std::shared_ptr<Bank> Bank::new_from_parent(const Bank& parent, uint64_t slot, const Pubkey& collector) {
    if (!parent.frozen_) throw Error("parent bank not frozen");
    if (slot <= parent.slot_) throw Error("child slot must be greater than parent slot");
    std::shared_ptr<Bank> b(new Bank());
    b->slot_ = slot;
    b->parent_slot_ = parent.slot_;
    b->parent_hash_ = parent.bank_hash_;
    b->cfg_ = parent.cfg_;
    b->collector_ = collector;
    b->tx_count_ = parent.tx_count_;
    b->accounts_ = parent.accounts_;
    b->blockhashes_ = parent.blockhashes_;
    for (auto& [sig, s] : parent.status_cache_)
        if (s + 2 * parent.cfg_.max_recent_blockhashes >= slot) b->status_cache_.emplace(sig, s);
    return b;
}

std::optional<Account> Bank::get_account(const Pubkey& k) const {
    auto it = accounts_.find(k);
    if (it == accounts_.end()) return std::nullopt;
    return it->second;
}

uint64_t Bank::balance(const Pubkey& k) const {
    auto it = accounts_.find(k);
    return it == accounts_.end() ? 0 : it->second.lamports;
}

bool Bank::is_blockhash_valid(const Hash& h) const {
    for (auto& b : blockhashes_)
        if (b == h) return true;
    return false;
}

TxResult Bank::precheck(const Transaction& tx, bool sig_ok) const {
    TxResult r;
    r.kind = TxResult::Rejected;
    try {
        tx.sanitize();
    } catch (const Error& e) {
        r.error = std::string("sanitize: ") + e.what();
        return r;
    }
    if (!sig_ok) { r.error = "signature verification failed"; return r; }
    if (!is_blockhash_valid(tx.message.recent_blockhash)) { r.error = "blockhash not found"; return r; }
    if (has_signature(tx.id())) { r.error = "already processed"; return r; }
    for (auto& ix : tx.message.instructions) {
        const Pubkey& p = tx.message.account_keys[ix.program_id_index];
        if (p != SYSTEM_PROGRAM_ID && p != bank_program_id()) { r.error = "unknown program"; return r; }
    }
    r.kind = TxResult::Ok;
    r.fee = cfg_.fee_lamports_per_signature * tx.signatures.size();
    return r;
}

static bool account_empty(const Account& a) {
    return a.lamports == 0 && a.data.empty() && a.owner == SYSTEM_PROGRAM_ID;
}

TxResult Bank::execute(const Transaction& tx, std::vector<KeyedAccount>& accts) const {
    TxResult r;
    r.fee = cfg_.fee_lamports_per_signature * tx.signatures.size();
    Account& payer = accts[0].account;
    if (payer.owner != SYSTEM_PROGRAM_ID || payer.lamports < r.fee) {
        r.kind = TxResult::Rejected;
        r.error = "insufficient funds for fee";
        return r;
    }
    payer.lamports -= r.fee;
    std::vector<KeyedAccount> after_fee = accts;

    try {
        for (auto& ix : tx.message.instructions) {
            const Pubkey& program = tx.message.account_keys[ix.program_id_index];
            InvokeContext ctx{slot_, program, {}, ix.data};
            std::set<uint8_t> seen;
            for (auto idx : ix.accounts) {
                if (!seen.insert(idx).second) throw ProgramError("account referenced twice");
                ctx.accounts.push_back(&accts[idx]);
            }
            std::vector<KeyedAccount> pre;
            for (auto* a : ctx.accounts) pre.push_back(*a);

            if (program == SYSTEM_PROGRAM_ID) process_system_instruction(ctx);
            else process_bank_instruction(ctx);

            // Runtime invariants (simplified Solana account rules).
            unsigned __int128 sum_pre = 0, sum_post = 0;
            for (size_t i = 0; i < pre.size(); i++) {
                const Account& a0 = pre[i].account;
                const Account& a1 = ctx.accounts[i]->account;
                sum_pre += a0.lamports;
                sum_post += a1.lamports;
                if (a0 == a1) continue;
                if (!pre[i].is_writable) throw ProgramError("instruction modified a read-only account");
                bool owned = a0.owner == program;
                bool uninit = a0.owner == SYSTEM_PROGRAM_ID && a0.data.empty() && a0.lamports == 0;
                if (a1.lamports < a0.lamports && !owned && !(pre[i].is_signer && a0.owner == SYSTEM_PROGRAM_ID))
                    throw ProgramError("instruction spent lamports of an account it does not own");
                if (a1.owner != a0.owner && !owned && !(uninit && a1.owner == program))
                    throw ProgramError("instruction changed the owner of an account it does not own");
                if (a1.data != a0.data && !owned && !(uninit && a1.owner == program))
                    throw ProgramError("instruction modified data of an account it does not own");
            }
            if (sum_pre != sum_post) throw ProgramError("lamports not balanced");
        }
        r.kind = TxResult::Ok;
    } catch (const std::exception& e) {
        accts = std::move(after_fee);
        r.kind = TxResult::Failed;
        r.error = e.what();
    }
    return r;
}

std::vector<TxResult> Bank::process_transactions(const std::vector<Transaction>& txs, bool verify_sigs) {
    if (frozen_) throw Error("bank is frozen");
    const size_t n = txs.size();
    std::vector<TxResult> results(n);

    // Stage 1: parallel signature verification.
    std::vector<char> sig_ok(n, 1);
    if (verify_sigs && n > 0) {
        std::atomic<size_t> next{0};
        auto worker = [&] {
            for (size_t i; (i = next++) < n;) {
                try {
                    sig_ok[i] = txs[i].verify_signatures();
                } catch (...) {
                    sig_ok[i] = 0;
                }
            }
        };
        unsigned t = std::min<unsigned>(std::max(1u, std::thread::hardware_concurrency()), (unsigned)n);
        std::vector<std::thread> pool;
        for (unsigned i = 1; i < t; i++) pool.emplace_back(worker);
        worker();
        for (auto& th : pool) th.join();
    }

    // Stage 2: lock-based scheduling into conflict-free groups, preserving order.
    std::set<Signature> batch_sigs;
    size_t i = 0;
    while (i < n) {
        std::set<Pubkey> wlocks, rlocks;
        std::vector<size_t> group;
        for (; i < n; i++) {
            results[i] = precheck(txs[i], sig_ok[i]);
            if (results[i].kind == TxResult::Ok && !batch_sigs.insert(txs[i].id()).second) {
                results[i] = {TxResult::Rejected, "duplicate transaction in batch", 0};
            }
            if (results[i].kind != TxResult::Ok) continue;
            const Message& m = txs[i].message;
            bool conflict = false;
            for (size_t k = 0; k < m.account_keys.size() && !conflict; k++) {
                const Pubkey& key = m.account_keys[k];
                if (m.is_writable(k)) conflict = wlocks.count(key) || rlocks.count(key);
                else conflict = wlocks.count(key) > 0;
            }
            if (conflict && !group.empty()) {
                batch_sigs.erase(txs[i].id());
                break;  // re-examine this tx in the next group
            }
            for (size_t k = 0; k < m.account_keys.size(); k++)
                (m.is_writable(k) ? wlocks : rlocks).insert(m.account_keys[k]);
            group.push_back(i);
        }

        // Stage 3: load, execute in parallel, commit in order.
        std::vector<std::vector<KeyedAccount>> loaded(group.size());
        for (size_t g = 0; g < group.size(); g++) {
            const Message& m = txs[group[g]].message;
            for (size_t k = 0; k < m.account_keys.size(); k++) {
                auto it = accounts_.find(m.account_keys[k]);
                loaded[g].push_back({m.account_keys[k], it == accounts_.end() ? Account{} : it->second,
                                     m.is_signer(k), m.is_writable(k)});
            }
        }
        std::atomic<size_t> next{0};
        auto worker = [&] {
            for (size_t g; (g = next++) < group.size();) results[group[g]] = execute(txs[group[g]], loaded[g]);
        };
        unsigned t = std::min<unsigned>(std::max(1u, std::thread::hardware_concurrency()), (unsigned)group.size());
        if (group.size() < 8) t = 1;
        std::vector<std::thread> pool;
        for (unsigned w = 1; w < t; w++) pool.emplace_back(worker);
        worker();
        for (auto& th : pool) th.join();

        for (size_t g = 0; g < group.size(); g++) {
            size_t idx = group[g];
            if (results[idx].kind == TxResult::Rejected) continue;
            for (auto& ka : loaded[g]) {
                if (!ka.is_writable) continue;
                if (account_empty(ka.account)) accounts_.erase(ka.key);
                else accounts_[ka.key] = ka.account;
            }
            collected_fees_ += results[idx].fee;
            signature_count_ += txs[idx].signatures.size();
            tx_count_++;
            status_cache_.emplace(txs[idx].id(), slot_);
        }
    }
    return results;
}

const Hash& Bank::freeze(const Hash& last_entry_hash) {
    if (frozen_) throw Error("bank already frozen");
    if (collected_fees_) accounts_[collector_].lamports += collected_fees_;
    blockhashes_.push_back(last_entry_hash);
    while (blockhashes_.size() > cfg_.max_recent_blockhashes) blockhashes_.pop_front();
    Hash ah = accounts_hash();
    uint64_t sc = signature_count_;
    bank_hash_ = hashv({{parent_hash_.data(), 32}, {ah.data(), 32}, {last_entry_hash.data(), 32}, {&sc, 8},
                        {&slot_, 8}});
    frozen_ = true;
    return bank_hash_;
}

Hash Bank::accounts_hash() const {
    std::vector<Hash> leaves;
    leaves.reserve(accounts_.size());
    for (auto& [k, a] : accounts_) {
        Hash dh = sha256(a.data);
        leaves.push_back(hashv({{k.data(), 32}, {&a.lamports, 8}, {a.owner.data(), 32}, {dh.data(), 32}}));
    }
    return merkle_root(leaves);
}

}  // namespace sb
