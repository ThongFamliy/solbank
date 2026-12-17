#pragma once
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>

#include "poh.hpp"
#include "programs.hpp"

namespace sb {

struct TxResult {
    enum Kind { Ok, Failed, Rejected } kind = Ok;
    std::string error;
    uint64_t fee = 0;
};

struct BankConfig {
    uint64_t fee_lamports_per_signature = 5000;
    size_t max_recent_blockhashes = 150;
};

// State of the ledger at one slot (accounts + replay-protection caches).
// Children are created from a frozen parent; each block is executed in its own Bank.
class Bank {
public:
    Bank(std::map<Pubkey, Account> accounts, const Hash& genesis_hash, BankConfig cfg);
    static std::shared_ptr<Bank> new_from_parent(const Bank& parent, uint64_t slot, const Pubkey& collector);

    uint64_t slot() const { return slot_; }
    uint64_t parent_slot() const { return parent_slot_; }
    bool frozen() const { return frozen_; }
    const Hash& hash() const { return bank_hash_; }
    const Hash& last_blockhash() const { return blockhashes_.back(); }
    uint64_t transaction_count() const { return tx_count_; }
    const BankConfig& config() const { return cfg_; }
    const std::map<Pubkey, Account>& accounts() const { return accounts_; }

    std::optional<Account> get_account(const Pubkey& k) const;
    uint64_t balance(const Pubkey& k) const;
    bool is_blockhash_valid(const Hash& h) const;
    bool has_signature(const Signature& s) const { return status_cache_.count(s) > 0; }

    // Executes a batch with sequential semantics. Non-conflicting transactions (disjoint write
    // locks) are grouped and their signatures verified / programs executed in parallel.
    std::vector<TxResult> process_transactions(const std::vector<Transaction>& txs, bool verify_sigs = true);

    // Credits fees to the leader, records the blockhash and computes the bank hash.
    const Hash& freeze(const Hash& last_entry_hash);
    Hash accounts_hash() const;

private:
    Bank() = default;
    TxResult precheck(const Transaction& tx, bool sig_ok) const;
    TxResult execute(const Transaction& tx, std::vector<KeyedAccount>& accts) const;

    uint64_t slot_ = 0;
    uint64_t parent_slot_ = 0;
    Hash parent_hash_{};
    Hash bank_hash_{};
    bool frozen_ = false;
    BankConfig cfg_;
    Pubkey collector_{};
    uint64_t collected_fees_ = 0;
    uint64_t tx_count_ = 0;
    uint64_t signature_count_ = 0;
    std::map<Pubkey, Account> accounts_;
    std::deque<Hash> blockhashes_;
    std::map<Signature, uint64_t> status_cache_;
};

}  // namespace sb
