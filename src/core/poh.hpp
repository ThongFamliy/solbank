#pragma once
#include <vector>

#include "transaction.hpp"

namespace sb {

// A PoH entry: `num_hashes` sequential SHA-256 steps since the previous entry.
// Entries with transactions mix the merkle root of their signatures into the last step.
struct Entry {
    uint64_t num_hashes = 0;
    Hash hash{};
    std::vector<Transaction> transactions;

    bool is_tick() const { return transactions.empty(); }
    void write(Writer& w) const;
    static Entry read(Reader& r);
};

Hash transactions_mixin(const std::vector<Transaction>& txs);
Hash next_hash(const Hash& start, uint64_t num_hashes, const std::vector<Transaction>& txs);

// PoH generator used by the leader.
class Poh {
public:
    Poh(const Hash& start, uint64_t hashes_per_tick) : hash_(start), hashes_per_tick_(hashes_per_tick) {}
    // Records transactions as a new entry. Ticks first if the current tick has no room left.
    std::vector<Entry> record(std::vector<Transaction> txs);
    Entry tick();
    const Hash& hash() const { return hash_; }
    uint64_t tick_count() const { return ticks_; }

private:
    Hash hash_;
    uint64_t hashes_per_tick_;
    uint64_t hashes_in_tick_ = 0;
    uint64_t hashes_since_entry_ = 0;
    uint64_t ticks_ = 0;
};

// Verifies a PoH chain of entries starting at `start` (multi-threaded, one task per entry).
bool verify_entries(const Hash& start, const std::vector<Entry>& entries, unsigned threads = 0);

}  // namespace sb
