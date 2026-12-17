#include "poh.hpp"

#include <atomic>
#include <thread>

extern "C" {
#include "sha256.h"
}

namespace sb {

void Entry::write(Writer& w) const {
    w.u64(num_hashes);
    w.fixed(hash);
    w.u32((uint32_t)transactions.size());
    for (auto& t : transactions) t.write(w);
}

Entry Entry::read(Reader& r) {
    Entry e;
    e.num_hashes = r.u64();
    e.hash = r.fixed<32>();
    uint32_t n = r.u32();
    if (n > 100000) throw Error("too many transactions in entry");
    for (uint32_t i = 0; i < n; i++) e.transactions.push_back(Transaction::read(r));
    return e;
}

Hash transactions_mixin(const std::vector<Transaction>& txs) {
    std::vector<Hash> leaves;
    for (auto& t : txs)
        for (auto& s : t.signatures) leaves.push_back(sha256(s.data(), s.size()));
    return merkle_root(leaves);
}

Hash next_hash(const Hash& start, uint64_t num_hashes, const std::vector<Transaction>& txs) {
    Hash h = start;
    if (txs.empty()) {
        sb_poh_hash_n(h.data(), num_hashes);
        return h;
    }
    if (num_hashes == 0) throw Error("entry with transactions needs num_hashes >= 1");
    sb_poh_hash_n(h.data(), num_hashes - 1);
    Hash mix = transactions_mixin(txs);
    return hashv({{h.data(), 32}, {mix.data(), 32}});
}

std::vector<Entry> Poh::record(std::vector<Transaction> txs) {
    std::vector<Entry> out;
    if (hashes_in_tick_ + 1 >= hashes_per_tick_) out.push_back(tick());
    Hash mix = transactions_mixin(txs);
    hash_ = hashv({{hash_.data(), 32}, {mix.data(), 32}});
    hashes_in_tick_++;
    Entry e{hashes_since_entry_ + 1, hash_, std::move(txs)};
    hashes_since_entry_ = 0;
    out.push_back(std::move(e));
    return out;
}

Entry Poh::tick() {
    uint64_t n = hashes_per_tick_ - hashes_in_tick_;
    sb_poh_hash_n(hash_.data(), n);
    Entry e{hashes_since_entry_ + n, hash_, {}};
    hashes_in_tick_ = 0;
    hashes_since_entry_ = 0;
    ticks_++;
    return e;
}

bool verify_entries(const Hash& start, const std::vector<Entry>& entries, unsigned threads) {
    if (entries.empty()) return true;
    if (threads == 0) threads = std::max(1u, std::thread::hardware_concurrency());
    threads = std::min<unsigned>(threads, (unsigned)entries.size());
    std::atomic<size_t> next{0};
    std::atomic<bool> ok{true};
    auto worker = [&] {
        for (size_t i; ok && (i = next++) < entries.size();) {
            const Hash& prev = i == 0 ? start : entries[i - 1].hash;
            try {
                if (next_hash(prev, entries[i].num_hashes, entries[i].transactions) != entries[i].hash) ok = false;
            } catch (...) {
                ok = false;
            }
        }
    };
    std::vector<std::thread> pool;
    for (unsigned t = 1; t < threads; t++) pool.emplace_back(worker);
    worker();
    for (auto& t : pool) t.join();
    return ok;
}

}  // namespace sb
