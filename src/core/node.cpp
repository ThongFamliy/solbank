#include "node.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <iostream>

extern "C" {
#include "sha256.h"
}

namespace sb {

static constexpr uint64_t LOCKOUT_SLOTS = 16;
static constexpr size_t MAX_MEMPOOL = 100000;
static constexpr size_t MAX_TXS_PER_ENTRY = 1000;

Node::Node(NodeConfig cfg) : cfg_(std::move(cfg)), g_(cfg_.genesis) {
    self_index_ = g_.validator_index(cfg_.identity.pubkey());
    if (self_index_ < 0) throw Error("identity " + b58(cfg_.identity.pubkey()) + " is not a validator in genesis");
    total_stake_ = g_.total_stake();
    for (auto& v : g_.validators) stakes_[v.identity] = v.stake;

    ForkNode genesis;
    genesis.id = g_.hash();
    genesis.bank = g_.create_bank();
    genesis.block.leader = Pubkey{};
    forks_[0] = std::move(genesis);
    root_ = 0;

    std::vector<std::string> peers;
    for (auto& v : g_.validators) peers.push_back(v.gossip_addr);
    uint16_t gossip_port = split_host_port(g_.validators[self_index_].gossip_addr).second;
    net_ = std::make_unique<Network>(gossip_port, peers, (size_t)self_index_,
                                     [this](MsgType t, Bytes b) { on_message(t, std::move(b)); });
    uint16_t rpc_port = cfg_.rpc_port ? *cfg_.rpc_port : split_host_port(g_.validators[self_index_].rpc_addr).second;
    http_ = std::make_unique<HttpServer>(rpc_port, [this](const std::string& m, const std::string& path,
                                                          const std::string& body) {
        if (m == "GET") return std::string("{\"status\":\"ok\"}");
        return handle_http(body);
    });
}

Node::~Node() { stop(); }

uint64_t Node::now_ms() const {
    return (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

uint64_t Node::current_slot() const {
    uint64_t now = now_ms();
    if (now < g_.creation_time_ms) return 0;
    return (now - g_.creation_time_ms) / g_.slot_ms;
}

void Node::log(const std::string& msg) {
    if (!cfg_.verbose) return;
    auto now = std::chrono::system_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    time_t t = (time_t)(ms / 1000);
    tm lt;
    localtime_r(&t, &lt);
    char ts[32];
    strftime(ts, sizeof ts, "%H:%M:%S", &lt);
    std::lock_guard<std::mutex> g(log_mu_);
    fprintf(stderr, "[%s.%03d] [v%d] %s\n", ts, (int)(ms % 1000), self_index_, msg.c_str());
}

static std::string short_hash(const Hash& h) { return b58(h).substr(0, 8); }

// ------------------------------------------------------------------------------------ lifecycle

void Node::start() {
    if (!cfg_.ledger_dir.empty()) {
        mkdir(cfg_.ledger_dir.c_str(), 0755);
        std::string path = cfg_.ledger_dir + "/ledger.bin";
        std::ifstream in(path, std::ios::binary);
        size_t n = 0;
        while (in) {
            uint32_t len;
            if (!in.read((char*)&len, 4)) break;
            Bytes b(len);
            if (!in.read((char*)b.data(), len)) break;
            on_block(Block::deserialize(b), true);
            n++;
        }
        if (n) log("restored " + std::to_string(n) + " rooted blocks from ledger, root=" + std::to_string(root_));
        ledger_.open(path, std::ios::binary | std::ios::app);
    }
    log(std::string("identity ") + b58(cfg_.identity.pubkey()) + ", stake " + std::to_string(stakes_[cfg_.identity.pubkey()]) +
        "/" + std::to_string(total_stake_) + ", sha256 backend: " + sb_sha256_backend());
    if (now_ms() > g_.creation_time_ms && current_slot() > root_ + g_.leader_slots_per_rotation)
        sync_until_ms_ = now_ms() + 2 * g_.leader_slots_per_rotation * g_.slot_ms;
    running_ = true;
    net_->start();
    http_->start();
    main_thread_ = std::thread([this] { main_loop(); });
}

void Node::stop() {
    if (!running_.exchange(false)) return;
    inbox_cv_.notify_all();
    if (main_thread_.joinable()) main_thread_.join();
    http_->stop();
    net_->stop();
}

uint64_t Node::root_slot() {
    std::lock_guard<std::recursive_mutex> g(mu_);
    return root_;
}

uint64_t Node::head_slot() {
    std::lock_guard<std::recursive_mutex> g(mu_);
    auto w = fork_weights();
    return fork_choice(w);
}

std::shared_ptr<Bank> Node::head_bank() {
    std::lock_guard<std::recursive_mutex> g(mu_);
    auto w = fork_weights();
    return forks_.at(fork_choice(w)).bank;
}

std::shared_ptr<Bank> Node::root_bank() {
    std::lock_guard<std::recursive_mutex> g(mu_);
    return forks_.at(root_).bank;
}

// ------------------------------------------------------------------------------------ messaging

void Node::on_message(MsgType t, Bytes payload) {
    if (t == MsgType::Transaction) {
        Transaction tx = Transaction::deserialize(payload);
        tx.sanitize();
        std::lock_guard<std::mutex> g(mempool_mu_);
        if (mempool_.size() < MAX_MEMPOOL) mempool_.emplace(tx.id(), std::move(tx));
        return;
    }
    {
        std::lock_guard<std::mutex> g(inbox_mu_);
        inbox_.emplace_back(t, std::move(payload));
    }
    inbox_cv_.notify_one();
}

void Node::process_inbox(int wait_ms) {
    std::deque<std::pair<MsgType, Bytes>> msgs;
    {
        std::unique_lock<std::mutex> lk(inbox_mu_);
        if (inbox_.empty() && wait_ms > 0)
            inbox_cv_.wait_for(lk, std::chrono::milliseconds(wait_ms), [&] { return !inbox_.empty() || !running_; });
        msgs.swap(inbox_);
    }
    for (auto& [t, payload] : msgs) {
        try {
            if (t == MsgType::Block) on_block(Block::deserialize(payload), false);
            else if (t == MsgType::Vote) on_vote(Vote::deserialize(payload));
            else if (t == MsgType::RepairRequest) on_repair_request(payload);
        } catch (const std::exception& e) {
            log(std::string("bad message: ") + e.what());
        }
    }
}

Signature Node::submit_transaction(const Transaction& tx) {
    tx.sanitize();
    if (!tx.verify_signatures()) throw Error("transaction signature verification failed");
    {
        std::lock_guard<std::mutex> g(mempool_mu_);
        if (mempool_.size() >= MAX_MEMPOOL) throw Error("mempool full");
        mempool_.emplace(tx.id(), tx);
    }
    net_->broadcast(MsgType::Transaction, tx.serialize());
    return tx.id();
}

std::vector<Transaction> Node::take_mempool(const Bank& bank, size_t max) {
    std::vector<Transaction> out;
    std::lock_guard<std::mutex> g(mempool_mu_);
    for (auto it = mempool_.begin(); it != mempool_.end() && out.size() < max;) {
        if (bank.has_signature(it->first) || !bank.is_blockhash_valid(it->second.message.recent_blockhash)) {
            it = mempool_.erase(it);
            continue;
        }
        out.push_back(std::move(it->second));
        it = mempool_.erase(it);
    }
    return out;
}

// ------------------------------------------------------------------------------------ replay

void Node::on_block(Block b, bool from_ledger) {
    std::lock_guard<std::recursive_mutex> g(mu_);
    if (b.slot <= root_ || forks_.count(b.slot)) return;
    if (b.slot <= b.parent_slot) return;
    if (!b.verify_signature() || g_.leader_for_slot(b.slot) != b.leader) {
        log("rejected block for slot " + std::to_string(b.slot) + ": bad leader signature");
        return;
    }
    if (!from_ledger && b.slot > current_slot() + 2) return;  // too far in the future
    if (!forks_.count(b.parent_slot)) {
        if (from_ledger) throw Error("ledger is not contiguous at slot " + std::to_string(b.slot));
        if (b.parent_slot > root_) {
            uint64_t parent = b.parent_slot;
            orphans_[b.slot] = std::move(b);
            request_repair(parent);
        }
        return;
    }
    uint64_t slot = b.slot;
    std::string why;
    if (!replay(b, why)) {
        if (from_ledger) throw Error("ledger block " + std::to_string(slot) + " failed replay: " + why);
        log("slot " + std::to_string(slot) + " marked dead: " + why);
    }
    if (from_ledger) {
        set_root(slot, false);
        return;
    }
    std::vector<uint64_t> ready;
    for (auto& [s, ob] : orphans_)
        if (ob.parent_slot == slot) ready.push_back(s);
    for (uint64_t s : ready) {
        auto it = orphans_.find(s);
        if (it == orphans_.end()) continue;  // pruned by a root advance during recursion
        Block ob = std::move(it->second);
        orphans_.erase(it);
        on_block(std::move(ob), false);
    }
    if (forks_.count(slot)) after_new_block(slot);
}

bool Node::replay(const Block& b, std::string& why) {
    ForkNode& parent = forks_.at(b.parent_slot);
    auto fail = [&](const std::string& reason) {
        why = reason;
        insert_fork(b, nullptr, true);
        return false;
    };
    if (parent.dead) return fail("parent is dead");
    if (b.parent_id != parent.id) return fail("parent id mismatch");
    if (b.entries.empty() || !b.entries.back().is_tick()) return fail("block must end with a tick");

    uint64_t ticks = 0, hashes = 0;
    for (auto& e : b.entries) {
        hashes += e.num_hashes;
        if (e.is_tick()) {
            if (hashes != g_.hashes_per_tick) return fail("invalid hashes per tick");
            hashes = 0;
            ticks++;
        }
    }
    if (ticks != g_.ticks_per_slot) return fail("invalid tick count");
    if (!verify_entries(parent.bank->last_blockhash(), b.entries)) return fail("PoH verification failed");

    auto bank = Bank::new_from_parent(*parent.bank, b.slot, b.leader);
    std::vector<std::pair<Signature, std::string>> results;
    for (auto& e : b.entries) {
        if (e.transactions.empty()) continue;
        auto res = bank->process_transactions(e.transactions);
        for (size_t i = 0; i < res.size(); i++) {
            if (res[i].kind == TxResult::Rejected) return fail("invalid transaction: " + res[i].error);
            results.emplace_back(e.transactions[i].id(), res[i].error);
        }
    }
    bank->freeze(b.last_entry_hash());
    if (bank->hash() != b.bank_hash) return fail("bank hash mismatch");

    insert_fork(b, bank, false);
    for (auto& [sig, err] : results) {
        statuses_[sig] = {b.slot, err};
        slot_sigs_[b.slot].push_back(sig);
    }
    {
        std::lock_guard<std::mutex> g(mempool_mu_);
        for (auto& r : results) mempool_.erase(r.first);
    }
    return true;
}

void Node::insert_fork(Block b, std::shared_ptr<Bank> bank, bool dead) {
    uint64_t slot = b.slot;
    ForkNode n;
    n.id = b.id();
    n.bank = std::move(bank);
    n.dead = dead;
    if (!dead) block_store_[slot] = b.serialize();
    n.block = std::move(b);
    forks_.at(n.block.parent_slot).children.push_back(slot);
    forks_[slot] = std::move(n);
}

void Node::after_new_block(uint64_t slot) {
    const ForkNode& n = forks_.at(slot);
    if (!n.dead) {
        log("replayed slot " + std::to_string(slot) + " (parent " + std::to_string(n.block.parent_slot) + ", " +
            std::to_string(n.block.transaction_count()) + " txs, bank " + short_hash(n.bank->hash()) + ")");
    }
    maybe_vote();
    update_root();
}

// ------------------------------------------------------------------------------------ consensus

std::map<uint64_t, uint64_t> Node::fork_weights() {
    std::map<uint64_t, uint64_t> w;
    for (auto& [voter, v] : latest_votes_) {
        auto it = forks_.find(v.slot);
        if (it == forks_.end() || it->second.dead || it->second.id != v.block_id) continue;
        uint64_t stake = stakes_[voter];
        uint64_t s = v.slot;
        for (;;) {
            w[s] += stake;
            if (s == root_) break;
            s = forks_.at(s).block.parent_slot;
        }
    }
    return w;
}

uint64_t Node::fork_choice(const std::map<uint64_t, uint64_t>& w) {
    uint64_t s = root_;
    for (;;) {
        std::optional<uint64_t> best;
        uint64_t best_w = 0;
        for (uint64_t c : forks_.at(s).children) {
            if (forks_.at(c).dead) continue;
            auto it = w.find(c);
            uint64_t cw = it == w.end() ? 0 : it->second;
            if (!best || cw > best_w || (cw == best_w && c < *best)) {
                best = c;
                best_w = cw;
            }
        }
        if (!best) return s;
        s = *best;
    }
}

bool Node::is_ancestor(uint64_t ancestor, uint64_t slot) {
    while (slot > ancestor) {
        auto it = forks_.find(slot);
        if (it == forks_.end() || slot == root_) return false;
        slot = it->second.block.parent_slot;
    }
    return slot == ancestor;
}

void Node::maybe_vote() {
    auto w = fork_weights();
    uint64_t head = fork_choice(w);
    if (head == 0 || head <= last_vote_slot_) return;
    bool allowed = last_vote_slot_ <= root_ || is_ancestor(last_vote_slot_, head) ||
                   head >= last_vote_slot_ + LOCKOUT_SLOTS;
    if (!allowed) return;
    Vote v = Vote::create(head, forks_.at(head).id, cfg_.identity);
    last_vote_slot_ = head;
    latest_votes_[v.voter] = v;
    net_->broadcast(MsgType::Vote, v.serialize());
    update_root();
}

void Node::on_vote(const Vote& v) {
    if (!stakes_.count(v.voter) || !v.verify()) return;
    std::lock_guard<std::recursive_mutex> g(mu_);
    auto it = latest_votes_.find(v.voter);
    if (it != latest_votes_.end() && it->second.slot >= v.slot) return;
    latest_votes_[v.voter] = v;
    update_root();
    maybe_vote();
}

void Node::update_root() {
    auto w = fork_weights();
    uint64_t s = root_;
    for (bool moved = true; moved;) {
        moved = false;
        for (uint64_t c : forks_.at(s).children) {
            auto it = w.find(c);
            if (!forks_.at(c).dead && it != w.end() && (unsigned __int128)it->second * 3 > (unsigned __int128)total_stake_ * 2) {
                s = c;
                moved = true;
                break;
            }
        }
    }
    if (s != root_) set_root(s, true);
}

void Node::set_root(uint64_t new_root, bool persist) {
    std::vector<uint64_t> path;
    for (uint64_t s = new_root; s != root_; s = forks_.at(s).block.parent_slot) path.push_back(s);
    std::reverse(path.begin(), path.end());
    if (persist && ledger_.is_open()) {
        for (uint64_t s : path) {
            const Bytes& b = block_store_.at(s);
            uint32_t len = (uint32_t)b.size();
            ledger_.write((const char*)&len, 4);
            ledger_.write((const char*)b.data(), len);
        }
        ledger_.flush();
    }

    std::set<uint64_t> keep{new_root};
    std::vector<uint64_t> stack{new_root};
    while (!stack.empty()) {
        uint64_t s = stack.back();
        stack.pop_back();
        for (uint64_t c : forks_.at(s).children)
            if (keep.insert(c).second) stack.push_back(c);
    }
    std::set<uint64_t> rooted(path.begin(), path.end());
    for (auto it = forks_.begin(); it != forks_.end();) {
        uint64_t s = it->first;
        if (keep.count(s)) { ++it; continue; }
        if (!rooted.count(s) && s != root_) {
            block_store_.erase(s);
            for (auto& sig : slot_sigs_[s]) {
                auto st = statuses_.find(sig);
                if (st != statuses_.end() && st->second.slot == s) statuses_.erase(st);
            }
        }
        slot_sigs_.erase(s);
        it = forks_.erase(it);
    }
    root_ = new_root;
    for (auto it = orphans_.begin(); it != orphans_.end();)
        it = it->first <= root_ ? orphans_.erase(it) : std::next(it);
    if (persist)
        log("ROOT -> slot " + std::to_string(root_) + " (finalized by >2/3 stake, " +
            std::to_string(forks_.at(root_).bank->transaction_count()) + " txs total)");
}

void Node::request_repair(uint64_t slot) {
    uint64_t now = now_ms();
    auto& last = repair_requested_ms_[slot];
    if (now - last < 300) return;
    last = now;
    Writer w;
    w.u32((uint32_t)self_index_);
    w.u64(slot);
    net_->broadcast(MsgType::RepairRequest, w.buf);
}

void Node::on_repair_request(const Bytes& payload) {
    Reader r(payload);
    uint32_t requester = r.u32();
    uint64_t slot = r.u64();
    std::lock_guard<std::recursive_mutex> g(mu_);
    auto it = block_store_.find(slot);
    if (it != block_store_.end()) net_->send_to(requester, MsgType::Block, it->second);
}

// ------------------------------------------------------------------------------------ leader

void Node::produce_block(uint64_t slot) {
    const uint64_t slot_start = g_.creation_time_ms + slot * g_.slot_ms;
    // Give the previous leader a moment to deliver its block so we build on top of it.
    if (slot > 0 && g_.leader_for_slot(slot - 1) != cfg_.identity.pubkey()) {
        while (now_ms() < slot_start + g_.slot_ms / 4 && head_slot() < slot - 1 && running_) process_inbox(5);
    }

    std::shared_ptr<Bank> parent_bank;
    uint64_t parent_slot;
    Hash parent_id;
    {
        std::lock_guard<std::recursive_mutex> g(mu_);
        auto w = fork_weights();
        parent_slot = fork_choice(w);
        if (parent_slot >= slot) return;
        parent_bank = forks_.at(parent_slot).bank;
        parent_id = forks_.at(parent_slot).id;
    }

    auto bank = Bank::new_from_parent(*parent_bank, slot, cfg_.identity.pubkey());
    Poh poh(parent_bank->last_blockhash(), g_.hashes_per_tick);
    std::vector<Entry> entries;
    std::vector<std::pair<Signature, std::string>> results;
    const uint64_t produce_ms = g_.slot_ms * 6 / 10;
    for (uint32_t t = 0; t < g_.ticks_per_slot; t++) {
        auto txs = take_mempool(*bank, MAX_TXS_PER_ENTRY);
        if (!txs.empty()) {
            auto res = bank->process_transactions(txs);
            std::vector<Transaction> included;
            for (size_t i = 0; i < txs.size(); i++) {
                if (res[i].kind == TxResult::Rejected) continue;
                results.emplace_back(txs[i].id(), res[i].error);
                included.push_back(std::move(txs[i]));
            }
            if (!included.empty())
                for (auto& e : poh.record(std::move(included))) entries.push_back(std::move(e));
        }
        entries.push_back(poh.tick());
        uint64_t deadline = slot_start + (t + 1) * produce_ms / g_.ticks_per_slot;
        while (running_ && now_ms() < deadline) process_inbox((int)std::min<uint64_t>(deadline - now_ms(), 20));
    }
    bank->freeze(poh.hash());

    Block b;
    b.slot = slot;
    b.parent_slot = parent_slot;
    b.parent_id = parent_id;
    b.entries = std::move(entries);
    b.bank_hash = bank->hash();
    b.sign(cfg_.identity);

    std::lock_guard<std::recursive_mutex> g(mu_);
    if (!forks_.count(parent_slot) || forks_.count(slot)) return;  // parent pruned meanwhile
    Bytes wire = b.serialize();
    size_t ntx = b.transaction_count();
    insert_fork(std::move(b), bank, false);
    for (auto& [sig, err] : results) {
        statuses_[sig] = {slot, err};
        slot_sigs_[slot].push_back(sig);
    }
    net_->broadcast(MsgType::Block, wire);
    log("LEADER produced slot " + std::to_string(slot) + " on parent " + std::to_string(parent_slot) + " with " +
        std::to_string(ntx) + " txs, bank " + short_hash(bank->hash()));
    maybe_vote();
    update_root();
}

bool Node::catching_up() {
    // A restarted validator must not extend its stale fork before syncing with the cluster.
    std::lock_guard<std::recursive_mutex> g(mu_);
    return now_ms() < sync_until_ms_ || !orphans_.empty();
}

void Node::main_loop() {
    uint64_t last_produced = 0;
    uint64_t last_repair = 0;
    while (running_) {
        try {
            if (now_ms() < g_.creation_time_ms) {
                process_inbox(20);
                continue;
            }
            uint64_t s = current_slot();
            if (s > last_produced && g_.leader_for_slot(s) == cfg_.identity.pubkey() && !catching_up()) {
                last_produced = s;
                produce_block(s);
                continue;
            }
            process_inbox(10);
            if (now_ms() - last_repair > 300) {
                last_repair = now_ms();
                std::lock_guard<std::recursive_mutex> g(mu_);
                if (!orphans_.empty()) {
                    uint64_t p = orphans_.begin()->second.parent_slot;
                    if (!forks_.count(p) && p > root_) request_repair(p);
                }
            }
        } catch (const std::exception& e) {
            log(std::string("error in main loop: ") + e.what());
        }
    }
}

}  // namespace sb
