#pragma once
#include <atomic>
#include <condition_variable>
#include <deque>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <thread>

#include "block.hpp"
#include "genesis.hpp"
#include "json.hpp"
#include "net.hpp"

namespace sb {

struct NodeConfig {
    GenesisConfig genesis;
    Keypair identity = Keypair::generate();
    std::string ledger_dir;               // empty = in-memory only
    std::optional<Keypair> faucet;        // enables requestAirdrop
    std::optional<uint16_t> rpc_port;     // overrides genesis rpc address
    bool verbose = true;
};

// A validator: produces blocks in its leader slots, replays/verifies everyone else's blocks,
// votes on the heaviest fork and roots (finalizes) blocks that reach a 2/3 stake supermajority.
class Node {
public:
    explicit Node(NodeConfig cfg);
    ~Node();
    void start();
    void stop();

    Json rpc(const std::string& method, const Json& params);
    std::string handle_http(const std::string& body);

    uint64_t root_slot();
    uint64_t head_slot();
    std::shared_ptr<Bank> head_bank();
    std::shared_ptr<Bank> root_bank();
    // Inject a transaction as if it came from RPC (adds to mempool and gossips it).
    Signature submit_transaction(const Transaction& tx);

private:
    struct ForkNode {
        Block block;
        Hash id{};
        std::shared_ptr<Bank> bank;
        bool dead = false;
        std::vector<uint64_t> children;
    };
    struct TxStatus {
        uint64_t slot;
        std::string err;
    };

    uint64_t now_ms() const;
    uint64_t current_slot() const;
    void log(const std::string& msg);

    void main_loop();
    bool catching_up();
    void process_inbox(int wait_ms);
    void on_message(MsgType t, Bytes payload);
    void on_block(Block b, bool from_ledger);
    void on_vote(const Vote& v);
    void on_repair_request(const Bytes& payload);

    bool replay(const Block& b, std::string& why);
    void insert_fork(Block b, std::shared_ptr<Bank> bank, bool dead);
    void after_new_block(uint64_t slot);
    std::map<uint64_t, uint64_t> fork_weights();
    uint64_t fork_choice(const std::map<uint64_t, uint64_t>& w);
    bool is_ancestor(uint64_t ancestor, uint64_t slot);
    void maybe_vote();
    void update_root();
    void set_root(uint64_t slot, bool persist);
    void request_repair(uint64_t slot);

    void produce_block(uint64_t slot);
    std::vector<Transaction> take_mempool(const Bank& bank, size_t max);

    NodeConfig cfg_;
    GenesisConfig& g_;
    int self_index_;
    uint64_t total_stake_;
    std::unique_ptr<Network> net_;
    std::unique_ptr<HttpServer> http_;
    std::atomic<bool> running_{false};
    uint64_t sync_until_ms_ = 0;
    std::thread main_thread_;
    std::ofstream ledger_;

    std::mutex inbox_mu_;
    std::condition_variable inbox_cv_;
    std::deque<std::pair<MsgType, Bytes>> inbox_;

    std::mutex mempool_mu_;
    std::map<Signature, Transaction> mempool_;

    std::recursive_mutex mu_;  // protects everything below
    std::map<uint64_t, ForkNode> forks_;
    uint64_t root_ = 0;
    std::map<uint64_t, Bytes> block_store_;
    std::map<uint64_t, Block> orphans_;
    std::map<uint64_t, uint64_t> repair_requested_ms_;
    std::map<Pubkey, Vote> latest_votes_;
    std::map<Pubkey, uint64_t> stakes_;
    uint64_t last_vote_slot_ = 0;
    std::map<Signature, TxStatus> statuses_;
    std::map<uint64_t, std::vector<Signature>> slot_sigs_;
    std::mutex log_mu_;
};

}  // namespace sb
