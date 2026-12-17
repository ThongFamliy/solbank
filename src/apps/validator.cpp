// solbank-validator: runs one validator node (block production, replay, voting, JSON-RPC).
#include <csignal>
#include <iostream>
#include <thread>

#include "node.hpp"

using namespace sb;

static volatile std::sig_atomic_t g_stop = 0;

static void usage() {
    std::cerr << "usage: solbank-validator --genesis FILE --identity KEYPAIR [--ledger DIR] [--faucet KEYPAIR]\n"
                 "                         [--rpc-port PORT] [--quiet]\n";
}

int main(int argc, char** argv) {
    std::string genesis, identity, ledger, faucet;
    std::optional<uint16_t> rpc_port;
    bool quiet = false;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) { usage(); exit(1); }
            return argv[++i];
        };
        if (a == "--genesis") genesis = next();
        else if (a == "--identity") identity = next();
        else if (a == "--ledger") ledger = next();
        else if (a == "--faucet") faucet = next();
        else if (a == "--rpc-port") rpc_port = (uint16_t)std::stoi(next());
        else if (a == "--quiet") quiet = true;
        else { usage(); return 1; }
    }
    if (genesis.empty() || identity.empty()) { usage(); return 1; }
    try {
        NodeConfig cfg;
        cfg.genesis = GenesisConfig::load(genesis);
        cfg.identity = Keypair::load(identity);
        cfg.ledger_dir = ledger;
        if (!faucet.empty()) cfg.faucet = Keypair::load(faucet);
        cfg.rpc_port = rpc_port;
        cfg.verbose = !quiet;
        Node node(std::move(cfg));
        std::signal(SIGINT, [](int) { g_stop = 1; });
        std::signal(SIGTERM, [](int) { g_stop = 1; });
        node.start();
        while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        node.stop();
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
