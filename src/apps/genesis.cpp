// solbank-genesis: creates a local cluster (genesis.json + validator/faucet keypairs).
#include <sys/stat.h>

#include <chrono>
#include <cstring>
#include <iostream>

#include "genesis.hpp"

using namespace sb;

static void usage() {
    std::cerr << "usage: solbank-genesis --out DIR [--validators N] [--host 127.0.0.1] [--gossip-base-port 8100]\n"
                 "                       [--rpc-base-port 8899] [--stake N] [--faucet-lamports N] [--slot-ms 400]\n"
                 "                       [--ticks-per-slot 8] [--hashes-per-tick 12500] [--start-delay-ms 2000]\n";
}

int main(int argc, char** argv) {
    std::string out, host = "127.0.0.1";
    uint64_t n = 4, gossip_base = 8100, rpc_base = 8899, stake = 1000000, faucet = 1000000000ULL * 1000000000ULL;
    uint64_t start_delay = 2000;
    GenesisConfig g;
    g.hashes_per_tick = 12500;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) { usage(); exit(1); }
            return argv[++i];
        };
        if (a == "--out") out = next();
        else if (a == "--validators") n = std::stoull(next());
        else if (a == "--host") host = next();
        else if (a == "--gossip-base-port") gossip_base = std::stoull(next());
        else if (a == "--rpc-base-port") rpc_base = std::stoull(next());
        else if (a == "--stake") stake = std::stoull(next());
        else if (a == "--faucet-lamports") faucet = std::stoull(next());
        else if (a == "--slot-ms") g.slot_ms = std::stoull(next());
        else if (a == "--ticks-per-slot") g.ticks_per_slot = (uint32_t)std::stoul(next());
        else if (a == "--hashes-per-tick") g.hashes_per_tick = std::stoull(next());
        else if (a == "--start-delay-ms") start_delay = std::stoull(next());
        else { usage(); return 1; }
    }
    if (out.empty() || n == 0) { usage(); return 1; }
    try {
        mkdir(out.c_str(), 0755);
        g.creation_time_ms = (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::system_clock::now().time_since_epoch()).count() + start_delay;
        for (uint64_t i = 0; i < n; i++) {
            Keypair k = Keypair::generate();
            k.save(out + "/validator-" + std::to_string(i) + ".json");
            g.validators.push_back({k.pubkey(), stake, host + ":" + std::to_string(gossip_base + i),
                                    host + ":" + std::to_string(rpc_base + i)});
            g.accounts.emplace_back(k.pubkey(), 1000000000ULL);  // 1 SOL for fees
            std::cout << "validator " << i << ": " << b58(k.pubkey()) << "  gossip " << g.validators.back().gossip_addr
                      << "  rpc " << g.validators.back().rpc_addr << "\n";
        }
        Keypair f = Keypair::generate();
        f.save(out + "/faucet.json");
        g.accounts.emplace_back(f.pubkey(), faucet);
        g.save(out + "/genesis.json");
        std::cout << "faucet:      " << b58(f.pubkey()) << " (" << faucet << " lamports)\n"
                  << "genesis hash " << b58(g.hash()) << " written to " << out << "/genesis.json\n";
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
