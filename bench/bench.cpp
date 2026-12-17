// Micro-benchmarks: PoH hash rate (C vs x86-64 asm), Ed25519, and bank transaction throughput.
#include <chrono>
#include <cstdio>

#include "genesis.hpp"

extern "C" {
#include "sha256.h"
}

using namespace sb;
using clk = std::chrono::steady_clock;

static double secs(clk::time_point t0) { return std::chrono::duration<double>(clk::now() - t0).count(); }

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const uint64_t N = 5000000;
    uint8_t h[32] = {0};
    auto t0 = clk::now();
    sb_poh_hash_n_c(h, N);
    double c = secs(t0);
    std::printf("PoH sha256 (C):        %8.2f M hashes/s\n", N / c / 1e6);
#ifdef SB_HAVE_ASM
    t0 = clk::now();
    sb_poh_hash_n_x64(h, N);
    double a = secs(t0);
    std::printf("PoH sha256 (x86 asm):  %8.2f M hashes/s  (%.2fx)\n", N / a / 1e6, c / a);
#endif

    Keypair k = Keypair::generate();
    Bytes msg(200, 7);
    const int S = 2000;
    t0 = clk::now();
    Signature sig;
    for (int i = 0; i < S; i++) sig = k.sign(msg);
    std::printf("Ed25519 sign:          %8.0f ops/s\n", S / secs(t0));
    t0 = clk::now();
    for (int i = 0; i < S; i++) verify_signature(sig, msg, k.pubkey());
    std::printf("Ed25519 verify:        %8.0f ops/s (single thread)\n", S / secs(t0));

    const int U = 4000;
    std::vector<Keypair> users;
    GenesisConfig g;
    for (int i = 0; i < U; i++) {
        users.push_back(Keypair::generate());
        g.accounts.emplace_back(users.back().pubkey(), 1000000000ULL);
    }
    auto genesis = g.create_bank();
    auto bank = Bank::new_from_parent(*genesis, 1, users[0].pubkey());
    std::vector<Transaction> txs;
    for (int i = 0; i < U; i++)
        txs.push_back(Transaction::create({system_ix::transfer(users[i].pubkey(), users[(i + U / 2) % U].pubkey(), 1000)},
                                          {&users[i]}, bank->last_blockhash()));
    t0 = clk::now();
    auto res = bank->process_transactions(txs);
    double t = secs(t0);
    size_t ok = 0;
    for (auto& r : res) ok += r.kind == TxResult::Ok;
    std::printf("Bank transfers:        %8.0f tx/s (%zu/%d ok, sig-verify + execute, all cores)\n", U / t, ok, U);
    return 0;
}
