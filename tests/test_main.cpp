// SolBank test suite: crypto vectors, C/asm parity, serialization, runtime, bank program,
// PoH/blocks and an in-process 4-validator cluster.
#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>
#include <thread>

#include "block.hpp"
#include "genesis.hpp"
#include "node.hpp"

extern "C" {
#include "ed25519.h"
#include "sha256.h"
#include "sha512.h"
}

using namespace sb;

static int g_checks = 0, g_failed = 0;
#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failed++;                                                                \
            std::cerr << "  FAILED " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; \
        }                                                                              \
    } while (0)
#define CHECK_EQ(a, b) CHECK((a) == (b))

static std::vector<std::pair<std::string, std::function<void()>>>& registry() {
    static std::vector<std::pair<std::string, std::function<void()>>> r;
    return r;
}
struct Reg {
    Reg(const char* n, std::function<void()> f) { registry().emplace_back(n, std::move(f)); }
};
#define TEST(name)                          \
    static void test_##name();              \
    static Reg reg_##name(#name, test_##name); \
    static void test_##name()

static const uint64_t SOL = 1000000000ULL;

// ------------------------------------------------------------------------------------ crypto

TEST(sha256_vectors) {
    CHECK_EQ(to_hex(sha256("abc", 3)), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK_EQ(to_hex(sha256("", 0)), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    std::string m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    CHECK_EQ(to_hex(sha256(m.data(), m.size())), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    std::string million(1000000, 'a');
    CHECK_EQ(to_hex(sha256(million.data(), million.size())),
             "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST(sha512_vectors) {
    uint8_t out[64];
    sb_sha512("abc", 3, out);
    CHECK_EQ(to_hex(out, 64),
             "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
             "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
}

TEST(sha256_c_vs_asm_parity) {
    for (size_t len : {0, 1, 55, 56, 63, 64, 65, 127, 128, 1000, 4096}) {
        Bytes data(len);
        for (size_t i = 0; i < len; i++) data[i] = (uint8_t)(i * 31 + len);
        sb_sha256_use_asm(0);
        Hash c = sha256(data);
        int have_asm = sb_sha256_use_asm(1);
        Hash a = sha256(data);
        if (have_asm) CHECK(c == a);
    }
    uint8_t h1[32] = {1}, h2[32] = {1};
    sb_poh_hash_n_c(h1, 100000);
    sb_sha256_use_asm(1);
    sb_poh_hash_n(h2, 100000);
    CHECK(memcmp(h1, h2, 32) == 0);
    std::cout << "  (sha256 backend: " << sb_sha256_backend() << ")\n";
}

TEST(ed25519_rfc8032) {
    Bytes seed = from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    std::array<uint8_t, 32> s;
    std::copy(seed.begin(), seed.end(), s.begin());
    Keypair k = Keypair::from_seed(s);
    CHECK_EQ(to_hex(k.pubkey()), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    Signature sig = k.sign(Bytes{});
    CHECK_EQ(to_hex(sig),
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
             "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    CHECK(verify_signature(sig, Bytes{}, k.pubkey()));
    sig[0] ^= 1;
    CHECK(!verify_signature(sig, Bytes{}, k.pubkey()));
    Bytes msg = to_bytes(std::string("transfer 10 SOL"));
    Keypair r = Keypair::generate();
    Signature s2 = r.sign(msg);
    CHECK(verify_signature(s2, msg, r.pubkey()));
    msg[0] ^= 1;
    CHECK(!verify_signature(s2, msg, r.pubkey()));
    CHECK(!verify_signature(s2, msg, k.pubkey()));
}

TEST(base58_and_pda) {
    CHECK_EQ(b58(SYSTEM_PROGRAM_ID), "11111111111111111111111111111111");
    Keypair k = Keypair::generate();
    CHECK(pubkey_from_b58(b58(k.pubkey())) == k.pubkey());
    CHECK_EQ(base58_encode((const uint8_t*)"hello world", 11), "StV1DL6CwTryKyV");
    auto [pda, bump] = find_program_address({to_bytes(std::string("pool")), to_bytes(k.pubkey())}, bank_program_id());
    CHECK(!sb_ed25519_is_on_curve(pda.data()));
    auto again = create_program_address({to_bytes(std::string("pool")), to_bytes(k.pubkey()), Bytes{bump}}, bank_program_id());
    CHECK(again && *again == pda);
    CHECK(sb_ed25519_is_on_curve(k.pubkey().data()));
}

TEST(keypair_file_roundtrip) {
    Keypair k = Keypair::generate();
    std::string path = "/tmp/solbank_test_key.json";
    k.save(path);
    CHECK(Keypair::load(path).pubkey() == k.pubkey());
    std::remove(path.c_str());
}

TEST(json_roundtrip) {
    Json j = Json::parse(R"({"a":[1,2,{"b":"x\"y\n"}],"c":true,"d":null,"e":18446744073709551615})");
    CHECK_EQ(j["a"][2]["b"].str(), "x\"y\n");
    CHECK(j["c"].boolean());
    CHECK(j["d"].is_null());
    CHECK_EQ(j["e"].u64(), 18446744073709551615ULL);
    CHECK_EQ(Json::parse(j.dump()).dump(), j.dump());
}

// ------------------------------------------------------------------------------- transactions

TEST(transaction_layout_and_serialization) {
    Keypair a = Keypair::generate(), b = Keypair::generate();
    Pubkey c = Keypair::generate().pubkey();
    Hash bh = sha256("bh", 2);
    auto tx = Transaction::create({system_ix::transfer(a.pubkey(), c, 5), system_ix::transfer(b.pubkey(), c, 7)}, {&a, &b}, bh);
    CHECK_EQ(tx.message.header.num_required_signatures, 2);
    CHECK(tx.message.account_keys[0] == a.pubkey());
    CHECK(tx.message.account_keys[1] == b.pubkey());
    CHECK(tx.message.account_keys[2] == c);
    CHECK(tx.message.account_keys.back() == SYSTEM_PROGRAM_ID);
    CHECK(tx.message.is_writable(2));
    CHECK(!tx.message.is_writable(3));
    CHECK(tx.verify_signatures());
    Transaction rt = Transaction::deserialize(tx.serialize());
    CHECK(rt.serialize() == tx.serialize());
    CHECK(rt.verify_signatures());
    rt.message.instructions[0].data[1] ^= 1;  // tamper amount
    CHECK(!rt.verify_signatures());
    bool threw = false;
    try {
        Transaction::create({system_ix::transfer(a.pubkey(), c, 5)}, {&b}, bh);
    } catch (...) {
        threw = true;
    }
    CHECK(threw);
}

// ---------------------------------------------------------------------------------- runtime

struct Chain {
    std::shared_ptr<Bank> bank;
    uint64_t slot = 0;
    Keypair leader = Keypair::generate();

    explicit Chain(const std::vector<std::pair<Pubkey, uint64_t>>& accounts) {
        GenesisConfig g;
        g.accounts = accounts;
        bank = g.create_bank();
    }
    void advance(uint64_t n = 1) {
        for (uint64_t i = 0; i < n; i++) {
            if (!bank->frozen()) bank->freeze(sha256(&slot, 8));
            bank = Bank::new_from_parent(*bank, ++slot, leader.pubkey());
        }
    }
    Transaction make(const std::vector<Instruction>& ixs, const std::vector<const Keypair*>& signers) {
        return Transaction::create(ixs, signers, bank->last_blockhash());
    }
    TxResult run(const std::vector<Instruction>& ixs, const std::vector<const Keypair*>& signers) {
        return bank->process_transactions({make(ixs, signers)})[0];
    }
};

static uint64_t total_lamports(const Bank& b) {
    uint64_t t = 0;
    for (auto& [k, a] : b.accounts()) t += a.lamports;
    return t;
}

TEST(system_transfer_fees_and_replay) {
    Keypair alice = Keypair::generate();
    Pubkey bob = Keypair::generate().pubkey();
    Chain ch({{alice.pubkey(), 10 * SOL}});
    ch.advance();
    uint64_t before = total_lamports(*ch.bank);
    auto tx = ch.make({system_ix::transfer(alice.pubkey(), bob, 3 * SOL)}, {&alice});
    auto r = ch.bank->process_transactions({tx});
    CHECK_EQ(r[0].kind, TxResult::Ok);
    CHECK_EQ(ch.bank->balance(bob), 3 * SOL);
    CHECK_EQ(ch.bank->balance(alice.pubkey()), 7 * SOL - 5000);
    CHECK_EQ(total_lamports(*ch.bank), before - 5000);  // fee goes to the leader on freeze
    ch.bank->freeze(Hash{});
    CHECK_EQ(total_lamports(*ch.bank), before);
    CHECK_EQ(ch.bank->balance(ch.leader.pubkey()), 5000u);

    // the same signature cannot be processed twice, even in a later slot
    ch.advance();
    CHECK_EQ(ch.bank->process_transactions({tx})[0].kind, TxResult::Rejected);

    // insufficient funds: fails, but the fee is still charged
    auto r2 = ch.run({system_ix::transfer(alice.pubkey(), bob, 100 * SOL)}, {&alice});
    CHECK_EQ(r2.kind, TxResult::Failed);
    CHECK_EQ(ch.bank->balance(alice.pubkey()), 7 * SOL - 10000);

    // unknown blockhash
    auto bad = Transaction::create({system_ix::transfer(alice.pubkey(), bob, 1)}, {&alice}, sha256("nope", 4));
    CHECK_EQ(ch.bank->process_transactions({bad})[0].kind, TxResult::Rejected);

    // fee payer without funds
    Keypair poor = Keypair::generate();
    CHECK_EQ(ch.run({system_ix::transfer(poor.pubkey(), bob, 1)}, {&poor}).kind, TxResult::Rejected);

    // forged signature
    auto forged = ch.make({system_ix::transfer(alice.pubkey(), bob, 1)}, {&alice});
    forged.message.instructions[0].data[1] = 0xff;
    CHECK_EQ(ch.bank->process_transactions({forged})[0].kind, TxResult::Rejected);
}

TEST(blockhash_expiry) {
    Keypair alice = Keypair::generate();
    Chain ch({{alice.pubkey(), 10 * SOL}});
    ch.advance();
    auto tx = ch.make({system_ix::transfer(alice.pubkey(), Keypair::generate().pubkey(), 1)}, {&alice});
    ch.advance(ch.bank->config().max_recent_blockhashes + 1);
    CHECK_EQ(ch.bank->process_transactions({tx})[0].kind, TxResult::Rejected);
}

TEST(parallel_batch_conserves_lamports) {
    std::vector<Keypair> users;
    std::vector<std::pair<Pubkey, uint64_t>> accts;
    for (int i = 0; i < 64; i++) {
        users.push_back(Keypair::generate());
        accts.emplace_back(users.back().pubkey(), 1 * SOL);
    }
    Chain ch(accts);
    ch.advance();
    std::vector<Transaction> txs;
    // ring of transfers: many conflict (shared accounts), many don't
    for (int round = 0; round < 3; round++)
        for (int i = 0; i < 64; i++)
            txs.push_back(ch.make({system_ix::transfer(users[i].pubkey(), users[(i + 1) % 64].pubkey(), 1000 + round)},
                                  {&users[i]}));
    uint64_t before = total_lamports(*ch.bank);
    auto res = ch.bank->process_transactions(txs);
    size_t ok = 0;
    for (auto& r : res) ok += r.kind == TxResult::Ok;
    CHECK_EQ(ok, txs.size());
    ch.bank->freeze(Hash{});
    CHECK_EQ(total_lamports(*ch.bank), before);
    for (int i = 0; i < 64; i++) CHECK_EQ(ch.bank->balance(users[i].pubkey()), 1 * SOL - 3 * 5000);
}

TEST(bank_hash_is_deterministic) {
    Keypair alice = Keypair::generate();
    Pubkey bob = Keypair::generate().pubkey();
    Chain a({{alice.pubkey(), 10 * SOL}});
    a.advance();
    auto tx = a.make({system_ix::transfer(alice.pubkey(), bob, SOL)}, {&alice});
    a.bank->freeze(Hash{});
    auto b1 = Bank::new_from_parent(*a.bank, 5, a.leader.pubkey());
    auto b2 = Bank::new_from_parent(*a.bank, 5, a.leader.pubkey());
    b1->process_transactions({tx});
    b2->process_transactions({tx});
    CHECK(b1->freeze(Hash{}) == b2->freeze(Hash{}));
    auto b3 = Bank::new_from_parent(*a.bank, 5, a.leader.pubkey());
    CHECK(b3->freeze(Hash{}) != b1->hash());
}

// ------------------------------------------------------------------------- decentralized bank

struct BankFixture {
    Keypair admin = Keypair::generate(), alice = Keypair::generate(), bob = Keypair::generate(),
            carol = Keypair::generate();
    Chain ch{{{admin.pubkey(), 10 * SOL}, {alice.pubkey(), 100 * SOL}, {bob.pubkey(), 100 * SOL}, {carol.pubkey(), 100 * SOL}}};
    Pubkey pool;

    BankFixture() {
        ch.advance();
        // 1% interest per 10 slots, 150% collateral, 5% liquidation bonus
        CHECK_EQ(ch.run({bank_ix::init_pool(admin.pubkey(), "vnd", 100, 10, 15000, 500)}, {&admin}).kind, TxResult::Ok);
        pool = bank_ix::pool_address(admin.pubkey(), "vnd").first;
        for (auto* k : {&alice, &bob, &carol})
            CHECK_EQ(ch.run({bank_ix::init_customer(k->pubkey(), pool)}, {k}).kind, TxResult::Ok);
    }
    TxResult op(bank_ix::Tag t, const Keypair& who, uint64_t amount) {
        return ch.run({bank_ix::amount_ix(t, who.pubkey(), pool, amount)}, {&who});
    }
    PoolState pool_state() { return PoolState::decode(ch.bank->get_account(pool)->data)->accrued(ch.bank->slot()); }
    CustomerState cust(const Keypair& who) {
        auto a = ch.bank->get_account(bank_ix::customer_address(pool, who.pubkey()).first);
        return *CustomerState::decode(a->data);
    }
};

TEST(bank_deposit_withdraw) {
    BankFixture f;
    CHECK_EQ(f.op(bank_ix::Deposit, f.alice, 10 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.ch.bank->balance(f.pool), 10 * SOL);
    CHECK_EQ(f.cust(f.alice).shares, 10 * SOL);
    CHECK_EQ(f.op(bank_ix::Withdraw, f.alice, 11 * SOL).kind, TxResult::Failed);
    CHECK_EQ(f.op(bank_ix::Withdraw, f.bob, 1).kind, TxResult::Failed);  // bob has no deposit
    CHECK_EQ(f.op(bank_ix::Withdraw, f.alice, 4 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.ch.bank->balance(f.pool), 6 * SOL);
    CHECK_EQ(f.cust(f.alice).shares, 6 * SOL);
    CHECK_EQ(f.ch.bank->balance(f.alice.pubkey()), 94 * SOL - 4 * 5000  /* open, deposit, failed + ok withdraw */);
}

TEST(bank_unauthorized_access_rejected) {
    BankFixture f;
    CHECK_EQ(f.op(bank_ix::Deposit, f.alice, 10 * SOL).kind, TxResult::Ok);
    // bob signs, but tries to withdraw from alice's position
    auto ix = bank_ix::amount_ix(bank_ix::Withdraw, f.alice.pubkey(), f.pool, SOL);
    for (auto& m : ix.accounts) m.is_signer = false;
    ix.accounts.insert(ix.accounts.begin(), AccountMeta{f.bob.pubkey(), true, true});
    CHECK(f.ch.run({ix}, {&f.bob}).kind != TxResult::Ok);
    // a foreign program cannot take lamports from the pool
    auto steal = system_ix::transfer(f.pool, f.bob.pubkey(), SOL);
    steal.accounts[0].is_signer = false;
    CHECK(f.ch.run({steal}, {&f.bob}).kind != TxResult::Ok);
    CHECK_EQ(f.ch.bank->balance(f.pool), 10 * SOL);
    // re-initializing the pool fails
    CHECK_EQ(f.ch.run({bank_ix::init_pool(f.admin.pubkey(), "vnd", 1, 1, 15000, 0)}, {&f.admin}).kind, TxResult::Failed);
}

TEST(bank_borrow_interest_repay) {
    BankFixture f;
    CHECK_EQ(f.op(bank_ix::Deposit, f.alice, 50 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.op(bank_ix::Borrow, f.bob, SOL).kind, TxResult::Failed);  // no collateral
    CHECK_EQ(f.op(bank_ix::AddCollateral, f.bob, 15 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.op(bank_ix::Borrow, f.bob, 10 * SOL + 1).kind, TxResult::Failed);  // > 15/1.5
    CHECK_EQ(f.op(bank_ix::Borrow, f.bob, 10 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.cust(f.bob).debt(f.pool_state()), 10 * SOL);
    CHECK_EQ(f.op(bank_ix::RemoveCollateral, f.bob, 1).kind, TxResult::Failed);

    f.ch.advance(100);  // 10 periods at 1% (simple accrual between touches)
    uint64_t debt = f.cust(f.bob).debt(f.pool_state());
    CHECK(debt >= 11 * SOL - 1 && debt <= 11 * SOL + 1);
    // depositor earns the interest
    uint64_t alice_value = f.cust(f.alice).deposit_value(f.pool_state(), f.ch.bank->balance(f.pool));
    CHECK(alice_value >= 51 * SOL - 2 && alice_value <= 51 * SOL + 2);

    CHECK_EQ(f.op(bank_ix::Repay, f.bob, 5 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.op(bank_ix::Repay, f.bob, 100 * SOL).kind, TxResult::Ok);  // capped at outstanding debt
    CHECK_EQ(f.cust(f.bob).debt(f.pool_state()), 0u);
    CHECK_EQ(f.op(bank_ix::RemoveCollateral, f.bob, 15 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.ch.bank->balance(f.bob.pubkey()), 100 * SOL - 1 * SOL - 9 * 5000  /* 1 SOL interest, 9 tx fees */);

    // alice withdraws principal + interest
    uint64_t pool_bal = f.ch.bank->balance(f.pool);
    CHECK(pool_bal >= 51 * SOL - 2);
    CHECK_EQ(f.op(bank_ix::Withdraw, f.alice, 51 * SOL - 2).kind, TxResult::Ok);
}

TEST(bank_liquidation) {
    BankFixture f;
    CHECK_EQ(f.op(bank_ix::Deposit, f.alice, 50 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.op(bank_ix::AddCollateral, f.bob, 15 * SOL).kind, TxResult::Ok);
    CHECK_EQ(f.op(bank_ix::Borrow, f.bob, 10 * SOL).kind, TxResult::Ok);
    auto liq = [&] { return f.ch.run({bank_ix::liquidate(f.carol.pubkey(), f.pool, f.bob.pubkey())}, {&f.carol}); };
    CHECK_EQ(liq().kind, TxResult::Failed);  // healthy (exactly at the limit)
    f.ch.advance(20);                        // +2% interest -> undercollateralized
    CHECK(!f.cust(f.bob).healthy(f.pool_state()));
    uint64_t carol_before = f.ch.bank->balance(f.carol.pubkey());
    uint64_t debt = f.cust(f.bob).debt(f.pool_state());
    CHECK_EQ(liq().kind, TxResult::Ok);
    uint64_t seized = debt + debt * 500 / 10000;
    CHECK_EQ(f.ch.bank->balance(f.carol.pubkey()), carol_before - debt + seized - 5000);
    CHECK_EQ(f.cust(f.bob).debt(f.pool_state()), 0u);
    CHECK_EQ(f.cust(f.bob).collateral, 15 * SOL - seized);
    CHECK_EQ(f.pool_state().total_borrows, 0u);
}

// ----------------------------------------------------------------------------- PoH and blocks

TEST(poh_entries_verify) {
    Keypair alice = Keypair::generate();
    Hash start = sha256("genesis", 7);
    Poh poh(start, 100);
    std::vector<Entry> entries;
    for (int t = 0; t < 4; t++) {
        auto tx = Transaction::create({system_ix::transfer(alice.pubkey(), Keypair::generate().pubkey(), t + 1)}, {&alice}, start);
        for (auto& e : poh.record({tx})) entries.push_back(e);
        entries.push_back(poh.tick());
    }
    CHECK(verify_entries(start, entries));
    CHECK(verify_entries(start, entries, 1));
    auto bad = entries;
    bad[2].num_hashes += 1;
    CHECK(!verify_entries(start, bad));
    bad = entries;
    for (auto& e : bad)
        if (!e.is_tick()) {
            e.transactions[0].signatures[0][0] ^= 1;
            break;
        }
    CHECK(!verify_entries(start, bad));
    CHECK(!verify_entries(sha256("other", 5), entries));
}

TEST(block_sign_serialize) {
    Keypair leader = Keypair::generate();
    Poh poh(sha256("x", 1), 10);
    Block b;
    b.slot = 7;
    b.parent_slot = 5;
    b.leader = leader.pubkey();
    b.entries.push_back(poh.tick());
    b.bank_hash = sha256("bank", 4);
    b.sign(leader);
    CHECK(b.verify_signature());
    Block rt = Block::deserialize(b.serialize());
    CHECK(rt.verify_signature());
    CHECK(rt.id() == b.id());
    rt.bank_hash[0] ^= 1;
    CHECK(!rt.verify_signature());
    Vote v = Vote::create(7, b.id(), leader);
    CHECK(Vote::deserialize(v.serialize()).verify());
}

// ---------------------------------------------------------------------------- cluster (e2e)

static bool wait_until(std::function<bool()> pred, int timeout_ms) {
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < end) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return pred();
}

TEST(cluster_four_validators) {
    GenesisConfig g;
    g.slot_ms = 200;
    g.ticks_per_slot = 4;
    g.hashes_per_tick = 500;
    g.leader_slots_per_rotation = 2;
    g.creation_time_ms = (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch()).count() + 300;
    std::vector<Keypair> ids;
    for (int i = 0; i < 4; i++) {
        ids.push_back(Keypair::generate());
        g.validators.push_back({ids[i].pubkey(), 100, "127.0.0.1:" + std::to_string(18100 + i),
                                "127.0.0.1:" + std::to_string(18900 + i)});
        g.accounts.emplace_back(ids[i].pubkey(), SOL);
    }
    Keypair faucet = Keypair::generate(), alice = Keypair::generate();
    Pubkey bob = Keypair::generate().pubkey();
    g.accounts.emplace_back(faucet.pubkey(), 1000 * SOL);
    std::vector<std::unique_ptr<Node>> nodes;
    for (int i = 0; i < 4; i++) {
        NodeConfig c;
        c.genesis = g;
        c.identity = ids[i];
        c.verbose = false;
        if (i == 0) c.faucet = faucet;
        nodes.push_back(std::make_unique<Node>(std::move(c)));
        nodes.back()->start();
    }
    // the chain finalizes
    CHECK(wait_until([&] { return nodes[1]->root_slot() >= 3; }, 8000));

    // airdrop via RPC on node 0, then a signed transfer submitted to node 2
    Json params = Json::array();
    params.push_back(b58(alice.pubkey()));
    params.push_back(Json(5 * SOL));
    nodes[0]->handle_http(R"({"jsonrpc":"2.0","id":1,"method":"requestAirdrop","params":)" + params.dump() + "}");
    CHECK(wait_until([&] { return nodes[3]->root_bank()->balance(alice.pubkey()) == 5 * SOL; }, 8000));
    auto tx = Transaction::create({system_ix::transfer(alice.pubkey(), bob, 2 * SOL)}, {&alice}, nodes[2]->root_bank()->last_blockhash());
    nodes[2]->submit_transaction(tx);
    for (auto& n : nodes)
        CHECK(wait_until([&] { return n->root_bank()->balance(bob) == 2 * SOL; }, 8000));

    // every validator agrees on the bank hash of a common finalized slot
    uint64_t common = UINT64_MAX;
    for (auto& n : nodes) common = std::min(common, n->root_slot());
    Json req = Json::parse(R"({"jsonrpc":"2.0","id":1,"method":"getBlock","params":[)" + std::to_string(common) + "]}");
    std::string h0 = Json::parse(nodes[0]->handle_http(req.dump()))["result"]["bank_hash"].str();
    CHECK(!h0.empty());
    for (auto& n : nodes) CHECK_EQ(Json::parse(n->handle_http(req.dump()))["result"]["bank_hash"].str(), h0);

    // one validator (25% stake) goes down: the remaining 75% still finalize
    nodes[3]->stop();
    uint64_t r = nodes[0]->root_slot();
    CHECK(wait_until([&] { return nodes[0]->root_slot() >= r + 4; }, 10000));
    // two validators down (50%): no supermajority, finality must stop
    nodes[2]->stop();
    std::this_thread::sleep_for(std::chrono::milliseconds(3 * g.slot_ms));
    uint64_t stalled = nodes[0]->root_slot();
    std::this_thread::sleep_for(std::chrono::milliseconds(8 * g.slot_ms));
    CHECK_EQ(nodes[0]->root_slot(), stalled);
    for (auto& n : nodes) n->stop();
}

int main(int argc, char** argv) {
    std::string filter = argc > 1 ? argv[1] : "";
    int ran = 0;
    for (auto& [name, fn] : registry()) {
        if (!filter.empty() && name.find(filter) == std::string::npos) continue;
        int before = g_failed;
        auto t0 = std::chrono::steady_clock::now();
        try {
            fn();
        } catch (const std::exception& e) {
            g_failed++;
            std::cerr << "  EXCEPTION: " << e.what() << "\n";
        }
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        std::cout << (g_failed == before ? "[ OK ] " : "[FAIL] ") << name << " (" << ms << " ms)\n";
        ran++;
    }
    std::cout << ran << " tests, " << g_checks << " checks, " << g_failed << " failures\n";
    return g_failed ? 1 : 0;
}
