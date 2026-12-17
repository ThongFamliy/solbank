// solbank-cli: wallet + decentralized bank client talking JSON-RPC to a validator.
#include <chrono>
#include <iostream>
#include <thread>

#include "json.hpp"
#include "net.hpp"
#include "programs.hpp"

using namespace sb;

static std::string g_host = "127.0.0.1";
static uint16_t g_port = 8899;
static bool g_wait_finalized = true;

static Json call(const std::string& method, Json params = Json::array()) {
    Json req = Json::object();
    req["jsonrpc"] = "2.0";
    req["id"] = Json(1);
    req["method"] = method;
    req["params"] = params;
    Json resp = Json::parse(http_post(g_host, g_port, req.dump()));
    if (resp.has("error")) throw Error(resp["error"]["message"].str());
    return resp["result"];
}

template <typename... T> static Json args(T&&... v) {
    Json a = Json::array();
    (a.push_back(Json(std::forward<T>(v))), ...);
    return a;
}

static uint64_t parse_amount(const std::string& s) {
    // "1.5sol" / "2SOL" => lamports; otherwise lamports
    std::string lower = s;
    for (auto& c : lower) c = (char)tolower((unsigned char)c);
    if (lower.size() > 3 && lower.compare(lower.size() - 3, 3, "sol") == 0) {
        long double v = std::stold(lower.substr(0, lower.size() - 3));
        return (uint64_t)(v * 1000000000.0L + 0.5L);
    }
    return std::stoull(s);
}

static std::string fmt_sol(uint64_t lamports) {
    char buf[64];
    snprintf(buf, sizeof buf, "%llu lamports (%.9f SOL)", (unsigned long long)lamports, lamports / 1e9);
    return buf;
}

static Pubkey resolve_pubkey(const std::string& s) {
    if (s.find(".json") != std::string::npos) return Keypair::load(s).pubkey();
    return pubkey_from_b58(s);
}

static void wait_for(const std::string& sig) {
    auto start = std::chrono::steady_clock::now();
    std::string last;
    while (std::chrono::steady_clock::now() - start < std::chrono::seconds(30)) {
        Json st = call("getSignatureStatus", args(sig));
        if (!st.is_null()) {
            std::string status = st["confirmationStatus"].str();
            if (status != last) {
                std::cout << "  status: " << status << " in slot " << st["slot"].u64() << "\n";
                last = status;
            }
            if (!st["err"].is_null()) throw Error("transaction failed: " + st["err"].str());
            if (status == "finalized" || !g_wait_finalized) return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }
    throw Error("timed out waiting for confirmation of " + sig);
}

static void send(const std::vector<Instruction>& ixs, const std::vector<const Keypair*>& signers) {
    Hash bh;
    Bytes b = base58_decode(call("getLatestBlockhash")["blockhash"].str());
    std::copy(b.begin(), b.end(), bh.begin());
    Transaction tx = Transaction::create(ixs, signers, bh);
    std::string sig = call("sendTransaction", args(to_hex(tx.serialize()))).str();
    std::cout << "signature: " << sig << "\n";
    wait_for(sig);
}

static void usage() {
    std::cout <<
R"(usage: solbank-cli [--url HOST:PORT] [--no-wait] <command> [args]

Wallet
  keygen <keypair.json>                        create a new keypair file
  address <keypair.json>                       print public key
  balance <pubkey|keypair.json>                account balance
  airdrop <pubkey|keypair.json> <amount>       faucet transfer (validator started with --faucet)
  transfer <from.json> <to> <amount>           system transfer
  status <signature>                           transaction status

Decentralized bank (amounts in lamports, or e.g. 2.5sol)
  pool-address <admin> <name>                  derive pool address (PDA)
  create-pool <admin.json> <name> <rate_bps_per_period> <period_slots> <collateral_ratio_bps> <liq_bonus_bps>
  pool <pool-address>                          show pool state
  open-account <owner.json> <pool>             open customer account (PDA)
  account <pool> <owner>                       show customer position
  deposit|withdraw|add-collateral|remove-collateral|borrow|repay <owner.json> <pool> <amount>
  liquidate <liquidator.json> <pool> <customer-owner>

Cluster
  slot | stats | cluster | leaders | block <slot>
)";
}

int main(int argc, char** argv) {
    std::vector<std::string> a;
    for (int i = 1; i < argc; i++) {
        std::string s = argv[i];
        if (s == "--url" && i + 1 < argc) {
            auto [h, p] = split_host_port(argv[++i]);
            g_host = h;
            g_port = p;
        } else if (s == "--no-wait") {
            g_wait_finalized = false;
        } else {
            a.push_back(s);
        }
    }
    if (a.empty()) { usage(); return 1; }
    auto need = [&](size_t n) {
        if (a.size() < n + 1) { usage(); exit(1); }
    };
    const std::string& cmd = a[0];
    try {
        if (cmd == "keygen") {
            need(1);
            Keypair k = Keypair::generate();
            k.save(a[1]);
            std::cout << b58(k.pubkey()) << "\n";
        } else if (cmd == "address") {
            need(1);
            std::cout << b58(Keypair::load(a[1]).pubkey()) << "\n";
        } else if (cmd == "balance") {
            need(1);
            std::cout << fmt_sol(call("getBalance", args(b58(resolve_pubkey(a[1])))).u64()) << "\n";
        } else if (cmd == "airdrop") {
            need(2);
            std::string sig = call("requestAirdrop", args(b58(resolve_pubkey(a[1])), parse_amount(a[2]))).str();
            std::cout << "signature: " << sig << "\n";
            wait_for(sig);
        } else if (cmd == "transfer") {
            need(3);
            Keypair from = Keypair::load(a[1]);
            send({system_ix::transfer(from.pubkey(), resolve_pubkey(a[2]), parse_amount(a[3]))}, {&from});
        } else if (cmd == "status") {
            need(1);
            std::cout << call("getSignatureStatus", args(a[1])).dump(2) << "\n";
        } else if (cmd == "pool-address") {
            need(2);
            std::cout << b58(bank_ix::pool_address(resolve_pubkey(a[1]), a[2]).first) << "\n";
        } else if (cmd == "create-pool") {
            need(6);
            Keypair admin = Keypair::load(a[1]);
            auto ix = bank_ix::init_pool(admin.pubkey(), a[2], (uint32_t)std::stoul(a[3]), std::stoull(a[4]),
                                         (uint32_t)std::stoul(a[5]), (uint32_t)std::stoul(a[6]));
            std::cout << "pool: " << b58(bank_ix::pool_address(admin.pubkey(), a[2]).first) << "\n";
            send({ix}, {&admin});
        } else if (cmd == "pool") {
            need(1);
            std::cout << call("getPool", args(a[1])).dump(2) << "\n";
        } else if (cmd == "open-account") {
            need(2);
            Keypair owner = Keypair::load(a[1]);
            Pubkey pool = pubkey_from_b58(a[2]);
            std::cout << "customer account: " << b58(bank_ix::customer_address(pool, owner.pubkey()).first) << "\n";
            send({bank_ix::init_customer(owner.pubkey(), pool)}, {&owner});
        } else if (cmd == "account") {
            need(2);
            std::cout << call("getCustomer", args(a[1], b58(resolve_pubkey(a[2])))).dump(2) << "\n";
        } else if (cmd == "deposit" || cmd == "withdraw" || cmd == "add-collateral" || cmd == "remove-collateral" ||
                   cmd == "borrow" || cmd == "repay") {
            need(3);
            bank_ix::Tag tag = cmd == "deposit" ? bank_ix::Deposit
                             : cmd == "withdraw" ? bank_ix::Withdraw
                             : cmd == "add-collateral" ? bank_ix::AddCollateral
                             : cmd == "remove-collateral" ? bank_ix::RemoveCollateral
                             : cmd == "borrow" ? bank_ix::Borrow : bank_ix::Repay;
            Keypair owner = Keypair::load(a[1]);
            send({bank_ix::amount_ix(tag, owner.pubkey(), pubkey_from_b58(a[2]), parse_amount(a[3]))}, {&owner});
        } else if (cmd == "liquidate") {
            need(3);
            Keypair liq = Keypair::load(a[1]);
            send({bank_ix::liquidate(liq.pubkey(), pubkey_from_b58(a[2]), resolve_pubkey(a[3]))}, {&liq});
        } else if (cmd == "slot") {
            std::cout << call("getSlot").u64() << "\n";
        } else if (cmd == "stats") {
            std::cout << call("getStats").dump(2) << "\n";
        } else if (cmd == "cluster") {
            std::cout << call("getClusterNodes").dump(2) << "\n";
        } else if (cmd == "leaders") {
            std::cout << call("getLeaderSchedule").dump(2) << "\n";
        } else if (cmd == "block") {
            need(1);
            std::cout << call("getBlock", args(std::stoull(a[1]))).dump(2) << "\n";
        } else {
            usage();
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
