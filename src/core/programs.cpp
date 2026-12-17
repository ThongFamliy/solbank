#include "programs.hpp"

#include <algorithm>

#include "serialize.hpp"

namespace sb {

using u128 = unsigned __int128;

const Pubkey SYSTEM_PROGRAM_ID{};

const Pubkey& bank_program_id() {
    static const Pubkey id = [] {
        std::string s = "solbank::decentralized_bank::v1";
        return sha256(s.data(), s.size());
    }();
    return id;
}

static void require(bool cond, const char* msg) {
    if (!cond) throw ProgramError(msg);
}

static KeyedAccount& acct(InvokeContext& ctx, size_t i) {
    require(i < ctx.accounts.size(), "not enough account keys");
    return *ctx.accounts[i];
}

static uint64_t checked_add(uint64_t a, uint64_t b) {
    require(a + b >= a, "arithmetic overflow");
    return a + b;
}

static uint64_t checked_sub(uint64_t a, uint64_t b) {
    require(a >= b, "insufficient funds");
    return a - b;
}

static void move_lamports(KeyedAccount& from, KeyedAccount& to, uint64_t amount) {
    from.account.lamports = checked_sub(from.account.lamports, amount);
    to.account.lamports = checked_add(to.account.lamports, amount);
}

// ----------------------------------------------------------------------------- system program

void process_system_instruction(InvokeContext& ctx) {
    Reader r(ctx.data);
    uint8_t tag = r.u8();
    switch (tag) {
        case system_ix::Transfer: {
            uint64_t lamports = r.u64();
            auto& from = acct(ctx, 0);
            auto& to = acct(ctx, 1);
            require(from.is_signer, "transfer: source must sign");
            require(from.account.owner == SYSTEM_PROGRAM_ID && from.account.data.empty(),
                    "transfer: source must be a system account without data");
            move_lamports(from, to, lamports);
            break;
        }
        case system_ix::CreateAccount: {
            uint64_t lamports = r.u64();
            uint64_t space = r.u64();
            Pubkey owner = r.fixed<32>();
            auto& from = acct(ctx, 0);
            auto& to = acct(ctx, 1);
            require(from.is_signer && to.is_signer, "create_account: both accounts must sign");
            require(to.account.lamports == 0 && to.account.data.empty() && to.account.owner == SYSTEM_PROGRAM_ID,
                    "create_account: account already in use");
            require(space <= 10 * 1024 * 1024, "create_account: space too large");
            move_lamports(from, to, lamports);
            to.account.data.assign(space, 0);
            to.account.owner = owner;
            break;
        }
        default:
            throw ProgramError("system: invalid instruction");
    }
}

namespace system_ix {
Instruction transfer(const Pubkey& from, const Pubkey& to, uint64_t lamports) {
    Writer w;
    w.u8(Transfer);
    w.u64(lamports);
    return {SYSTEM_PROGRAM_ID, {{from, true, true}, {to, false, true}}, w.buf};
}
Instruction create_account(const Pubkey& from, const Pubkey& to, uint64_t lamports, uint64_t space, const Pubkey& owner) {
    Writer w;
    w.u8(CreateAccount);
    w.u64(lamports);
    w.u64(space);
    w.fixed(owner);
    return {SYSTEM_PROGRAM_ID, {{from, true, true}, {to, true, true}}, w.buf};
}
}  // namespace system_ix

// ----------------------------------------------------------------------------- bank state

static constexpr uint32_t POOL_MAGIC = 0x4c4f4f50;  // "POOL"
static constexpr uint32_t CUST_MAGIC = 0x54535543;  // "CUST"

Bytes PoolState::encode() const {
    Writer w;
    w.u32(POOL_MAGIC);
    w.u8(bump);
    w.fixed(admin);
    w.str(name);
    w.u64(total_shares);
    w.u64(total_borrows);
    w.u64(borrow_index);
    w.u32(borrow_rate_bps);
    w.u64(period_slots);
    w.u32(collateral_ratio_bps);
    w.u32(liquidation_bonus_bps);
    w.u64(last_accrual_slot);
    w.u64(total_collateral);
    return w.buf;
}

std::optional<PoolState> PoolState::decode(const Bytes& b) {
    try {
        Reader r(b);
        if (r.u32() != POOL_MAGIC) return std::nullopt;
        PoolState p;
        p.bump = r.u8();
        p.admin = r.fixed<32>();
        p.name = r.str();
        p.total_shares = r.u64();
        p.total_borrows = r.u64();
        p.borrow_index = r.u64();
        p.borrow_rate_bps = r.u32();
        p.period_slots = r.u64();
        p.collateral_ratio_bps = r.u32();
        p.liquidation_bonus_bps = r.u32();
        p.last_accrual_slot = r.u64();
        p.total_collateral = r.u64();
        r.expect_end();
        return p;
    } catch (const Error&) {
        return std::nullopt;
    }
}

PoolState PoolState::accrued(uint64_t slot) const {
    PoolState p = *this;
    if (slot <= p.last_accrual_slot) return p;
    uint64_t dt = slot - p.last_accrual_slot;
    u128 delta = (u128)p.borrow_index * p.borrow_rate_bps * dt / ((u128)10000 * p.period_slots);
    u128 new_index = (u128)p.borrow_index + delta;
    require(new_index <= UINT64_MAX, "interest index overflow");
    if (p.total_borrows > 0) {
        u128 tb = (u128)p.total_borrows * new_index / p.borrow_index;
        require(tb <= UINT64_MAX, "interest overflow");
        p.total_borrows = (uint64_t)tb;
    }
    p.borrow_index = (uint64_t)new_index;
    p.last_accrual_slot = slot;
    return p;
}

Bytes CustomerState::encode() const {
    Writer w;
    w.u32(CUST_MAGIC);
    w.u8(bump);
    w.fixed(owner);
    w.fixed(pool);
    w.u64(shares);
    w.u64(collateral);
    w.u64(borrow_principal);
    w.u64(borrow_index_snapshot);
    return w.buf;
}

std::optional<CustomerState> CustomerState::decode(const Bytes& b) {
    try {
        Reader r(b);
        if (r.u32() != CUST_MAGIC) return std::nullopt;
        CustomerState c;
        c.bump = r.u8();
        c.owner = r.fixed<32>();
        c.pool = r.fixed<32>();
        c.shares = r.u64();
        c.collateral = r.u64();
        c.borrow_principal = r.u64();
        c.borrow_index_snapshot = r.u64();
        r.expect_end();
        return c;
    } catch (const Error&) {
        return std::nullopt;
    }
}

uint64_t CustomerState::debt(const PoolState& pool) const {
    if (borrow_principal == 0) return 0;
    u128 num = (u128)borrow_principal * pool.borrow_index;
    return (uint64_t)((num + borrow_index_snapshot - 1) / borrow_index_snapshot);  // round up
}

uint64_t CustomerState::deposit_value(const PoolState& pool, uint64_t pool_lamports) const {
    if (pool.total_shares == 0) return 0;
    return (uint64_t)((u128)shares * pool.value(pool_lamports) / pool.total_shares);
}

bool CustomerState::healthy(const PoolState& pool) const {
    return (u128)collateral * 10000 >= (u128)debt(pool) * pool.collateral_ratio_bps;
}

// ----------------------------------------------------------------------------- bank program

namespace {

struct Loaded {
    KeyedAccount& owner;
    KeyedAccount& customer;
    KeyedAccount& pool_acct;
    PoolState pool;
    CustomerState cust;
};

PoolState load_pool(InvokeContext& ctx, KeyedAccount& a) {
    require(a.account.owner == ctx.program_id, "pool not owned by bank program");
    auto p = PoolState::decode(a.account.data);
    require(p.has_value(), "invalid pool account");
    return p->accrued(ctx.slot);
}

Loaded load_position(InvokeContext& ctx, bool owner_must_be_customer) {
    auto& owner = acct(ctx, 0);
    auto& customer = acct(ctx, 1);
    auto& pool_acct = acct(ctx, 2);
    require(owner.is_signer, "owner must sign");
    require(customer.is_writable && pool_acct.is_writable, "customer and pool must be writable");
    PoolState pool = load_pool(ctx, pool_acct);
    require(customer.account.owner == ctx.program_id, "customer not owned by bank program");
    auto c = CustomerState::decode(customer.account.data);
    require(c.has_value(), "invalid customer account");
    require(c->pool == pool_acct.key, "customer belongs to another pool");
    if (owner_must_be_customer) require(c->owner == owner.key, "signer is not the account owner");
    return {owner, customer, pool_acct, pool, *c};
}

void store(Loaded& l) {
    l.pool_acct.account.data = l.pool.encode();
    l.customer.account.data = l.cust.encode();
}

void set_debt(CustomerState& c, const PoolState& p, uint64_t debt) {
    c.borrow_principal = debt;
    c.borrow_index_snapshot = p.borrow_index;
}

}  // namespace

void process_bank_instruction(InvokeContext& ctx) {
    Reader r(ctx.data);
    uint8_t tag = r.u8();
    switch (tag) {
        case bank_ix::InitPool: {
            std::string name = r.str();
            PoolState p;
            p.borrow_rate_bps = r.u32();
            p.period_slots = r.u64();
            p.collateral_ratio_bps = r.u32();
            p.liquidation_bonus_bps = r.u32();
            auto& admin = acct(ctx, 0);
            auto& pool = acct(ctx, 1);
            require(admin.is_signer, "admin must sign");
            require(!name.empty() && name.size() <= 32, "pool name must be 1..32 bytes");
            require(p.period_slots > 0, "period_slots must be > 0");
            require(p.collateral_ratio_bps >= 10000, "collateral ratio must be >= 100%");
            require(p.liquidation_bonus_bps <= 5000, "liquidation bonus too large");
            auto [addr, bump] = bank_ix::pool_address(admin.key, name);
            require(pool.key == addr, "pool address mismatch");
            require(pool.is_writable && pool.account.data.empty() && pool.account.lamports == 0,
                    "pool already initialized");
            p.bump = bump;
            p.admin = admin.key;
            p.name = name;
            p.last_accrual_slot = ctx.slot;
            pool.account.owner = ctx.program_id;
            pool.account.data = p.encode();
            break;
        }
        case bank_ix::InitCustomer: {
            auto& owner = acct(ctx, 0);
            auto& customer = acct(ctx, 1);
            auto& pool_acct = acct(ctx, 2);
            require(owner.is_signer, "owner must sign");
            load_pool(ctx, pool_acct);
            auto [addr, bump] = bank_ix::customer_address(pool_acct.key, owner.key);
            require(customer.key == addr, "customer address mismatch");
            require(customer.is_writable && customer.account.data.empty() && customer.account.lamports == 0,
                    "customer account already initialized");
            CustomerState c;
            c.bump = bump;
            c.owner = owner.key;
            c.pool = pool_acct.key;
            customer.account.owner = ctx.program_id;
            customer.account.data = c.encode();
            break;
        }
        case bank_ix::Deposit: {
            uint64_t amount = r.u64();
            require(amount > 0, "amount must be > 0");
            auto l = load_position(ctx, true);
            uint64_t value = l.pool.value(l.pool_acct.account.lamports);
            uint64_t shares = l.pool.total_shares == 0 || value == 0
                                  ? amount
                                  : (uint64_t)((u128)amount * l.pool.total_shares / value);
            require(shares > 0, "deposit too small");
            move_lamports(l.owner, l.pool_acct, amount);
            l.cust.shares = checked_add(l.cust.shares, shares);
            l.pool.total_shares = checked_add(l.pool.total_shares, shares);
            store(l);
            break;
        }
        case bank_ix::Withdraw: {
            uint64_t amount = r.u64();
            require(amount > 0, "amount must be > 0");
            auto l = load_position(ctx, true);
            uint64_t value = l.pool.value(l.pool_acct.account.lamports);
            require(value > 0, "pool is empty");
            u128 num = (u128)amount * l.pool.total_shares;
            uint64_t shares = (uint64_t)((num + value - 1) / value);  // round up against the user
            require(shares <= l.cust.shares, "withdraw exceeds deposit balance");
            require(amount <= l.pool_acct.account.lamports, "insufficient pool liquidity");
            move_lamports(l.pool_acct, l.owner, amount);
            l.cust.shares -= shares;
            l.pool.total_shares -= shares;
            store(l);
            break;
        }
        case bank_ix::AddCollateral: {
            uint64_t amount = r.u64();
            require(amount > 0, "amount must be > 0");
            auto l = load_position(ctx, true);
            move_lamports(l.owner, l.customer, amount);
            l.cust.collateral = checked_add(l.cust.collateral, amount);
            l.pool.total_collateral = checked_add(l.pool.total_collateral, amount);
            store(l);
            break;
        }
        case bank_ix::RemoveCollateral: {
            uint64_t amount = r.u64();
            require(amount > 0, "amount must be > 0");
            auto l = load_position(ctx, true);
            require(amount <= l.cust.collateral, "amount exceeds collateral");
            l.cust.collateral -= amount;
            require(l.cust.healthy(l.pool), "remaining collateral too low for outstanding loan");
            move_lamports(l.customer, l.owner, amount);
            l.pool.total_collateral -= amount;
            store(l);
            break;
        }
        case bank_ix::Borrow: {
            uint64_t amount = r.u64();
            require(amount > 0, "amount must be > 0");
            auto l = load_position(ctx, true);
            uint64_t debt = checked_add(l.cust.debt(l.pool), amount);
            set_debt(l.cust, l.pool, debt);
            require(l.cust.healthy(l.pool), "insufficient collateral for loan");
            require(amount <= l.pool_acct.account.lamports, "insufficient pool liquidity");
            move_lamports(l.pool_acct, l.owner, amount);
            l.pool.total_borrows = checked_add(l.pool.total_borrows, amount);
            store(l);
            break;
        }
        case bank_ix::Repay: {
            uint64_t amount = r.u64();
            auto l = load_position(ctx, true);
            uint64_t debt = l.cust.debt(l.pool);
            require(debt > 0, "no outstanding loan");
            amount = std::min(amount, debt);
            require(amount > 0, "amount must be > 0");
            move_lamports(l.owner, l.pool_acct, amount);
            set_debt(l.cust, l.pool, debt - amount);
            l.pool.total_borrows -= std::min(amount, l.pool.total_borrows);
            store(l);
            break;
        }
        case bank_ix::Liquidate: {
            auto l = load_position(ctx, false);
            require(l.owner.account.owner == SYSTEM_PROGRAM_ID, "liquidator must be a system account");
            uint64_t debt = l.cust.debt(l.pool);
            require(debt > 0 && !l.cust.healthy(l.pool), "position is healthy");
            u128 seize128 = (u128)debt * (10000 + l.pool.liquidation_bonus_bps) / 10000;
            uint64_t seize = (uint64_t)std::min<u128>(seize128, l.cust.collateral);
            move_lamports(l.owner, l.pool_acct, debt);
            move_lamports(l.customer, l.owner, seize);
            l.cust.collateral -= seize;
            l.pool.total_collateral -= std::min(seize, l.pool.total_collateral);
            set_debt(l.cust, l.pool, 0);
            l.pool.total_borrows -= std::min(debt, l.pool.total_borrows);
            store(l);
            break;
        }
        default:
            throw ProgramError("bank: invalid instruction");
    }
}

namespace bank_ix {

std::pair<Pubkey, uint8_t> pool_address(const Pubkey& admin, const std::string& name) {
    return find_program_address({to_bytes("pool"), to_bytes(admin), to_bytes(name)}, bank_program_id());
}

std::pair<Pubkey, uint8_t> customer_address(const Pubkey& pool, const Pubkey& owner) {
    return find_program_address({to_bytes("customer"), to_bytes(pool), to_bytes(owner)}, bank_program_id());
}

Instruction init_pool(const Pubkey& admin, const std::string& name, uint32_t borrow_rate_bps, uint64_t period_slots,
                      uint32_t collateral_ratio_bps, uint32_t liquidation_bonus_bps) {
    Writer w;
    w.u8(InitPool);
    w.str(name);
    w.u32(borrow_rate_bps);
    w.u64(period_slots);
    w.u32(collateral_ratio_bps);
    w.u32(liquidation_bonus_bps);
    Pubkey pool = pool_address(admin, name).first;
    return {bank_program_id(), {{admin, true, true}, {pool, false, true}}, w.buf};
}

Instruction init_customer(const Pubkey& owner, const Pubkey& pool) {
    Pubkey cust = customer_address(pool, owner).first;
    return {bank_program_id(), {{owner, true, true}, {cust, false, true}, {pool, false, false}}, Bytes{InitCustomer}};
}

Instruction amount_ix(Tag tag, const Pubkey& owner, const Pubkey& pool, uint64_t amount) {
    Writer w;
    w.u8(tag);
    w.u64(amount);
    Pubkey cust = customer_address(pool, owner).first;
    return {bank_program_id(), {{owner, true, true}, {cust, false, true}, {pool, false, true}}, w.buf};
}

Instruction liquidate(const Pubkey& liquidator, const Pubkey& pool, const Pubkey& customer_owner) {
    Pubkey cust = customer_address(pool, customer_owner).first;
    return {bank_program_id(), {{liquidator, true, true}, {cust, false, true}, {pool, false, true}}, Bytes{Liquidate}};
}

}  // namespace bank_ix
}  // namespace sb
