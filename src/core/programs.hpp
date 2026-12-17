#pragma once
#include <optional>
#include <string>
#include <vector>

#include "transaction.hpp"

namespace sb {

struct Account {
    uint64_t lamports = 0;
    Pubkey owner{};
    Bytes data;
    bool operator==(const Account& o) const { return lamports == o.lamports && owner == o.owner && data == o.data; }
    bool operator!=(const Account& o) const { return !(*this == o); }
};

struct KeyedAccount {
    Pubkey key;
    Account account;
    bool is_signer = false;
    bool is_writable = false;
};

struct ProgramError : Error {
    using Error::Error;
};

struct InvokeContext {
    uint64_t slot;
    const Pubkey& program_id;
    std::vector<KeyedAccount*> accounts;
    const Bytes& data;
};

extern const Pubkey SYSTEM_PROGRAM_ID;
const Pubkey& bank_program_id();

void process_system_instruction(InvokeContext& ctx);
void process_bank_instruction(InvokeContext& ctx);

namespace system_ix {
enum Tag : uint8_t { Transfer = 0, CreateAccount = 1 };
Instruction transfer(const Pubkey& from, const Pubkey& to, uint64_t lamports);
Instruction create_account(const Pubkey& from, const Pubkey& to, uint64_t lamports, uint64_t space, const Pubkey& owner);
}  // namespace system_ix

// ---------------------------------------------------------------------------------------------
// Decentralized bank program: an over-collateralized lending pool.
//  * Depositors receive pool shares; borrower interest accrues into the pool value, so share
//    price rises over time (deposit interest).
//  * Borrowers lock lamports as collateral and may borrow up to collateral / collateral_ratio.
//  * Positions whose debt grows past the limit can be liquidated by anyone for a bonus.
// ---------------------------------------------------------------------------------------------
constexpr uint64_t INDEX_ONE = 1000000000000ULL;  // 1e12 fixed point

struct PoolState {
    uint8_t bump = 0;
    Pubkey admin{};
    std::string name;
    uint64_t total_shares = 0;
    uint64_t total_borrows = 0;       // outstanding debt incl. accrued interest
    uint64_t borrow_index = INDEX_ONE;
    uint32_t borrow_rate_bps = 0;     // interest per period, in basis points
    uint64_t period_slots = 1;
    uint32_t collateral_ratio_bps = 15000;
    uint32_t liquidation_bonus_bps = 500;
    uint64_t last_accrual_slot = 0;
    uint64_t total_collateral = 0;

    Bytes encode() const;
    static std::optional<PoolState> decode(const Bytes& b);
    PoolState accrued(uint64_t slot) const;
    uint64_t value(uint64_t pool_lamports) const { return pool_lamports + total_borrows; }
};

struct CustomerState {
    uint8_t bump = 0;
    Pubkey owner{};
    Pubkey pool{};
    uint64_t shares = 0;
    uint64_t collateral = 0;
    uint64_t borrow_principal = 0;
    uint64_t borrow_index_snapshot = INDEX_ONE;

    Bytes encode() const;
    static std::optional<CustomerState> decode(const Bytes& b);
    uint64_t debt(const PoolState& pool) const;
    uint64_t deposit_value(const PoolState& pool, uint64_t pool_lamports) const;
    bool healthy(const PoolState& pool) const;
};

namespace bank_ix {
enum Tag : uint8_t {
    InitPool = 0,
    InitCustomer = 1,
    Deposit = 2,
    Withdraw = 3,
    AddCollateral = 4,
    RemoveCollateral = 5,
    Borrow = 6,
    Repay = 7,
    Liquidate = 8,
};
std::pair<Pubkey, uint8_t> pool_address(const Pubkey& admin, const std::string& name);
std::pair<Pubkey, uint8_t> customer_address(const Pubkey& pool, const Pubkey& owner);

Instruction init_pool(const Pubkey& admin, const std::string& name, uint32_t borrow_rate_bps, uint64_t period_slots,
                      uint32_t collateral_ratio_bps, uint32_t liquidation_bonus_bps);
Instruction init_customer(const Pubkey& owner, const Pubkey& pool);
Instruction amount_ix(Tag tag, const Pubkey& owner, const Pubkey& pool, uint64_t amount);
Instruction liquidate(const Pubkey& liquidator, const Pubkey& pool, const Pubkey& customer_owner);
}  // namespace bank_ix

}  // namespace sb
