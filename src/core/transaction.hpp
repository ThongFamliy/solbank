#pragma once
#include <vector>

#include "serialize.hpp"
#include "types.hpp"

namespace sb {

struct AccountMeta {
    Pubkey pubkey;
    bool is_signer;
    bool is_writable;
};

struct Instruction {
    Pubkey program_id;
    std::vector<AccountMeta> accounts;
    Bytes data;
};

struct CompiledInstruction {
    uint8_t program_id_index = 0;
    std::vector<uint8_t> accounts;
    Bytes data;
};

struct MessageHeader {
    uint8_t num_required_signatures = 0;
    uint8_t num_readonly_signed = 0;
    uint8_t num_readonly_unsigned = 0;
};

// Same account ordering rules as a Solana legacy message:
// [writable signers][readonly signers][writable non-signers][readonly non-signers]
struct Message {
    MessageHeader header;
    std::vector<Pubkey> account_keys;
    Hash recent_blockhash{};
    std::vector<CompiledInstruction> instructions;

    static Message compile(const std::vector<Instruction>& ixs, const Pubkey& payer, const Hash& blockhash);
    bool is_signer(size_t i) const { return i < header.num_required_signatures; }
    bool is_writable(size_t i) const;
    const Pubkey& fee_payer() const { return account_keys.at(0); }

    void write(Writer& w) const;
    static Message read(Reader& r);
    Bytes serialize() const { Writer w; write(w); return w.buf; }
};

struct Transaction {
    std::vector<Signature> signatures;
    Message message;

    static Transaction create(const std::vector<Instruction>& ixs, const std::vector<const Keypair*>& signers,
                              const Hash& blockhash);
    // Structural sanity checks (indices, counts). Throws on malformed input.
    void sanitize() const;
    bool verify_signatures() const;
    const Signature& id() const { return signatures.at(0); }

    void write(Writer& w) const;
    static Transaction read(Reader& r);
    Bytes serialize() const { Writer w; write(w); return w.buf; }
    static Transaction deserialize(const Bytes& b);
};

}  // namespace sb
