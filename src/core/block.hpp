#pragma once
#include "poh.hpp"

namespace sb {

struct Block {
    uint64_t slot = 0;
    uint64_t parent_slot = 0;
    Hash parent_id{};
    Pubkey leader{};
    std::vector<Entry> entries;
    Hash bank_hash{};
    Signature signature{};

    Hash entries_hash() const;
    Hash id() const;  // hash of the block header; signed by the leader
    Hash last_entry_hash() const { return entries.empty() ? Hash{} : entries.back().hash; }
    size_t transaction_count() const;
    void sign(const Keypair& leader_key);
    bool verify_signature() const;

    void write(Writer& w) const;
    static Block read(Reader& r);
    Bytes serialize() const { Writer w; write(w); return w.buf; }
    static Block deserialize(const Bytes& b);
};

struct Vote {
    uint64_t slot = 0;
    Hash block_id{};
    Pubkey voter{};
    Signature signature{};

    Bytes signed_bytes() const;
    static Vote create(uint64_t slot, const Hash& block_id, const Keypair& voter);
    bool verify() const { return verify_signature(signature, signed_bytes(), voter); }
    Bytes serialize() const;
    static Vote deserialize(const Bytes& b);
};

}  // namespace sb
