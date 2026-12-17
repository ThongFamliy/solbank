#include "block.hpp"

namespace sb {

Hash Block::entries_hash() const {
    std::vector<Hash> leaves;
    for (auto& e : entries) {
        Writer w;
        e.write(w);
        leaves.push_back(sha256(w.buf));
    }
    return merkle_root(leaves);
}

Hash Block::id() const {
    Writer w;
    w.raw((const uint8_t*)"solbank-block", 13);
    w.u64(slot);
    w.u64(parent_slot);
    w.fixed(parent_id);
    w.fixed(leader);
    w.fixed(entries_hash());
    w.fixed(bank_hash);
    return sha256(w.buf);
}

size_t Block::transaction_count() const {
    size_t n = 0;
    for (auto& e : entries) n += e.transactions.size();
    return n;
}

void Block::sign(const Keypair& k) {
    leader = k.pubkey();
    Hash h = id();
    signature = k.sign(h.data(), h.size());
}

bool Block::verify_signature() const {
    Hash h = id();
    return sb::verify_signature(signature, h.data(), h.size(), leader);
}

void Block::write(Writer& w) const {
    w.u64(slot);
    w.u64(parent_slot);
    w.fixed(parent_id);
    w.fixed(leader);
    w.u32((uint32_t)entries.size());
    for (auto& e : entries) e.write(w);
    w.fixed(bank_hash);
    w.fixed(signature);
}

Block Block::read(Reader& r) {
    Block b;
    b.slot = r.u64();
    b.parent_slot = r.u64();
    b.parent_id = r.fixed<32>();
    b.leader = r.fixed<32>();
    uint32_t n = r.u32();
    if (n > 1000000) throw Error("too many entries");
    for (uint32_t i = 0; i < n; i++) b.entries.push_back(Entry::read(r));
    b.bank_hash = r.fixed<32>();
    b.signature = r.fixed<64>();
    return b;
}

Block Block::deserialize(const Bytes& bytes) {
    Reader r(bytes);
    Block b = read(r);
    r.expect_end();
    return b;
}

Bytes Vote::signed_bytes() const {
    Writer w;
    w.raw((const uint8_t*)"solbank-vote", 12);
    w.u64(slot);
    w.fixed(block_id);
    return w.buf;
}

Vote Vote::create(uint64_t slot, const Hash& block_id, const Keypair& voter) {
    Vote v;
    v.slot = slot;
    v.block_id = block_id;
    v.voter = voter.pubkey();
    v.signature = voter.sign(v.signed_bytes());
    return v;
}

Bytes Vote::serialize() const {
    Writer w;
    w.u64(slot);
    w.fixed(block_id);
    w.fixed(voter);
    w.fixed(signature);
    return w.buf;
}

Vote Vote::deserialize(const Bytes& b) {
    Reader r(b);
    Vote v;
    v.slot = r.u64();
    v.block_id = r.fixed<32>();
    v.voter = r.fixed<32>();
    v.signature = r.fixed<64>();
    r.expect_end();
    return v;
}

}  // namespace sb
