#include "transaction.hpp"

#include <algorithm>
#include <map>

namespace sb {

bool Message::is_writable(size_t i) const {
    size_t n = account_keys.size();
    if (i < header.num_required_signatures) return i < (size_t)(header.num_required_signatures - header.num_readonly_signed);
    return i < n - header.num_readonly_unsigned;
}

Message Message::compile(const std::vector<Instruction>& ixs, const Pubkey& payer, const Hash& blockhash) {
    struct Flags { bool signer = false, writable = false; size_t order = 0; };
    std::map<Pubkey, Flags> flags;
    size_t order = 0;
    auto touch = [&](const Pubkey& k, bool s, bool w) {
        auto it = flags.find(k);
        if (it == flags.end()) it = flags.emplace(k, Flags{false, false, order++}).first;
        it->second.signer |= s;
        it->second.writable |= w;
    };
    touch(payer, true, true);
    for (auto& ix : ixs) {
        for (auto& m : ix.accounts) touch(m.pubkey, m.is_signer, m.is_writable);
        touch(ix.program_id, false, false);
    }
    std::vector<std::pair<Pubkey, Flags>> keys(flags.begin(), flags.end());
    auto cls = [&](const Flags& f) { return f.signer ? (f.writable ? 0 : 1) : (f.writable ? 2 : 3); };
    std::stable_sort(keys.begin(), keys.end(), [&](auto& a, auto& b) {
        if (a.first == payer) return b.first != payer;
        if (b.first == payer) return false;
        int ca = cls(a.second), cb = cls(b.second);
        return ca != cb ? ca < cb : a.second.order < b.second.order;
    });
    Message m;
    m.recent_blockhash = blockhash;
    for (auto& [k, f] : keys) {
        m.account_keys.push_back(k);
        int c = cls(f);
        if (c <= 1) m.header.num_required_signatures++;
        if (c == 1) m.header.num_readonly_signed++;
        if (c == 3) m.header.num_readonly_unsigned++;
    }
    auto index_of = [&](const Pubkey& k) {
        return (uint8_t)(std::find(m.account_keys.begin(), m.account_keys.end(), k) - m.account_keys.begin());
    };
    for (auto& ix : ixs) {
        CompiledInstruction ci;
        ci.program_id_index = index_of(ix.program_id);
        for (auto& a : ix.accounts) ci.accounts.push_back(index_of(a.pubkey));
        ci.data = ix.data;
        m.instructions.push_back(std::move(ci));
    }
    return m;
}

void Message::write(Writer& w) const {
    w.u8(header.num_required_signatures);
    w.u8(header.num_readonly_signed);
    w.u8(header.num_readonly_unsigned);
    w.u8((uint8_t)account_keys.size());
    for (auto& k : account_keys) w.fixed(k);
    w.fixed(recent_blockhash);
    w.u8((uint8_t)instructions.size());
    for (auto& ix : instructions) {
        w.u8(ix.program_id_index);
        w.u8((uint8_t)ix.accounts.size());
        for (auto a : ix.accounts) w.u8(a);
        w.u16((uint16_t)ix.data.size());
        w.raw(ix.data.data(), ix.data.size());
    }
}

Message Message::read(Reader& r) {
    Message m;
    m.header.num_required_signatures = r.u8();
    m.header.num_readonly_signed = r.u8();
    m.header.num_readonly_unsigned = r.u8();
    size_t nkeys = r.u8();
    for (size_t i = 0; i < nkeys; i++) m.account_keys.push_back(r.fixed<32>());
    m.recent_blockhash = r.fixed<32>();
    size_t nix = r.u8();
    for (size_t i = 0; i < nix; i++) {
        CompiledInstruction ci;
        ci.program_id_index = r.u8();
        size_t na = r.u8();
        for (size_t j = 0; j < na; j++) ci.accounts.push_back(r.u8());
        size_t nd = r.u16();
        for (size_t j = 0; j < nd; j++) ci.data.push_back(r.u8());
        m.instructions.push_back(std::move(ci));
    }
    return m;
}

Transaction Transaction::create(const std::vector<Instruction>& ixs, const std::vector<const Keypair*>& signers,
                                const Hash& blockhash) {
    if (signers.empty()) throw Error("transaction needs a fee payer");
    Transaction tx;
    tx.message = Message::compile(ixs, signers[0]->pubkey(), blockhash);
    Bytes msg = tx.message.serialize();
    for (size_t i = 0; i < tx.message.header.num_required_signatures; i++) {
        const Pubkey& k = tx.message.account_keys[i];
        auto it = std::find_if(signers.begin(), signers.end(), [&](const Keypair* s) { return s->pubkey() == k; });
        if (it == signers.end()) throw Error("missing signer " + b58(k));
        tx.signatures.push_back((*it)->sign(msg));
    }
    return tx;
}

void Transaction::sanitize() const {
    const auto& h = message.header;
    size_t n = message.account_keys.size();
    if (h.num_required_signatures == 0 || signatures.size() != h.num_required_signatures)
        throw Error("signature count mismatch");
    if (h.num_required_signatures + (size_t)h.num_readonly_unsigned > n) throw Error("invalid message header");
    if (h.num_readonly_signed >= h.num_required_signatures) throw Error("fee payer must be writable");
    for (size_t i = 0; i < n; i++)
        for (size_t j = i + 1; j < n; j++)
            if (message.account_keys[i] == message.account_keys[j]) throw Error("duplicate account key");
    for (auto& ix : message.instructions) {
        if (ix.program_id_index >= n || ix.program_id_index == 0) throw Error("invalid program index");
        for (auto a : ix.accounts)
            if (a >= n) throw Error("invalid account index");
    }
}

bool Transaction::verify_signatures() const {
    Bytes msg = message.serialize();
    if (signatures.size() != message.header.num_required_signatures) return false;
    for (size_t i = 0; i < signatures.size(); i++)
        if (!verify_signature(signatures[i], msg, message.account_keys[i])) return false;
    return true;
}

void Transaction::write(Writer& w) const {
    w.u8((uint8_t)signatures.size());
    for (auto& s : signatures) w.fixed(s);
    message.write(w);
}

Transaction Transaction::read(Reader& r) {
    Transaction tx;
    size_t ns = r.u8();
    for (size_t i = 0; i < ns; i++) tx.signatures.push_back(r.fixed<64>());
    tx.message = Message::read(r);
    return tx;
}

Transaction Transaction::deserialize(const Bytes& b) {
    Reader r(b);
    Transaction tx = read(r);
    r.expect_end();
    return tx;
}

}  // namespace sb
