#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace sb {

using Bytes = std::vector<uint8_t>;
using Hash = std::array<uint8_t, 32>;
using Pubkey = std::array<uint8_t, 32>;
using Signature = std::array<uint8_t, 64>;

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};

std::string to_hex(const uint8_t* p, size_t n);
template <size_t N> std::string to_hex(const std::array<uint8_t, N>& a) { return to_hex(a.data(), N); }
inline std::string to_hex(const Bytes& b) { return to_hex(b.data(), b.size()); }
Bytes from_hex(const std::string& s);

std::string base58_encode(const uint8_t* p, size_t n);
template <size_t N> std::string b58(const std::array<uint8_t, N>& a) { return base58_encode(a.data(), N); }
Bytes base58_decode(const std::string& s);
Pubkey pubkey_from_b58(const std::string& s);
Signature signature_from_b58(const std::string& s);

Hash sha256(const void* data, size_t len);
inline Hash sha256(const Bytes& b) { return sha256(b.data(), b.size()); }
Hash hashv(std::initializer_list<std::pair<const void*, size_t>> parts);
Hash merkle_root(const std::vector<Hash>& leaves);

class Keypair {
public:
    static Keypair generate();
    static Keypair from_seed(const std::array<uint8_t, 32>& seed);
    static Keypair from_secret(const std::array<uint8_t, 64>& secret);
    // Solana CLI compatible: JSON array of 64 numbers.
    static Keypair load(const std::string& path);
    void save(const std::string& path) const;

    const Pubkey& pubkey() const { return pubkey_; }
    Signature sign(const uint8_t* msg, size_t len) const;
    Signature sign(const Bytes& msg) const { return sign(msg.data(), msg.size()); }

private:
    std::array<uint8_t, 64> secret_{};
    Pubkey pubkey_{};
};

bool verify_signature(const Signature& sig, const uint8_t* msg, size_t len, const Pubkey& pk);
inline bool verify_signature(const Signature& sig, const Bytes& msg, const Pubkey& pk) {
    return verify_signature(sig, msg.data(), msg.size(), pk);
}

// Program-derived addresses (same construction as Solana).
std::optional<Pubkey> create_program_address(const std::vector<Bytes>& seeds, const Pubkey& program_id);
std::pair<Pubkey, uint8_t> find_program_address(const std::vector<Bytes>& seeds, const Pubkey& program_id);

inline Bytes to_bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
template <size_t N> Bytes to_bytes(const std::array<uint8_t, N>& a) { return Bytes(a.begin(), a.end()); }

}  // namespace sb
