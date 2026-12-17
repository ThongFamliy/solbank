#include "types.hpp"

#include <cstring>
#include <fstream>
#include <sstream>

extern "C" {
#include "ed25519.h"
#include "sha256.h"
}

namespace sb {

std::string to_hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s(n * 2, '0');
    for (size_t i = 0; i < n; i++) { s[2 * i] = d[p[i] >> 4]; s[2 * i + 1] = d[p[i] & 15]; }
    return s;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw Error("invalid hex");
}

Bytes from_hex(const std::string& s) {
    if (s.size() % 2) throw Error("invalid hex length");
    Bytes b(s.size() / 2);
    for (size_t i = 0; i < b.size(); i++) b[i] = (uint8_t)(hexval(s[2 * i]) << 4 | hexval(s[2 * i + 1]));
    return b;
}

static const char* B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

std::string base58_encode(const uint8_t* p, size_t n) {
    size_t zeros = 0;
    while (zeros < n && p[zeros] == 0) zeros++;
    std::vector<uint8_t> digits;  // base58, little endian
    for (size_t i = zeros; i < n; i++) {
        int carry = p[i];
        for (auto& d : digits) { carry += d * 256; d = carry % 58; carry /= 58; }
        while (carry) { digits.push_back(carry % 58); carry /= 58; }
    }
    std::string s(zeros, '1');
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) s += B58[*it];
    return s;
}

Bytes base58_decode(const std::string& s) {
    size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == '1') zeros++;
    std::vector<uint8_t> bytes;  // little endian
    for (size_t i = zeros; i < s.size(); i++) {
        const char* pos = strchr(B58, s[i]);
        if (!pos || !*pos) throw Error("invalid base58 string");
        int carry = (int)(pos - B58);
        for (auto& b : bytes) { carry += b * 58; b = carry & 0xff; carry >>= 8; }
        while (carry) { bytes.push_back(carry & 0xff); carry >>= 8; }
    }
    Bytes out(zeros, 0);
    out.insert(out.end(), bytes.rbegin(), bytes.rend());
    return out;
}

Pubkey pubkey_from_b58(const std::string& s) {
    Bytes b = base58_decode(s);
    if (b.size() != 32) throw Error("invalid pubkey: " + s);
    Pubkey p;
    std::copy(b.begin(), b.end(), p.begin());
    return p;
}

Signature signature_from_b58(const std::string& s) {
    Bytes b = base58_decode(s);
    if (b.size() != 64) throw Error("invalid signature: " + s);
    Signature sig;
    std::copy(b.begin(), b.end(), sig.begin());
    return sig;
}

Hash sha256(const void* data, size_t len) {
    Hash h;
    sb_sha256(data, len, h.data());
    return h;
}

Hash hashv(std::initializer_list<std::pair<const void*, size_t>> parts) {
    sb_sha256_ctx c;
    sb_sha256_init(&c);
    for (auto& p : parts) sb_sha256_update(&c, p.first, p.second);
    Hash h;
    sb_sha256_final(&c, h.data());
    return h;
}

Hash merkle_root(const std::vector<Hash>& leaves) {
    if (leaves.empty()) return Hash{};
    static const uint8_t LEAF = 0, NODE = 1;
    std::vector<Hash> level;
    for (auto& l : leaves) level.push_back(hashv({{&LEAF, 1}, {l.data(), 32}}));
    while (level.size() > 1) {
        std::vector<Hash> next;
        for (size_t i = 0; i < level.size(); i += 2) {
            const Hash& a = level[i];
            const Hash& b = (i + 1 < level.size()) ? level[i + 1] : level[i];
            next.push_back(hashv({{&NODE, 1}, {a.data(), 32}, {b.data(), 32}}));
        }
        level.swap(next);
    }
    return level[0];
}

Keypair Keypair::generate() {
    std::array<uint8_t, 32> seed;
    if (sb_random_bytes(seed.data(), seed.size()) != 0) throw Error("random source unavailable");
    return from_seed(seed);
}

Keypair Keypair::from_seed(const std::array<uint8_t, 32>& seed) {
    Keypair k;
    sb_ed25519_keypair_from_seed(k.pubkey_.data(), k.secret_.data(), seed.data());
    return k;
}

Keypair Keypair::from_secret(const std::array<uint8_t, 64>& secret) {
    std::array<uint8_t, 32> seed;
    std::copy(secret.begin(), secret.begin() + 32, seed.begin());
    Keypair k = from_seed(seed);
    if (!std::equal(k.pubkey_.begin(), k.pubkey_.end(), secret.begin() + 32)) throw Error("keypair mismatch");
    return k;
}

Keypair Keypair::load(const std::string& path) {
    std::ifstream f(path);
    if (!f) throw Error("cannot open keypair file " + path);
    std::stringstream ss;
    ss << f.rdbuf();
    std::string s = ss.str();
    std::array<uint8_t, 64> secret{};
    size_t n = 0;
    for (size_t i = 0; i < s.size();) {
        if (isdigit((unsigned char)s[i])) {
            int v = 0;
            while (i < s.size() && isdigit((unsigned char)s[i])) v = v * 10 + (s[i++] - '0');
            if (n >= 64 || v > 255) throw Error("invalid keypair file " + path);
            secret[n++] = (uint8_t)v;
        } else {
            i++;
        }
    }
    if (n != 64) throw Error("invalid keypair file " + path);
    return from_secret(secret);
}

void Keypair::save(const std::string& path) const {
    std::ofstream f(path);
    if (!f) throw Error("cannot write keypair file " + path);
    f << "[";
    for (size_t i = 0; i < 64; i++) f << (i ? "," : "") << (int)secret_[i];
    f << "]\n";
}

Signature Keypair::sign(const uint8_t* msg, size_t len) const {
    Signature s;
    sb_ed25519_sign(s.data(), msg, len, secret_.data());
    return s;
}

bool verify_signature(const Signature& sig, const uint8_t* msg, size_t len, const Pubkey& pk) {
    return sb_ed25519_verify(sig.data(), msg, len, pk.data()) == 1;
}

std::optional<Pubkey> create_program_address(const std::vector<Bytes>& seeds, const Pubkey& program_id) {
    static const char MARKER[] = "ProgramDerivedAddress";
    sb_sha256_ctx c;
    sb_sha256_init(&c);
    for (auto& s : seeds) {
        if (s.size() > 32) throw Error("seed too long");
        sb_sha256_update(&c, s.data(), s.size());
    }
    sb_sha256_update(&c, program_id.data(), 32);
    sb_sha256_update(&c, MARKER, sizeof(MARKER) - 1);
    Pubkey p;
    sb_sha256_final(&c, p.data());
    if (sb_ed25519_is_on_curve(p.data())) return std::nullopt;
    return p;
}

std::pair<Pubkey, uint8_t> find_program_address(const std::vector<Bytes>& seeds, const Pubkey& program_id) {
    for (int bump = 255; bump >= 0; bump--) {
        std::vector<Bytes> s = seeds;
        s.push_back(Bytes{(uint8_t)bump});
        if (auto p = create_program_address(s, program_id)) return {*p, (uint8_t)bump};
    }
    throw Error("no valid program address");
}

}  // namespace sb
