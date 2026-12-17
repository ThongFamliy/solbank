#include "sha256.h"
#include <string.h>

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

static const uint32_t IV256[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                  0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

void sb_sha256_compress_c(uint32_t st[8], const uint8_t *p, size_t nblocks) {
    uint32_t w[64];
    while (nblocks--) {
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ROTR(w[i-15], 7) ^ ROTR(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = ROTR(w[i-2], 17) ^ ROTR(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
        for (int i = 0; i < 64; i++) {
            uint32_t t1 = h + (ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
            uint32_t t2 = (ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
        p += 64;
    }
}

#if defined(SB_HAVE_ASM)
static int g_use_asm = 1;
#else
static int g_use_asm = 0;
#endif

int sb_sha256_use_asm(int enable) {
    int prev = g_use_asm;
#if defined(SB_HAVE_ASM)
    g_use_asm = enable ? 1 : 0;
#else
    (void)enable;
#endif
    return prev;
}

const char *sb_sha256_backend(void) { return g_use_asm ? "x86-64 asm" : "portable C"; }

static void compress(uint32_t st[8], const uint8_t *p, size_t n) {
#if defined(SB_HAVE_ASM)
    if (g_use_asm) { sb_sha256_compress_x64(st, p, n); return; }
#endif
    sb_sha256_compress_c(st, p, n);
}

void sb_sha256_init(sb_sha256_ctx *c) {
    memcpy(c->state, IV256, sizeof IV256);
    c->total = 0;
    c->buflen = 0;
}

void sb_sha256_update(sb_sha256_ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    c->total += len;
    if (c->buflen) {
        size_t take = 64 - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take; p += take; len -= take;
        if (c->buflen < 64) return;
        compress(c->state, c->buf, 1);
        c->buflen = 0;
    }
    if (len >= 64) {
        size_t n = len / 64;
        compress(c->state, p, n);
        p += n * 64; len -= n * 64;
    }
    if (len) { memcpy(c->buf, p, len); c->buflen = len; }
}

void sb_sha256_final(sb_sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8;
    uint8_t pad[72] = {0x80};
    size_t padlen = (c->buflen < 56) ? (56 - c->buflen) : (120 - c->buflen);
    for (int i = 0; i < 8; i++) pad[padlen + i] = (uint8_t)(bits >> (56 - 8 * i));
    sb_sha256_update(c, pad, padlen + 8);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (uint8_t)(c->state[i] >> 24); out[4*i+1] = (uint8_t)(c->state[i] >> 16);
        out[4*i+2] = (uint8_t)(c->state[i] >> 8); out[4*i+3] = (uint8_t)c->state[i];
    }
}

void sb_sha256(const void *data, size_t len, uint8_t out[32]) {
    sb_sha256_ctx c;
    sb_sha256_init(&c);
    sb_sha256_update(&c, data, len);
    sb_sha256_final(&c, out);
}

void sb_poh_hash_n_c(uint8_t hash[32], uint64_t n) {
    uint8_t block[64] = {0};
    memcpy(block, hash, 32);
    block[32] = 0x80;
    block[62] = 0x01; /* message length = 256 bits */
    while (n--) {
        uint32_t st[8];
        memcpy(st, IV256, sizeof st);
        sb_sha256_compress_c(st, block, 1);
        for (int i = 0; i < 8; i++) {
            block[4*i] = (uint8_t)(st[i] >> 24); block[4*i+1] = (uint8_t)(st[i] >> 16);
            block[4*i+2] = (uint8_t)(st[i] >> 8); block[4*i+3] = (uint8_t)st[i];
        }
    }
    memcpy(hash, block, 32);
}

void sb_poh_hash_n(uint8_t hash[32], uint64_t n) {
#if defined(SB_HAVE_ASM)
    if (g_use_asm) { sb_poh_hash_n_x64(hash, n); return; }
#endif
    sb_poh_hash_n_c(hash, n);
}
