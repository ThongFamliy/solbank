/* Ed25519 (RFC 8032) — group/scalar code derived from the public-domain TweetNaCl,
   with a 64-bit radix-2^51 field implementation (as in ed25519-donna/ref10). */
#include "ed25519.h"
#include "sha512.h"
#include <string.h>
#include <sys/random.h>
#include <errno.h>

typedef uint8_t u8;
typedef int64_t i64;
typedef uint64_t gf[5]; /* radix 2^51 field elements mod 2^255-19 */
typedef unsigned __int128 u128;

#define FOR(i, n) for (i = 0; i < (n); ++i)
#define MASK51 0x7ffffffffffffULL

static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf D = {0x34dca135978a3ULL, 0x1a8283b156ebdULL, 0x5e7a26001c029ULL, 0x739c663a03cbbULL, 0x52036cee2b6ffULL};
static const gf D2 = {0x69b9426b2f159ULL, 0x35050762add7aULL, 0x3cf44c0038052ULL, 0x6738cc7407977ULL, 0x2406d9dc56dffULL};
static const gf X = {0x62d608f25d51aULL, 0x412a4b4f6592aULL, 0x75b7171a4b31dULL, 0x1ff60527118feULL, 0x216936d3cd6e5ULL};
static const gf Y = {0x6666666666658ULL, 0x4ccccccccccccULL, 0x1999999999999ULL, 0x3333333333333ULL, 0x6666666666666ULL};
static const gf I = {0x61b274a0ea0b0ULL, 0xd5a5fc8f189dULL, 0x7ef5e9cbd0c60ULL, 0x78595a6804c9eULL, 0x2b8324804fc1dULL};

static int verify32(const u8 *x, const u8 *y) {
    unsigned d = 0;
    int i;
    FOR(i, 32) d |= x[i] ^ y[i];
    return (1 & ((d - 1) >> 8)) - 1; /* 0 if equal, -1 otherwise */
}

static void set25519(gf r, const gf a) { int i; FOR(i, 5) r[i] = a[i]; }

static void car25519(gf o) {
    uint64_t c;
    c = o[0] >> 51; o[0] &= MASK51; o[1] += c;
    c = o[1] >> 51; o[1] &= MASK51; o[2] += c;
    c = o[2] >> 51; o[2] &= MASK51; o[3] += c;
    c = o[3] >> 51; o[3] &= MASK51; o[4] += c;
    c = o[4] >> 51; o[4] &= MASK51; o[0] += 19 * c;
}

static void sel25519(gf p, gf q, int b) {
    uint64_t t, c = (uint64_t)0 - (uint64_t)b;
    int i;
    FOR(i, 5) { t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}

static void pack25519(u8 *o, const gf n) {
    gf t;
    uint64_t q, c;
    int i;
    set25519(t, n);
    car25519(t);
    car25519(t);
    /* q = 1 iff t >= p */
    q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    t[0] += 19 * q;
    c = t[0] >> 51; t[0] &= MASK51; t[1] += c;
    c = t[1] >> 51; t[1] &= MASK51; t[2] += c;
    c = t[2] >> 51; t[2] &= MASK51; t[3] += c;
    c = t[3] >> 51; t[3] &= MASK51; t[4] += c;
    t[4] &= MASK51;
    uint64_t w[4] = {t[0] | t[1] << 51, t[1] >> 13 | t[2] << 38, t[2] >> 26 | t[3] << 25, t[3] >> 39 | t[4] << 12};
    FOR(i, 32) o[i] = (u8)(w[i / 8] >> (8 * (i % 8)));
}

static int neq25519(const gf a, const gf b) {
    u8 c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    return verify32(c, d);
}

static u8 par25519(const gf a) { u8 d[32]; pack25519(d, a); return d[0] & 1; }

static void unpack25519(gf o, const u8 *n) {
    uint64_t w[4] = {0, 0, 0, 0};
    int i;
    FOR(i, 32) w[i / 8] |= (uint64_t)n[i] << (8 * (i % 8));
    o[0] = w[0] & MASK51;
    o[1] = (w[0] >> 51 | w[1] << 13) & MASK51;
    o[2] = (w[1] >> 38 | w[2] << 26) & MASK51;
    o[3] = (w[2] >> 25 | w[3] << 39) & MASK51;
    o[4] = (w[3] >> 12) & MASK51;
}

/* Inputs to A/Z/M are kept weakly reduced (limbs < 2^52). */
static void A(gf o, const gf a, const gf b) {
    int i;
    FOR(i, 5) o[i] = a[i] + b[i];
    car25519(o);
}

static void Z(gf o, const gf a, const gf b) {
    /* a + 4p - b keeps every limb non-negative */
    o[0] = a[0] + 0x1fffffffffffb4ULL - b[0];
    o[1] = a[1] + 0x1ffffffffffffcULL - b[1];
    o[2] = a[2] + 0x1ffffffffffffcULL - b[2];
    o[3] = a[3] + 0x1ffffffffffffcULL - b[3];
    o[4] = a[4] + 0x1ffffffffffffcULL - b[4];
    car25519(o);
}

static void M(gf o, const gf a, const gf b) {
    uint64_t b1 = 19 * b[1], b2 = 19 * b[2], b3 = 19 * b[3], b4 = 19 * b[4];
    u128 t0 = (u128)a[0] * b[0] + (u128)a[1] * b4 + (u128)a[2] * b3 + (u128)a[3] * b2 + (u128)a[4] * b1;
    u128 t1 = (u128)a[0] * b[1] + (u128)a[1] * b[0] + (u128)a[2] * b4 + (u128)a[3] * b3 + (u128)a[4] * b2;
    u128 t2 = (u128)a[0] * b[2] + (u128)a[1] * b[1] + (u128)a[2] * b[0] + (u128)a[3] * b4 + (u128)a[4] * b3;
    u128 t3 = (u128)a[0] * b[3] + (u128)a[1] * b[2] + (u128)a[2] * b[1] + (u128)a[3] * b[0] + (u128)a[4] * b4;
    u128 t4 = (u128)a[0] * b[4] + (u128)a[1] * b[3] + (u128)a[2] * b[2] + (u128)a[3] * b[1] + (u128)a[4] * b[0];
    uint64_t c;
    t1 += (uint64_t)(t0 >> 51); o[0] = (uint64_t)t0 & MASK51;
    t2 += (uint64_t)(t1 >> 51); o[1] = (uint64_t)t1 & MASK51;
    t3 += (uint64_t)(t2 >> 51); o[2] = (uint64_t)t2 & MASK51;
    t4 += (uint64_t)(t3 >> 51); o[3] = (uint64_t)t3 & MASK51;
    c = (uint64_t)(t4 >> 51);   o[4] = (uint64_t)t4 & MASK51;
    o[0] += 19 * c;
    c = o[0] >> 51; o[0] &= MASK51; o[1] += c;
}

static void S(gf o, const gf a) { M(o, a, a); }

static void inv25519(gf o, const gf i) {
    gf c;
    int a;
    set25519(c, i);
    for (a = 253; a >= 0; a--) { S(c, c); if (a != 2 && a != 4) M(c, c, i); }
    set25519(o, c);
}

static void pow2523(gf o, const gf i) {
    gf c;
    int a;
    set25519(c, i);
    for (a = 250; a >= 0; a--) { S(c, c); if (a != 1) M(c, c, i); }
    set25519(o, c);
}

static void add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    Z(a, p[1], p[0]); Z(t, q[1], q[0]); M(a, a, t);
    A(b, p[0], p[1]); A(t, q[0], q[1]); M(b, b, t);
    M(c, p[3], q[3]); M(c, c, D2);
    M(d, p[2], q[2]); A(d, d, d);
    Z(e, b, a); Z(f, d, c); A(g, d, c); A(h, b, a);
    M(p[0], e, f); M(p[1], h, g); M(p[2], g, f); M(p[3], e, h);
}

static void cswap(gf p[4], gf q[4], u8 b) { int i; FOR(i, 4) sel25519(p[i], q[i], b); }

static void pack(u8 *r, gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    M(tx, p[0], zi);
    M(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= par25519(tx) << 7;
}

static void scalarmult(gf p[4], gf q[4], const u8 *s) {
    int i;
    set25519(p[0], gf0); set25519(p[1], gf1); set25519(p[2], gf1); set25519(p[3], gf0);
    for (i = 255; i >= 0; --i) {
        u8 b = (s[i / 8] >> (i & 7)) & 1;
        cswap(p, q, b);
        add(q, p);
        add(p, p);
        cswap(p, q, b);
    }
}

static void scalarbase(gf p[4], const u8 *s) {
    gf q[4];
    set25519(q[0], X); set25519(q[1], Y); set25519(q[2], gf1); M(q[3], X, Y);
    scalarmult(p, q, s);
}

static const i64 L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                          0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0,
                          0, 0, 0, 0, 0, 0, 0, 0x10};

static void modL(u8 *r, i64 x[64]) {
    i64 carry;
    int i, j;
    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    FOR(j, 32) {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    FOR(j, 32) x[j] -= carry * L[j];
    FOR(i, 32) {
        x[i + 1] += x[i] >> 8;
        r[i] = (u8)(x[i] & 255);
    }
}

static void reduce(u8 *r) {
    i64 x[64];
    int i;
    FOR(i, 64) x[i] = (i64)r[i];
    FOR(i, 64) r[i] = 0;
    modL(r, x);
}

static int unpackneg(gf r[4], const u8 p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], gf1);
    unpack25519(r[1], p);
    S(num, r[1]);
    M(den, num, D);
    Z(num, num, r[2]);
    A(den, r[2], den);
    S(den2, den);
    S(den4, den2);
    M(den6, den4, den2);
    M(t, den6, num);
    M(t, t, den);
    pow2523(t, t);
    M(t, t, num);
    M(t, t, den);
    M(t, t, den);
    M(r[0], t, den);
    S(chk, r[0]);
    M(chk, chk, den);
    if (neq25519(chk, num)) M(r[0], r[0], I);
    S(chk, r[0]);
    M(chk, chk, den);
    if (neq25519(chk, num)) return -1;
    if (par25519(r[0]) == (p[31] >> 7)) Z(r[0], gf0, r[0]);
    M(r[3], r[0], r[1]);
    return 0;
}

int sb_random_bytes(void *buf, size_t len) {
    u8 *p = (u8 *)buf;
    while (len) {
        ssize_t n = getrandom(p, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

void sb_ed25519_keypair_from_seed(uint8_t pk[32], uint8_t sk[64], const uint8_t seed[32]) {
    u8 d[64];
    gf p[4];
    sb_sha512(seed, 32, d);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    scalarbase(p, d);
    pack(pk, p);
    memcpy(sk, seed, 32);
    memcpy(sk + 32, pk, 32);
}

int sb_ed25519_keypair(uint8_t pk[32], uint8_t sk[64]) {
    u8 seed[32];
    if (sb_random_bytes(seed, 32) != 0) return -1;
    sb_ed25519_keypair_from_seed(pk, sk, seed);
    return 0;
}

void sb_ed25519_sign(uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t sk[64]) {
    u8 d[64], h[64], r[64];
    i64 x[64];
    gf p[4];
    int i, j;
    sb_sha512_ctx c;

    sb_sha512(sk, 32, d);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;

    sb_sha512_init(&c);
    sb_sha512_update(&c, d + 32, 32);
    sb_sha512_update(&c, m, n);
    sb_sha512_final(&c, r);
    reduce(r);
    scalarbase(p, r);
    pack(sig, p);

    sb_sha512_init(&c);
    sb_sha512_update(&c, sig, 32);
    sb_sha512_update(&c, sk + 32, 32);
    sb_sha512_update(&c, m, n);
    sb_sha512_final(&c, h);
    reduce(h);

    FOR(i, 64) x[i] = 0;
    FOR(i, 32) x[i] = (i64)r[i];
    FOR(i, 32) FOR(j, 32) x[i + j] += (i64)h[i] * (i64)d[j];
    modL(sig + 32, x);
}

int sb_ed25519_verify(const uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t pk[32]) {
    u8 t[32], h[64];
    gf p[4], q[4];
    sb_sha512_ctx c;
    if (sig[63] & 224) return 0;
    if (unpackneg(q, pk)) return 0;
    sb_sha512_init(&c);
    sb_sha512_update(&c, sig, 32);
    sb_sha512_update(&c, pk, 32);
    sb_sha512_update(&c, m, n);
    sb_sha512_final(&c, h);
    reduce(h);
    scalarmult(p, q, h);
    scalarbase(q, sig + 32);
    add(p, q);
    pack(t, p);
    return verify32(sig, t) == 0;
}

int sb_ed25519_is_on_curve(const uint8_t p[32]) {
    gf q[4];
    return unpackneg(q, p) == 0;
}
