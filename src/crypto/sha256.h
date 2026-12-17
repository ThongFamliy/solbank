#ifndef SB_SHA256_H
#define SB_SHA256_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t state[8];
    uint64_t total;
    uint8_t buf[64];
    size_t buflen;
} sb_sha256_ctx;

void sb_sha256_init(sb_sha256_ctx *c);
void sb_sha256_update(sb_sha256_ctx *c, const void *data, size_t len);
void sb_sha256_final(sb_sha256_ctx *c, uint8_t out[32]);
void sb_sha256(const void *data, size_t len, uint8_t out[32]);

/* Proof of History: hash <- sha256(hash), n times. */
void sb_poh_hash_n(uint8_t hash[32], uint64_t n);

/* Portable C implementations (always available). */
void sb_sha256_compress_c(uint32_t state[8], const uint8_t *blocks, size_t nblocks);
void sb_poh_hash_n_c(uint8_t hash[32], uint64_t n);

/* Hand-written x86-64 assembly (src/asm). */
#if defined(SB_HAVE_ASM)
void sb_sha256_compress_x64(uint32_t state[8], const uint8_t *blocks, size_t nblocks);
void sb_poh_hash_n_x64(uint8_t hash[32], uint64_t n);
#endif

/* Select backend: 1 = assembly (if compiled in), 0 = C. Returns previous value. */
int sb_sha256_use_asm(int enable);
const char *sb_sha256_backend(void);

#ifdef __cplusplus
}
#endif
#endif
