#ifndef SB_SHA512_H
#define SB_SHA512_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
    uint64_t state[8];
    uint64_t total;
    uint8_t buf[128];
    size_t buflen;
} sb_sha512_ctx;
void sb_sha512_init(sb_sha512_ctx *c);
void sb_sha512_update(sb_sha512_ctx *c, const void *data, size_t len);
void sb_sha512_final(sb_sha512_ctx *c, uint8_t out[64]);
void sb_sha512(const void *data, size_t len, uint8_t out[64]);
#ifdef __cplusplus
}
#endif
#endif
