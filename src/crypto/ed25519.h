#ifndef SB_ED25519_H
#define SB_ED25519_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Secret key layout (64 bytes): seed[32] || public_key[32] (same as Solana). */
void sb_ed25519_keypair_from_seed(uint8_t pk[32], uint8_t sk[64], const uint8_t seed[32]);
int sb_ed25519_keypair(uint8_t pk[32], uint8_t sk[64]);
void sb_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t len, const uint8_t sk[64]);
/* Returns 1 if valid, 0 otherwise. */
int sb_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t len, const uint8_t pk[32]);
/* Returns 1 if the 32 bytes decode to a valid curve point (used for program-derived addresses). */
int sb_ed25519_is_on_curve(const uint8_t p[32]);
/* OS CSPRNG. Returns 0 on success. */
int sb_random_bytes(void *buf, size_t len);
#ifdef __cplusplus
}
#endif
#endif
