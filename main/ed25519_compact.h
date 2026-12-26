#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Derive Ed25519 32-byte public key from 32-byte random seed. */
void ed25519_publickey(const uint8_t seed[32], uint8_t pk[32]);

/** Produce 64-byte Ed25519 signature (RFC 8032) over message. */
void ed25519_sign(const uint8_t *msg, size_t msg_len,
                  const uint8_t seed[32], const uint8_t pk[32],
                  uint8_t sig[64]);

/** Verify 64-byte Ed25519 signature. Returns 0 if valid, -1 if invalid. */
int ed25519_verify(const uint8_t *msg, size_t msg_len,
                   const uint8_t pk[32], const uint8_t sig[64]);

#ifdef __cplusplus
}
#endif
