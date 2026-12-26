#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** HKDF-SHA-512 key derivation (RFC 5869). */
int hap_hkdf_sha512(const uint8_t *ikm, size_t ikm_len,
                    const char *salt, const char *info,
                    uint8_t *out, size_t out_len);

/** ChaCha20-Poly1305 AEAD encrypt with 12-byte nonce (4 zero bytes + 8-byte nonce/counter). */
int hap_chacha_encrypt(const uint8_t key[32], const uint8_t nonce12[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, uint8_t tag[16]);

/** ChaCha20-Poly1305 AEAD decrypt. Returns 0 on auth success. */
int hap_chacha_decrypt(const uint8_t key[32], const uint8_t nonce12[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t ct_len,
                       const uint8_t tag[16], uint8_t *pt);

/** Make 12-byte HAP nonce from 8-byte string (e.g. "PS-Msg05", "PV-Msg02"). */
void hap_nonce_from_str(const char str8[8], uint8_t nonce12[12]);

/** Make 12-byte HAP session nonce from 64-bit little-endian frame counter. */
void hap_nonce_from_u64(uint64_t ctr, uint8_t nonce12[12]);

/** Generate ephemeral X25519 keypair (32-byte little-endian scalar & public key). */
int hap_x25519_keygen(uint8_t sk[32], uint8_t pk[32]);

/** Compute X25519 shared secret (32-byte little-endian). */
int hap_x25519_shared(const uint8_t sk[32], const uint8_t peer_pk[32], uint8_t shared[32]);

/** SRP-6a (3072-bit RFC 5054, SHA-512, g=5) client computation for HAP Pair-Setup M3/M4. */
typedef struct {
    uint8_t pub_A[384];
    uint8_t K[64];       /* Shared session key H(S) */
    uint8_t M1[64];      /* Client proof */
    uint8_t M2[64];      /* Expected server proof */
} hap_srp_client_t;

int hap_srp_compute(hap_srp_client_t *srp,
                    const char *username, const char *password,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *pub_B, size_t pub_B_len);

/** SRP-6a (3072-bit RFC 5054, SHA-512, g=5) server computation for HAP Bridge Accessory. */
typedef struct {
    uint8_t salt[16];
    uint8_t priv_b[32];
    uint8_t pub_B[384];
    uint8_t verifier[384];
    uint8_t K[64];
    uint8_t M2[64];
} hap_srp_server_t;

/** Generate salt, verifier v, and server public key B for M2. */
int hap_srp_server_start(hap_srp_server_t *srp, const char *username, const char *password);

/** Verify client public key A and proof M1, producing session key K and server proof M2.
 *  Returns 0 on valid M1, -1 on mismatch/error. */
int hap_srp_server_verify(hap_srp_server_t *srp, const char *username,
                          const uint8_t *pub_A, size_t pub_A_len,
                          const uint8_t client_M1[64]);

/** Encrypted HAP-IP TCP session stream (1024-byte max chunks + 2B len + 16B tag). */
typedef struct {
    int      sock;
    uint8_t  c2a_key[32];   /* Controller -> Accessory */
    uint8_t  a2c_key[32];   /* Accessory  -> Controller */
    uint64_t c2a_ctr;
    uint64_t a2c_ctr;
    uint8_t  rx_plain[2048];
    size_t   rx_len;
    size_t   rx_pos;
} hap_session_t;

void hap_session_init(hap_session_t *s, int sock,
                      const uint8_t c2a_key[32], const uint8_t a2c_key[32]);

/** Encrypt and send plaintext bytes over HAP-IP session. */
int hap_session_send(hap_session_t *s, const uint8_t *data, size_t len);

/** Read decrypted bytes from HAP-IP session (blocks until at least 1 byte or timeout/err). */
int hap_session_recv(hap_session_t *s, uint8_t *out, size_t max_len);

#ifdef __cplusplus
}
#endif
