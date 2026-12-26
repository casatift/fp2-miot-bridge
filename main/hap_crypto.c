#include "hap_crypto.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include "esp_log.h"
#include "esp_random.h"
#include "mbedtls/bignum.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/sha512.h"

static const char *TAG = "HAP-CRYPTO";

/* RFC 5054 3072-bit safe prime N (768 hex chars) */
static const char *SRP_N_HEX =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";

static int rng_cb(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    esp_fill_random(out, len);
    return 0;
}

int hap_hkdf_sha512(const uint8_t *ikm, size_t ikm_len,
                    const char *salt, const char *info,
                    uint8_t *out, size_t out_len)
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
    return mbedtls_hkdf(md,
                        (const unsigned char *)salt, salt ? strlen(salt) : 0,
                        ikm, ikm_len,
                        (const unsigned char *)info, info ? strlen(info) : 0,
                        out, out_len);
}

void hap_nonce_from_str(const char str8[8], uint8_t nonce12[12])
{
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, str8, 8);
}

void hap_nonce_from_u64(uint64_t ctr, uint8_t nonce12[12])
{
    memset(nonce12, 0, 4);
    for (int i = 0; i < 8; i++) {
        nonce12[4 + i] = (uint8_t)((ctr >> (8 * i)) & 0xFF);
    }
}

int hap_chacha_encrypt(const uint8_t key[32], const uint8_t nonce12[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, uint8_t tag[16])
{
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int rc = mbedtls_chachapoly_setkey(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(&ctx, pt_len, nonce12,
                                                aad, aad_len, pt, ct, tag);
    }
    mbedtls_chachapoly_free(&ctx);
    return rc;
}

int hap_chacha_decrypt(const uint8_t key[32], const uint8_t nonce12[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t ct_len,
                       const uint8_t tag[16], uint8_t *pt)
{
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int rc = mbedtls_chachapoly_setkey(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(&ctx, ct_len, nonce12,
                                             aad, aad_len, tag, ct, pt);
    }
    mbedtls_chachapoly_free(&ctx);
    return rc;
}

int hap_x25519_keygen(uint8_t sk[32], uint8_t pk[32])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    int rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (rc == 0) rc = mbedtls_ecdh_gen_public(&grp, &d, &Q, rng_cb, NULL);
    if (rc == 0) rc = mbedtls_mpi_write_binary_le(&d, sk, 32);
    if (rc == 0) rc = mbedtls_mpi_write_binary_le(&Q.MBEDTLS_PRIVATE(X), pk, 32);

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

int hap_x25519_shared(const uint8_t sk[32], const uint8_t peer_pk[32], uint8_t shared[32])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d, z;
    mbedtls_ecp_point Qp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Qp);

    int rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (rc == 0) rc = mbedtls_mpi_read_binary_le(&d, sk, 32);
    if (rc == 0) rc = mbedtls_mpi_read_binary_le(&Qp.MBEDTLS_PRIVATE(X), peer_pk, 32);
    if (rc == 0) rc = mbedtls_mpi_lset(&Qp.MBEDTLS_PRIVATE(Z), 1);
    if (rc == 0) rc = mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, rng_cb, NULL);
    if (rc == 0) rc = mbedtls_mpi_write_binary_le(&z, shared, 32);

    mbedtls_ecp_point_free(&Qp);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

/* Strip leading zero bytes for SRP minimal big-endian representation */
static const uint8_t *strip_zeros(const uint8_t *p, size_t len, size_t *out_len)
{
    while (len > 1 && *p == 0) { p++; len--; }
    *out_len = len;
    return p;
}

int hap_srp_compute(hap_srp_client_t *srp,
                    const char *username, const char *password,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *pub_B, size_t pub_B_len)
{
    int rc = -1;
    mbedtls_mpi N, g, a, A, B, k, u, x, S, tmp1, tmp2, tmp3;
    mbedtls_mpi_init(&N); mbedtls_mpi_init(&g); mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&A); mbedtls_mpi_init(&B); mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&u); mbedtls_mpi_init(&x); mbedtls_mpi_init(&S);
    mbedtls_mpi_init(&tmp1); mbedtls_mpi_init(&tmp2); mbedtls_mpi_init(&tmp3);

    uint8_t *N_bin = malloc(384);
    uint8_t *g_pad = calloc(1, 384);
    uint8_t *B_pad = calloc(1, 384);
    uint8_t *S_bin = malloc(384);
    if (!N_bin || !g_pad || !B_pad || !S_bin) goto cleanup;

    if (mbedtls_mpi_read_string(&N, 16, SRP_N_HEX) != 0) goto cleanup;
    if (mbedtls_mpi_lset(&g, 5) != 0) goto cleanup;
    if (mbedtls_mpi_write_binary(&N, N_bin, 384) != 0) goto cleanup;
    g_pad[383] = 5;

    if (mbedtls_mpi_read_binary(&B, pub_B, pub_B_len) != 0) goto cleanup;
    /* Verify B % N != 0 */
    if (mbedtls_mpi_mod_mpi(&tmp1, &B, &N) != 0 || mbedtls_mpi_cmp_int(&tmp1, 0) == 0) {
        ESP_LOGE(TAG, "SRP invalid server B");
        goto cleanup;
    }
    if (mbedtls_mpi_write_binary(&B, B_pad, 384) != 0) goto cleanup;

    /* k = H(N | PAD(g)) */
    uint8_t k_hash[64];
    mbedtls_sha512_context sha;
    mbedtls_sha512_init(&sha);
    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, N_bin, 384);
    mbedtls_sha512_update(&sha, g_pad, 384);
    mbedtls_sha512_finish(&sha, k_hash);
    if (mbedtls_mpi_read_binary(&k, k_hash, 64) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }

    /* Random 32-byte private key a, A = g^a mod N */
    uint8_t a_raw[32];
    esp_fill_random(a_raw, sizeof(a_raw));
    if (mbedtls_mpi_read_binary(&a, a_raw, sizeof(a_raw)) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_exp_mod(&A, &g, &a, &N, NULL) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_write_binary(&A, srp->pub_A, 384) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }

    /* u = H(PAD(A) | PAD(B)) */
    uint8_t u_hash[64];
    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, srp->pub_A, 384);
    mbedtls_sha512_update(&sha, B_pad, 384);
    mbedtls_sha512_finish(&sha, u_hash);
    if (mbedtls_mpi_read_binary(&u, u_hash, 64) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }

    /* x = H(salt | H(username ":" password)) */
    uint8_t inner_h[64], x_hash[64];
    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, (const uint8_t *)username, strlen(username));
    mbedtls_sha512_update(&sha, (const uint8_t *)":", 1);
    mbedtls_sha512_update(&sha, (const uint8_t *)password, strlen(password));
    mbedtls_sha512_finish(&sha, inner_h);

    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, salt, salt_len);
    mbedtls_sha512_update(&sha, inner_h, 64);
    mbedtls_sha512_finish(&sha, x_hash);
    if (mbedtls_mpi_read_binary(&x, x_hash, 64) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }

    /* S = (B - k * g^x)^(a + u * x) mod N */
    if (mbedtls_mpi_exp_mod(&tmp1, &g, &x, &N, NULL) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_mul_mpi(&tmp2, &k, &tmp1) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_mod_mpi(&tmp2, &tmp2, &N) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_sub_mpi(&tmp1, &B, &tmp2) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_cmp_int(&tmp1, 0) < 0) {
        if (mbedtls_mpi_add_mpi(&tmp1, &tmp1, &N) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    }
    if (mbedtls_mpi_mul_mpi(&tmp2, &u, &x) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_add_mpi(&tmp3, &a, &tmp2) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_exp_mod(&S, &tmp1, &tmp3, &N, NULL) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_write_binary(&S, S_bin, 384) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }

    /* K = H(S) with leading zeros stripped */
    size_t S_len = 0;
    const uint8_t *S_ptr = strip_zeros(S_bin, 384, &S_len);
    mbedtls_sha512(S_ptr, S_len, srp->K, 0);

    /* H(N) xor H(g) */
    uint8_t hN[64], hG[64], hXor[64], hI[64];
    uint8_t g_byte = 5;
    mbedtls_sha512(N_bin, 384, hN, 0);
    mbedtls_sha512(&g_byte, 1, hG, 0);
    for (int i = 0; i < 64; i++) hXor[i] = hN[i] ^ hG[i];
    mbedtls_sha512((const uint8_t *)username, strlen(username), hI, 0);

    /* M1 = H( (H(N)^H(g)) | H(I) | salt | A | B | K ) */
    size_t A_len = 0, B_len = 0;
    const uint8_t *A_ptr = strip_zeros(srp->pub_A, 384, &A_len);
    const uint8_t *B_ptr = strip_zeros(B_pad, 384, &B_len);

    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, hXor, 64);
    mbedtls_sha512_update(&sha, hI, 64);
    mbedtls_sha512_update(&sha, salt, salt_len);
    mbedtls_sha512_update(&sha, A_ptr, A_len);
    mbedtls_sha512_update(&sha, B_ptr, B_len);
    mbedtls_sha512_update(&sha, srp->K, 64);
    mbedtls_sha512_finish(&sha, srp->M1);

    /* M2 = H(A | M1 | K) */
    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, A_ptr, A_len);
    mbedtls_sha512_update(&sha, srp->M1, 64);
    mbedtls_sha512_update(&sha, srp->K, 64);
    mbedtls_sha512_finish(&sha, srp->M2);
    mbedtls_sha512_free(&sha);

    rc = 0;

cleanup:
    free(N_bin); free(g_pad); free(B_pad); free(S_bin);
    mbedtls_mpi_free(&N); mbedtls_mpi_free(&g); mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&A); mbedtls_mpi_free(&B); mbedtls_mpi_free(&k);
    mbedtls_mpi_free(&u); mbedtls_mpi_free(&x); mbedtls_mpi_free(&S);
    mbedtls_mpi_free(&tmp1); mbedtls_mpi_free(&tmp2); mbedtls_mpi_free(&tmp3);
    return rc;
}

int hap_srp_server_start(hap_srp_server_t *srp, const char *username, const char *password)
{
    int rc = -1;
    mbedtls_mpi N, g, k, x, v, b, B, kv, gb;
    mbedtls_mpi_init(&N); mbedtls_mpi_init(&g); mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&x); mbedtls_mpi_init(&v); mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&B); mbedtls_mpi_init(&kv); mbedtls_mpi_init(&gb);

    uint8_t *N_bin = malloc(384);
    uint8_t *g_pad = calloc(1, 384);
    if (!N_bin || !g_pad) goto cleanup;

    if (mbedtls_mpi_read_string(&N, 16, SRP_N_HEX) != 0) goto cleanup;
    if (mbedtls_mpi_lset(&g, 5) != 0) goto cleanup;
    if (mbedtls_mpi_write_binary(&N, N_bin, 384) != 0) goto cleanup;
    g_pad[383] = 5;

    esp_fill_random(srp->salt, sizeof(srp->salt));
    esp_fill_random(srp->priv_b, sizeof(srp->priv_b));

    /* k = H(N | PAD(g)) */
    uint8_t k_hash[64];
    mbedtls_sha512_context sha;
    mbedtls_sha512_init(&sha);
    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, N_bin, 384);
    mbedtls_sha512_update(&sha, g_pad, 384);
    mbedtls_sha512_finish(&sha, k_hash);
    if (mbedtls_mpi_read_binary(&k, k_hash, 64) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }

    /* x = H(salt | H(username ":" password)) */
    uint8_t inner_h[64], x_hash[64];
    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, (const uint8_t *)username, strlen(username));
    mbedtls_sha512_update(&sha, (const uint8_t *)":", 1);
    mbedtls_sha512_update(&sha, (const uint8_t *)password, strlen(password));
    mbedtls_sha512_finish(&sha, inner_h);

    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, srp->salt, sizeof(srp->salt));
    mbedtls_sha512_update(&sha, inner_h, 64);
    mbedtls_sha512_finish(&sha, x_hash);
    mbedtls_sha512_free(&sha);

    if (mbedtls_mpi_read_binary(&x, x_hash, 64) != 0) goto cleanup;
    if (mbedtls_mpi_exp_mod(&v, &g, &x, &N, NULL) != 0) goto cleanup;
    if (mbedtls_mpi_write_binary(&v, srp->verifier, 384) != 0) goto cleanup;

    /* B = (k*v + g^b) mod N */
    if (mbedtls_mpi_read_binary(&b, srp->priv_b, sizeof(srp->priv_b)) != 0) goto cleanup;
    if (mbedtls_mpi_exp_mod(&gb, &g, &b, &N, NULL) != 0) goto cleanup;
    if (mbedtls_mpi_mul_mpi(&kv, &k, &v) != 0) goto cleanup;
    if (mbedtls_mpi_add_mpi(&B, &kv, &gb) != 0) goto cleanup;
    if (mbedtls_mpi_mod_mpi(&B, &B, &N) != 0) goto cleanup;
    if (mbedtls_mpi_write_binary(&B, srp->pub_B, 384) != 0) goto cleanup;

    rc = 0;

cleanup:
    free(N_bin); free(g_pad);
    mbedtls_mpi_free(&N); mbedtls_mpi_free(&g); mbedtls_mpi_free(&k);
    mbedtls_mpi_free(&x); mbedtls_mpi_free(&v); mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&B); mbedtls_mpi_free(&kv); mbedtls_mpi_free(&gb);
    return rc;
}

int hap_srp_server_verify(hap_srp_server_t *srp, const char *username,
                          const uint8_t *pub_A, size_t pub_A_len,
                          const uint8_t client_M1[64])
{
    int rc = -1;
    mbedtls_mpi N, A, b, v, u, S, vu, Avu;
    mbedtls_mpi_init(&N); mbedtls_mpi_init(&A); mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&v); mbedtls_mpi_init(&u); mbedtls_mpi_init(&S);
    mbedtls_mpi_init(&vu); mbedtls_mpi_init(&Avu);

    uint8_t *N_bin = malloc(384);
    uint8_t *A_pad = calloc(1, 384);
    uint8_t *S_bin = malloc(384);
    if (!N_bin || !A_pad || !S_bin) goto cleanup;

    if (mbedtls_mpi_read_string(&N, 16, SRP_N_HEX) != 0) goto cleanup;
    if (mbedtls_mpi_write_binary(&N, N_bin, 384) != 0) goto cleanup;

    if (mbedtls_mpi_read_binary(&A, pub_A, pub_A_len) != 0) goto cleanup;
    if (mbedtls_mpi_mod_mpi(&vu, &A, &N) != 0 || mbedtls_mpi_cmp_int(&vu, 0) == 0) goto cleanup;
    if (mbedtls_mpi_write_binary(&A, A_pad, 384) != 0) goto cleanup;

    /* u = H(PAD(A) | PAD(B)) */
    uint8_t u_hash[64];
    mbedtls_sha512_context sha;
    mbedtls_sha512_init(&sha);
    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, A_pad, 384);
    mbedtls_sha512_update(&sha, srp->pub_B, 384);
    mbedtls_sha512_finish(&sha, u_hash);
    if (mbedtls_mpi_read_binary(&u, u_hash, 64) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }

    /* S = (A * v^u)^b mod N */
    if (mbedtls_mpi_read_binary(&v, srp->verifier, 384) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_read_binary(&b, srp->priv_b, sizeof(srp->priv_b)) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_exp_mod(&vu, &v, &u, &N, NULL) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_mul_mpi(&Avu, &A, &vu) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_mod_mpi(&Avu, &Avu, &N) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_exp_mod(&S, &Avu, &b, &N, NULL) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }
    if (mbedtls_mpi_write_binary(&S, S_bin, 384) != 0) { mbedtls_sha512_free(&sha); goto cleanup; }

    /* K = H(S) */
    size_t S_len = 0;
    const uint8_t *S_ptr = strip_zeros(S_bin, 384, &S_len);
    mbedtls_sha512(S_ptr, S_len, srp->K, 0);

    /* Expected M1 = H((H(N)^H(g)) | H(I) | salt | A | B | K) */
    uint8_t hN[64], hG[64], hXor[64], hI[64], exp_M1[64];
    uint8_t g_byte = 5;
    mbedtls_sha512(N_bin, 384, hN, 0);
    mbedtls_sha512(&g_byte, 1, hG, 0);
    for (int i = 0; i < 64; i++) hXor[i] = hN[i] ^ hG[i];
    mbedtls_sha512((const uint8_t *)username, strlen(username), hI, 0);

    size_t A_len = 0, B_len = 0;
    const uint8_t *A_ptr = strip_zeros(A_pad, 384, &A_len);
    const uint8_t *B_ptr = strip_zeros(srp->pub_B, 384, &B_len);

    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, hXor, 64);
    mbedtls_sha512_update(&sha, hI, 64);
    mbedtls_sha512_update(&sha, srp->salt, sizeof(srp->salt));
    mbedtls_sha512_update(&sha, A_ptr, A_len);
    mbedtls_sha512_update(&sha, B_ptr, B_len);
    mbedtls_sha512_update(&sha, srp->K, 64);
    mbedtls_sha512_finish(&sha, exp_M1);

    if (memcmp(exp_M1, client_M1, 64) != 0) {
        mbedtls_sha512_free(&sha);
        goto cleanup;
    }

    /* M2 = H(A | M1 | K) */
    mbedtls_sha512_starts(&sha, 0);
    mbedtls_sha512_update(&sha, A_ptr, A_len);
    mbedtls_sha512_update(&sha, client_M1, 64);
    mbedtls_sha512_update(&sha, srp->K, 64);
    mbedtls_sha512_finish(&sha, srp->M2);
    mbedtls_sha512_free(&sha);

    rc = 0;

cleanup:
    free(N_bin); free(A_pad); free(S_bin);
    mbedtls_mpi_free(&N); mbedtls_mpi_free(&A); mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&v); mbedtls_mpi_free(&u); mbedtls_mpi_free(&S);
    mbedtls_mpi_free(&vu); mbedtls_mpi_free(&Avu);
    return rc;
}

static int send_all(int sock, const uint8_t *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(sock, buf + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_exact(int sock, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(sock, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return (got == 0) ? 0 : -1;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return (int)got;
}

void hap_session_init(hap_session_t *s, int sock,
                      const uint8_t c2a_key[32], const uint8_t a2c_key[32])
{
    memset(s, 0, sizeof(*s));
    s->sock = sock;
    memcpy(s->c2a_key, c2a_key, 32);
    memcpy(s->a2c_key, a2c_key, 32);
}

int hap_session_send(hap_session_t *s, const uint8_t *data, size_t len)
{
    uint8_t frame[2 + 1024 + 16];
    size_t off = 0;
    while (off < len) {
        uint16_t chunk = (uint16_t)((len - off > 1024) ? 1024 : (len - off));
        frame[0] = (uint8_t)(chunk & 0xFF);
        frame[1] = (uint8_t)(chunk >> 8);
        uint8_t nonce[12];
        hap_nonce_from_u64(s->c2a_ctr++, nonce);
        if (hap_chacha_encrypt(s->c2a_key, nonce, frame, 2,
                               data + off, chunk, frame + 2, frame + 2 + chunk) != 0) {
            return -1;
        }
        if (send_all(s->sock, frame, 2 + chunk + 16) != 0) return -1;
        off += chunk;
    }
    return 0;
}

int hap_session_recv(hap_session_t *s, uint8_t *out, size_t max_len)
{
    if (s->rx_pos < s->rx_len) {
        size_t avail = s->rx_len - s->rx_pos;
        size_t take = (avail < max_len) ? avail : max_len;
        memcpy(out, s->rx_plain + s->rx_pos, take);
        s->rx_pos += take;
        if (s->rx_pos == s->rx_len) { s->rx_pos = 0; s->rx_len = 0; }
        return (int)take;
    }

    uint8_t aad[2];
    int r = recv_exact(s->sock, aad, 2);
    if (r <= 0) return r; /* 0=timeout, -1=closed/error */

    uint16_t clen = (uint16_t)aad[0] | ((uint16_t)aad[1] << 8);
    if (clen == 0 || clen > 1024) return -1;

    uint8_t ct[1024 + 16];
    if (recv_exact(s->sock, ct, clen + 16) != (int)(clen + 16)) return -1;

    uint8_t nonce[12];
    hap_nonce_from_u64(s->a2c_ctr++, nonce);
    if (hap_chacha_decrypt(s->a2c_key, nonce, aad, 2, ct, clen, ct + clen, s->rx_plain) != 0) {
        ESP_LOGE(TAG, "HAP decrypt auth failed");
        return -1;
    }
    s->rx_len = clen;
    s->rx_pos = 0;
    return hap_session_recv(s, out, max_len);
}
