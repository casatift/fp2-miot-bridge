#include "hap_controller.h"
#include "hap_bridge.h"
#include "app_config.h"
#include "ed25519_compact.h"
#include "hap_crypto.h"
#include "hap_tlv8.h"

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "cJSON.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mdns.h"

static const char *TAG = "HAP-CTRL";

typedef struct {
    int           sock;
    bool          active;
    hap_session_t sess;
    uint32_t      next_retry_ms;
    uint32_t      last_rx_ms;
    uint32_t      last_cnum;
    char          ev_buf[2048];
    size_t        ev_len;
} fp2_conn_t;

static fp2_conn_t          *s_conns;
static hap_ctrl_callbacks_t s_cbs;
static volatile bool        s_drop_req[MAX_FP2_DEVICES];
static volatile bool        s_resync_req[MAX_FP2_DEVICES];
static volatile bool        s_unpair_req[MAX_FP2_DEVICES];
static volatile int         s_unpair_res[MAX_FP2_DEVICES]; /* 0=pending, 1=remote_ok, -1=local_only */

static uint32_t now_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

static int tcp_connect_timeout(const char *ip, uint16_t port, int timeout_ms)
{
    int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0) return -1;

    struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(sock);
        return -1;
    }
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sock);
        return -1;
    }
    return sock;
}

static int sock_send_all(int sock, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(sock, p + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

/* Read an HTTP response (plain TCP, used during /pair-setup and /pair-verify) */
static int http_post_tlv_plain(int sock, const char *host, const char *path,
                               const uint8_t *req_tlv, size_t req_len,
                               uint8_t *resp_tlv, size_t resp_cap, int *http_status)
{
    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "POST %s HTTP/1.1\r\n"
                        "Host: %s\r\n"
                        "Content-Type: application/pairing+tlv8\r\n"
                        "Content-Length: %u\r\n"
                        "\r\n",
                        path, host, (unsigned)req_len);
    if (sock_send_all(sock, hdr, (size_t)hlen) != 0) return -1;
    if (req_len > 0 && sock_send_all(sock, req_tlv, req_len) != 0) return -1;

    uint8_t buf[2048];
    size_t got = 0;
    int header_end = -1;
    int content_len = -1;

    while (got < sizeof(buf) - 1) {
        ssize_t n = recv(sock, buf + got, sizeof(buf) - 1 - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
        buf[got] = 0;

        if (header_end < 0) {
            char *p = strstr((char *)buf, "\r\n\r\n");
            if (p) {
                header_end = (int)(p - (char *)buf) + 4;
                if (http_status) *http_status = atoi((char *)buf + 9);
                char *cl = strcasestr((char *)buf, "Content-Length:");
                if (cl && cl < p) content_len = atoi(cl + 15);
            }
        }
        if (header_end >= 0 && content_len >= 0 && (int)(got - header_end) >= content_len) {
            break;
        }
    }
    if (header_end < 0) return -1;
    size_t body_len = got - (size_t)header_end;
    if (content_len >= 0 && (size_t)content_len < body_len) body_len = (size_t)content_len;
    if (body_len > resp_cap) return -1;
    memcpy(resp_tlv, buf + header_end, body_len);
    return (int)body_len;
}

/* Read an HTTP response over encrypted HAP session (supports Content-Length and chunked) */
static int hap_http_request(hap_session_t *s, const char *method, const char *path,
                            const char *host, const char *body,
                            char **out_body, size_t *out_len)
{
    char hdr[320];
    size_t blen = body ? strlen(body) : 0;
    int hlen;
    if (blen > 0) {
        hlen = snprintf(hdr, sizeof(hdr),
                        "%s %s HTTP/1.1\r\n"
                        "Host: %s\r\n"
                        "Content-Type: application/hap+json\r\n"
                        "Content-Length: %u\r\n"
                        "\r\n",
                        method, path, host, (unsigned)blen);
    } else {
        hlen = snprintf(hdr, sizeof(hdr),
                        "%s %s HTTP/1.1\r\n"
                        "Host: %s\r\n"
                        "\r\n",
                        method, path, host);
    }

    if (hap_session_send(s, (const uint8_t *)hdr, (size_t)hlen) != 0) return -1;
    if (blen > 0 && hap_session_send(s, (const uint8_t *)body, blen) != 0) return -1;

    size_t cap = 4096;
    char *buf = malloc(cap);
    if (!buf) return -1;
    size_t got = 0;
    int header_end = -1;
    int content_len = -1;
    bool chunked = false;
    int status = 0;

    for (;;) {
        if (got + 1024 >= cap) {
            if (cap >= 48 * 1024) { free(buf); return -1; }
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) { free(buf); return -1; }
            buf = nb;
        }
        int n = hap_session_recv(s, (uint8_t *)buf + got, cap - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
        buf[got] = '\0';

        if (header_end < 0) {
            char *p = strstr(buf, "\r\n\r\n");
            if (p) {
                header_end = (int)(p - buf) + 4;
                status = atoi(buf + 9);
                char *cl = strcasestr(buf, "Content-Length:");
                if (cl && cl < p) content_len = atoi(cl + 15);
                char *te = strcasestr(buf, "Transfer-Encoding:");
                if (te && te < p && strcasestr(te, "chunked")) chunked = true;
            }
        }
        if (header_end >= 0) {
            if (status == 204) break;
            if (!chunked && content_len >= 0 && (int)(got - header_end) >= content_len) break;
            if (chunked && strstr(buf + header_end, "\r\n0\r\n\r\n")) break;
        }
    }

    if (header_end < 0) { free(buf); return -1; }

    if (status == 204 || !out_body) {
        free(buf);
        if (out_body) *out_body = NULL;
        if (out_len) *out_len = 0;
        return status;
    }

    char *raw = buf + header_end;
    size_t raw_len = got - (size_t)header_end;

    if (!chunked) {
        if (content_len >= 0 && (size_t)content_len < raw_len) raw_len = (size_t)content_len;
        char *res = malloc(raw_len + 1);
        if (!res) { free(buf); return -1; }
        memcpy(res, raw, raw_len);
        res[raw_len] = '\0';
        free(buf);
        *out_body = res;
        if (out_len) *out_len = raw_len;
        return status;
    }

    /* Decode HTTP chunked body in-place */
    char *res = malloc(raw_len + 1);
    if (!res) { free(buf); return -1; }
    size_t out_pos = 0;
    char *cur = raw;
    char *end = raw + raw_len;
    while (cur < end) {
        char *crlf = strstr(cur, "\r\n");
        if (!crlf) break;
        unsigned long clen = strtoul(cur, NULL, 16);
        cur = crlf + 2;
        if (clen == 0) break;
        if (cur + clen > end) break;
        memcpy(res + out_pos, cur, clen);
        out_pos += clen;
        cur += clen + 2;
    }
    res[out_pos] = '\0';
    free(buf);
    *out_body = res;
    if (out_len) *out_len = out_pos;
    return status;
}

/* ---------------- Pair-Setup (M1..M6) ---------------- */
int hap_controller_pair(const char *ip, uint16_t port,
                        const char *hap_id, const char *name,
                        const char *pin, char *err_msg, size_t err_cap)
{
    #define FAIL_PAIR(msg) do { \
        if (err_msg && err_cap) snprintf(err_msg, err_cap, "%s", msg); \
        ESP_LOGE(TAG, "Pair failed: %s", msg); \
        goto cleanup; \
    } while (0)

    int sock = -1;
    int ret = -1;
    hap_srp_client_t *srp = NULL;
    uint8_t *req = malloc(1024);
    uint8_t *resp = malloc(1024);
    if (!req || !resp) FAIL_PAIR("OOM");

    char host[32];
    snprintf(host, sizeof(host), "%s:%u", ip, port);
    sock = tcp_connect_timeout(ip, port, 6000);
    if (sock < 0) FAIL_PAIR("TCP connect failed");

    /* Normalize 8-digit PIN ("12345678" -> "123-45-678") */
    char pin_fmt[16] = {0};
    {
        char digits[12] = {0};
        int dn = 0;
        for (const char *p = pin; p && *p && dn < 8; p++) {
            if (*p >= '0' && *p <= '9') digits[dn++] = *p;
        }
        if (dn == 8) {
            snprintf(pin_fmt, sizeof(pin_fmt), "%.3s-%.2s-%.3s", digits, digits + 3, digits + 5);
        } else {
            snprintf(pin_fmt, sizeof(pin_fmt), "%.15s", pin ? pin : "");
        }
        ESP_LOGI(TAG, "Pairing %s:%u (pin_len=%u, fmt=%s)", ip, port, (unsigned)strlen(pin_fmt),
                 (strlen(pin_fmt) == 10) ? "XXX-XX-XXX" : "raw");
    }

    /* M1: Method=0 (Pair Setup), State=1 */
    hap_tlv_writer_t w;
    hap_tlv_writer_init(&w, req, 1024);
    hap_tlv_write_u8(&w, HAP_TLV_METHOD, 0x00);
    hap_tlv_write_u8(&w, HAP_TLV_STATE, 0x01);

    int st = 0;
    int rlen = http_post_tlv_plain(sock, host, "/pair-setup", req, w.len, resp, 1024, &st);
    if (rlen <= 0 || st != 200) FAIL_PAIR("M1/M2 HTTP error");

    uint8_t tlv_err = 0;
    if (hap_tlv_find(resp, (size_t)rlen, HAP_TLV_ERROR, &tlv_err, 1) > 0) {
        char em[48];
        snprintf(em, sizeof(em), "M2 HAP error=0x%02X (already paired?)", tlv_err);
        FAIL_PAIR(em);
    }

    uint8_t salt[32], pub_B[384];
    int salt_len = hap_tlv_find(resp, (size_t)rlen, HAP_TLV_SALT, salt, sizeof(salt));
    int B_len    = hap_tlv_find(resp, (size_t)rlen, HAP_TLV_PUBLIC_KEY, pub_B, sizeof(pub_B));
    ESP_LOGI(TAG, "M2 ok: salt_len=%d B_len=%d", salt_len, B_len);
    if (salt_len <= 0 || B_len <= 0) FAIL_PAIR("M2 missing salt or B");

    srp = calloc(1, sizeof(hap_srp_client_t));
    if (!srp) FAIL_PAIR("OOM srp");
    if (hap_srp_compute(srp, "Pair-Setup", pin_fmt, salt, (size_t)salt_len, pub_B, (size_t)B_len) != 0) {
        FAIL_PAIR("SRP-6a compute failed");
    }

    /* M3: State=3, PublicKey=A, Proof=M1 */
    hap_tlv_writer_init(&w, req, 1024);
    hap_tlv_write_u8(&w, HAP_TLV_STATE, 0x03);
    hap_tlv_write(&w, HAP_TLV_PUBLIC_KEY, srp->pub_A, 384);
    hap_tlv_write(&w, HAP_TLV_PROOF, srp->M1, 64);

    rlen = http_post_tlv_plain(sock, host, "/pair-setup", req, w.len, resp, 1024, &st);
    if (rlen <= 0 || st != 200) FAIL_PAIR("M3/M4 HTTP error");
    if (hap_tlv_find(resp, (size_t)rlen, HAP_TLV_ERROR, &tlv_err, 1) > 0) {
        char em[64];
        snprintf(em, sizeof(em), "M4 HAP error=0x%02X (02=Auth/PIN,05=MaxTries)", tlv_err);
        FAIL_PAIR(em);
    }

    uint8_t srv_M2[64];
    if (hap_tlv_find(resp, (size_t)rlen, HAP_TLV_PROOF, srv_M2, 64) != 64 ||
        memcmp(srv_M2, srp->M2, 64) != 0) {
        FAIL_PAIR("M4 server proof mismatch");
    }

    /* M5: Generate Controller Ed25519 keypair, sign iOSDeviceInfo, encrypt sub-TLV */
    uint8_t ctrl_sk[32], ctrl_pk[32];
    esp_fill_random(ctrl_sk, 32);
    ed25519_publickey(ctrl_sk, ctrl_pk);

    uint8_t iOSDeviceX[32], enc_key[32];
    hap_hkdf_sha512(srp->K, 64, "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info", iOSDeviceX, 32);
    hap_hkdf_sha512(srp->K, 64, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", enc_key, 32);

    const char *ctrl_id = app_config_net()->ctrl_id;
    size_t ctrl_id_len = strlen(ctrl_id);

    uint8_t info_buf[128];
    size_t info_len = 0;
    memcpy(info_buf + info_len, iOSDeviceX, 32); info_len += 32;
    memcpy(info_buf + info_len, ctrl_id, ctrl_id_len); info_len += ctrl_id_len;
    memcpy(info_buf + info_len, ctrl_pk, 32); info_len += 32;

    uint8_t sig[64];
    ed25519_sign(info_buf, info_len, ctrl_sk, ctrl_pk, sig);

    uint8_t sub_pt[256], sub_ct[256 + 16];
    hap_tlv_writer_t sw;
    hap_tlv_writer_init(&sw, sub_pt, sizeof(sub_pt));
    hap_tlv_write(&sw, HAP_TLV_IDENTIFIER, (const uint8_t *)ctrl_id, ctrl_id_len);
    hap_tlv_write(&sw, HAP_TLV_PUBLIC_KEY, ctrl_pk, 32);
    hap_tlv_write(&sw, HAP_TLV_SIGNATURE, sig, 64);

    uint8_t nonce[12];
    hap_nonce_from_str("PS-Msg05", nonce);
    if (hap_chacha_encrypt(enc_key, nonce, NULL, 0, sub_pt, sw.len, sub_ct, sub_ct + sw.len) != 0) {
        FAIL_PAIR("M5 encrypt failed");
    }

    hap_tlv_writer_init(&w, req, 1024);
    hap_tlv_write_u8(&w, HAP_TLV_STATE, 0x05);
    hap_tlv_write(&w, HAP_TLV_ENCRYPTED_DATA, sub_ct, sw.len + 16);

    rlen = http_post_tlv_plain(sock, host, "/pair-setup", req, w.len, resp, 1024, &st);
    if (rlen <= 0 || st != 200) FAIL_PAIR("M5/M6 HTTP error");
    if (hap_tlv_find(resp, (size_t)rlen, HAP_TLV_ERROR, &tlv_err, 1) > 0) {
        FAIL_PAIR("M6 accessory error");
    }

    uint8_t m6_enc[512], m6_pt[512];
    int m6_len = hap_tlv_find(resp, (size_t)rlen, HAP_TLV_ENCRYPTED_DATA, m6_enc, sizeof(m6_enc));
    if (m6_len <= 16) FAIL_PAIR("M6 missing encrypted data");

    hap_nonce_from_str("PS-Msg06", nonce);
    if (hap_chacha_decrypt(enc_key, nonce, NULL, 0, m6_enc, (size_t)(m6_len - 16),
                           m6_enc + m6_len - 16, m6_pt) != 0) {
        FAIL_PAIR("M6 decrypt failed");
    }

    uint8_t acc_id[48], acc_pk[32], acc_sig[64];
    int acc_id_len = hap_tlv_find(m6_pt, (size_t)(m6_len - 16), HAP_TLV_IDENTIFIER, acc_id, sizeof(acc_id) - 1);
    int acc_pk_len = hap_tlv_find(m6_pt, (size_t)(m6_len - 16), HAP_TLV_PUBLIC_KEY, acc_pk, 32);
    int acc_sg_len = hap_tlv_find(m6_pt, (size_t)(m6_len - 16), HAP_TLV_SIGNATURE, acc_sig, 64);
    if (acc_id_len <= 0 || acc_pk_len != 32 || acc_sg_len != 64) {
        FAIL_PAIR("M6 sub-TLV incomplete");
    }
    acc_id[acc_id_len] = '\0';

    /* Verify accessory Ed25519 signature */
    uint8_t accX[32];
    hap_hkdf_sha512(srp->K, 64, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info", accX, 32);
    info_len = 0;
    memcpy(info_buf + info_len, accX, 32); info_len += 32;
    memcpy(info_buf + info_len, acc_id, (size_t)acc_id_len); info_len += (size_t)acc_id_len;
    memcpy(info_buf + info_len, acc_pk, 32); info_len += 32;
    if (ed25519_verify(info_buf, info_len, acc_pk, acc_sig) != 0) {
        FAIL_PAIR("M6 accessory signature invalid");
    }

    /* Save paired FP2 into NVS config */
    app_config_lock();
    int idx = app_config_find_fp2_by_hap_id((const char *)acc_id);
    if (idx < 0 && hap_id && hap_id[0]) idx = app_config_find_fp2_by_hap_id(hap_id);
    if (idx < 0) idx = app_config_alloc_fp2();
    if (idx >= 0) {
        fp2_device_t *d = app_config_fp2(idx);
        d->paired = true;
        snprintf(d->hap_id, sizeof(d->hap_id), "%.23s", (const char *)acc_id);
        snprintf(d->ip, sizeof(d->ip), "%s", ip);
        d->port = port;
        if (name && name[0]) snprintf(d->name, sizeof(d->name), "%s", name);
        else snprintf(d->name, sizeof(d->name), "FP2-%d", idx + 1);
        memcpy(d->ctrl_sk, ctrl_sk, 32);
        memcpy(d->ctrl_pk, ctrl_pk, 32);
        memcpy(d->acc_pk, acc_pk, 32);
        d->last_err[0] = '\0';
        app_config_save_fp2(idx);
        if (s_conns) s_conns[idx].next_retry_ms = 0;
        ret = idx;
    }
    app_config_unlock();

    if (ret < 0) FAIL_PAIR("Max FP2 slots reached");
    hap_bridge_set_pin(pin_fmt, true); /* Reuse FP2's original 8-digit HomeKit PIN for Bridge */
    ESP_LOGI(TAG, "Successfully paired FP2[%d] (%s, id=%s)", ret, ip, (const char *)acc_id);

cleanup:
    if (sock >= 0) close(sock);
    free(srp);
    free(req);
    free(resp);
    return ret;
    #undef FAIL_PAIR
}

/* ---------------- Pair-Verify (M1..M4) ---------------- */
static int do_pair_verify(int fp2_idx, int sock, hap_session_t *sess)
{
    fp2_device_t *d = app_config_fp2(fp2_idx);
    if (!d || !d->paired) return -1;

    char host[32];
    snprintf(host, sizeof(host), "%s:%u", d->ip, d->port);

    uint8_t eph_sk[32], eph_pk[32];
    if (hap_x25519_keygen(eph_sk, eph_pk) != 0) return -1;

    uint8_t req[512], resp[512];
    hap_tlv_writer_t w;
    hap_tlv_writer_init(&w, req, sizeof(req));
    hap_tlv_write_u8(&w, HAP_TLV_STATE, 0x01);
    hap_tlv_write(&w, HAP_TLV_PUBLIC_KEY, eph_pk, 32);

    int st = 0;
    int rlen = http_post_tlv_plain(sock, host, "/pair-verify", req, w.len, resp, sizeof(resp), &st);
    if (rlen <= 0 || st != 200) return -1;

    uint8_t acc_eph_pk[32], m2_enc[256];
    if (hap_tlv_find(resp, (size_t)rlen, HAP_TLV_PUBLIC_KEY, acc_eph_pk, 32) != 32) return -1;
    int m2_len = hap_tlv_find(resp, (size_t)rlen, HAP_TLV_ENCRYPTED_DATA, m2_enc, sizeof(m2_enc));
    if (m2_len <= 16) return -1;

    uint8_t shared[32], pv_key[32];
    if (hap_x25519_shared(eph_sk, acc_eph_pk, shared) != 0) return -1;
    hap_hkdf_sha512(shared, 32, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info", pv_key, 32);

    uint8_t m2_pt[256], nonce[12];
    hap_nonce_from_str("PV-Msg02", nonce);
    if (hap_chacha_decrypt(pv_key, nonce, NULL, 0, m2_enc, (size_t)(m2_len - 16),
                           m2_enc + m2_len - 16, m2_pt) != 0) {
        return -1;
    }

    uint8_t acc_id[48], acc_sig[64];
    int acc_id_len = hap_tlv_find(m2_pt, (size_t)(m2_len - 16), HAP_TLV_IDENTIFIER, acc_id, sizeof(acc_id) - 1);
    if (acc_id_len <= 0) return -1;
    if (hap_tlv_find(m2_pt, (size_t)(m2_len - 16), HAP_TLV_SIGNATURE, acc_sig, 64) != 64) return -1;

    uint8_t vinfo[128];
    size_t vlen = 0;
    memcpy(vinfo + vlen, acc_eph_pk, 32); vlen += 32;
    memcpy(vinfo + vlen, acc_id, (size_t)acc_id_len); vlen += (size_t)acc_id_len;
    memcpy(vinfo + vlen, eph_pk, 32); vlen += 32;
    if (ed25519_verify(vinfo, vlen, d->acc_pk, acc_sig) != 0) {
        ESP_LOGE(TAG, "FP2[%d] pair-verify accessory signature invalid", fp2_idx);
        return -1;
    }

    /* M3: sign(eph_pk | ctrl_id | acc_eph_pk) */
    const char *ctrl_id = app_config_net()->ctrl_id;
    size_t ctrl_id_len = strlen(ctrl_id);
    vlen = 0;
    memcpy(vinfo + vlen, eph_pk, 32); vlen += 32;
    memcpy(vinfo + vlen, ctrl_id, ctrl_id_len); vlen += ctrl_id_len;
    memcpy(vinfo + vlen, acc_eph_pk, 32); vlen += 32;

    uint8_t ctrl_sig[64];
    ed25519_sign(vinfo, vlen, d->ctrl_sk, d->ctrl_pk, ctrl_sig);

    uint8_t sub_pt[192], sub_ct[192 + 16];
    hap_tlv_writer_t sw;
    hap_tlv_writer_init(&sw, sub_pt, sizeof(sub_pt));
    hap_tlv_write(&sw, HAP_TLV_IDENTIFIER, (const uint8_t *)ctrl_id, ctrl_id_len);
    hap_tlv_write(&sw, HAP_TLV_SIGNATURE, ctrl_sig, 64);

    hap_nonce_from_str("PV-Msg03", nonce);
    if (hap_chacha_encrypt(pv_key, nonce, NULL, 0, sub_pt, sw.len, sub_ct, sub_ct + sw.len) != 0) {
        return -1;
    }

    hap_tlv_writer_init(&w, req, sizeof(req));
    hap_tlv_write_u8(&w, HAP_TLV_STATE, 0x03);
    hap_tlv_write(&w, HAP_TLV_ENCRYPTED_DATA, sub_ct, sw.len + 16);

    rlen = http_post_tlv_plain(sock, host, "/pair-verify", req, w.len, resp, sizeof(resp), &st);
    if (rlen <= 0 || st != 200) return -1;
    uint8_t tlv_err = 0;
    if (hap_tlv_find(resp, (size_t)rlen, HAP_TLV_ERROR, &tlv_err, 1) > 0) return -1;

    uint8_t c2a_key[32], a2c_key[32];
    hap_hkdf_sha512(shared, 32, "Control-Salt", "Control-Write-Encryption-Key", c2a_key, 32);
    hap_hkdf_sha512(shared, 32, "Control-Salt", "Control-Read-Encryption-Key", a2c_key, 32);
    hap_session_init(sess, sock, c2a_key, a2c_key);
    return 0;
}

static bool hap_uuid_is(const char *type_str, const char *short_hex)
{
    if (!type_str) return false;
    if (strcasecmp(type_str, short_hex) == 0) return true;
    /* Handle full 128-bit Apple base UUID "00000086-0000-1000-8000-0026BB765291" */
    const char *p = type_str;
    while (*p == '0') p++;
    size_t slen = strlen(short_hex);
    if (strncasecmp(p, short_hex, slen) == 0 && (p[slen] == '-' || p[slen] == '\0')) {
        return true;
    }
    return false;
}

/* Parse /accessories JSON, allocate zone slots, prune deleted zones, and subscribe to events */
static int sync_accessories_and_subscribe(int fp2_idx, hap_session_t *sess, bool *out_changed)
{
    if (out_changed) *out_changed = false;
    fp2_device_t *d = app_config_fp2(fp2_idx);
    if (!d) return -1;
    char host[32];
    snprintf(host, sizeof(host), "%s:%u", d->ip, d->port);

    char *body = NULL;
    size_t blen = 0;
    int st = hap_http_request(sess, "GET", "/accessories", host, NULL, &body, &blen);
    if (st != 200 || !body) {
        free(body);
        return -1;
    }

    cJSON *root = cJSON_Parse(body);
    free(body);
    if (!root) return -1;

    cJSON *sub_root = cJSON_CreateObject();
    cJSON *sub_arr  = cJSON_AddArrayToObject(sub_root, "characteristics");

    cJSON *accs = cJSON_GetObjectItem(root, "accessories");
    cJSON *acc = NULL;
    int zone_seq = 0;
    uint16_t seen_aid[MAX_ZONES];
    uint16_t seen_iid[MAX_ZONES];
    int seen_cnt = 0;
    bool changed = false;

    app_config_lock();
    cJSON_ArrayForEach(acc, accs) {
        cJSON *aid_j = cJSON_GetObjectItem(acc, "aid");
        if (!cJSON_IsNumber(aid_j)) continue;
        uint16_t aid = (uint16_t)aid_j->valueint;

        cJSON *svcs = cJSON_GetObjectItem(acc, "services");
        cJSON *svc = NULL;
        cJSON_ArrayForEach(svc, svcs) {
            cJSON *stype = cJSON_GetObjectItem(svc, "type");
            if (!cJSON_IsString(stype)) continue;

            if (hap_uuid_is(stype->valuestring, "86")) {
                /* OccupancySensor */
                uint16_t occ_iid = 0;
                uint8_t  occ_val = 0;
                char     zname[40] = {0};
                cJSON *chrs = cJSON_GetObjectItem(svc, "characteristics");
                cJSON *chr = NULL;
                cJSON_ArrayForEach(chr, chrs) {
                    cJSON *ctype = cJSON_GetObjectItem(chr, "type");
                    cJSON *iid_j = cJSON_GetObjectItem(chr, "iid");
                    cJSON *val_j = cJSON_GetObjectItem(chr, "value");
                    if (!cJSON_IsString(ctype) || !cJSON_IsNumber(iid_j)) continue;
                    if (hap_uuid_is(ctype->valuestring, "71")) {
                        occ_iid = (uint16_t)iid_j->valueint;
                        if (cJSON_IsNumber(val_j)) occ_val = val_j->valueint ? 1 : 0;
                        else if (cJSON_IsBool(val_j)) occ_val = cJSON_IsTrue(val_j) ? 1 : 0;
                    } else if (hap_uuid_is(ctype->valuestring, "23") && cJSON_IsString(val_j)) {
                        snprintf(zname, sizeof(zname), "%s", val_j->valuestring);
                    }
                }
                if (occ_iid > 0) {
                    zone_seq++;
                    if (seen_cnt < MAX_ZONES) {
                        seen_aid[seen_cnt] = aid;
                        seen_iid[seen_cnt] = occ_iid;
                        seen_cnt++;
                    }
                    if (!zname[0]) snprintf(zname, sizeof(zname), "%.24s_Z%u", d->name, (unsigned)(zone_seq & 0xFF));
                    int prev_zi = app_config_find_zone((uint8_t)fp2_idx, aid, occ_iid);
                    if (prev_zi < 0) {
                        changed = true;
                    } else {
                        zone_slot_t *pz = app_config_zone(prev_zi);
                        if (pz && strcmp(pz->name, zname) != 0) changed = true;
                    }
                    int zi = app_config_alloc_zone((uint8_t)fp2_idx, aid, occ_iid, zname);
                    if (zi >= 0) {
                        zone_slot_t *z = app_config_zone(zi);
                        z->occupied = occ_val;
                        z->lux = d->lux;
                    }
                    cJSON *item = cJSON_CreateObject();
                    cJSON_AddNumberToObject(item, "aid", aid);
                    cJSON_AddNumberToObject(item, "iid", occ_iid);
                    cJSON_AddBoolToObject(item, "ev", true);
                    cJSON_AddItemToArray(sub_arr, item);
                }
            } else if (hap_uuid_is(stype->valuestring, "84")) {
                /* LightSensor */
                cJSON *chrs = cJSON_GetObjectItem(svc, "characteristics");
                cJSON *chr = NULL;
                cJSON_ArrayForEach(chr, chrs) {
                    cJSON *ctype = cJSON_GetObjectItem(chr, "type");
                    cJSON *iid_j = cJSON_GetObjectItem(chr, "iid");
                    cJSON *val_j = cJSON_GetObjectItem(chr, "value");
                    if (!cJSON_IsString(ctype) || !cJSON_IsNumber(iid_j)) continue;
                    if (hap_uuid_is(ctype->valuestring, "6B")) {
                        d->lux_aid = aid;
                        d->lux_iid = (uint16_t)iid_j->valueint;
                        if (cJSON_IsNumber(val_j)) d->lux = (float)val_j->valuedouble;
                        cJSON *item = cJSON_CreateObject();
                        cJSON_AddNumberToObject(item, "aid", aid);
                        cJSON_AddNumberToObject(item, "iid", d->lux_iid);
                        cJSON_AddBoolToObject(item, "ev", true);
                        cJSON_AddItemToArray(sub_arr, item);
                    }
                }
            }
        }
    }
    /* Prune zones removed in Aqara Home (guarded by seen_cnt > 0 to avoid accidental wipe) */
    if (seen_cnt > 0) {
        for (int i = 0; i < MAX_ZONES; i++) {
            zone_slot_t *z = app_config_zone(i);
            if (!z || !z->used || z->fp2_idx != fp2_idx) continue;
            bool still_exists = false;
            for (int k = 0; k < seen_cnt; k++) {
                if (seen_aid[k] == z->aid && seen_iid[k] == z->iid) {
                    still_exists = true;
                    break;
                }
            }
            if (!still_exists) {
                ESP_LOGW(TAG, "FP2[%d] pruning deleted Zone[%d] (%s, aid=%u iid=%u)",
                         fp2_idx, i, z->name, z->aid, z->iid);
                app_config_delete_zone(i);
                changed = true;
            }
        }
    }
    /* Propagate initial lux to all zones belonging to this FP2 */
    for (int i = 0; i < MAX_ZONES; i++) {
        zone_slot_t *z = app_config_zone(i);
        if (z && z->used && z->fp2_idx == fp2_idx) z->lux = d->lux;
    }
    app_config_save_fp2(fp2_idx);
    app_config_unlock();
    cJSON_Delete(root);
    if (out_changed) *out_changed = changed;

    char *sub_str = cJSON_PrintUnformatted(sub_root);
    cJSON_Delete(sub_root);
    if (!sub_str) return -1;

    int put_st = hap_http_request(sess, "PUT", "/characteristics", host, sub_str, NULL, NULL);
    free(sub_str);
    ESP_LOGI(TAG, "FP2[%d] synced %d zones (changed=%d), lux_iid=%u, subscribe HTTP=%d",
             fp2_idx, zone_seq, changed ? 1 : 0, d->lux_iid, put_st);
    return (put_st == 204 || put_st == 200 || put_st == 207) ? 0 : -1;
}

static void process_hap_event_json(int fp2_idx, const char *json_str)
{
    cJSON *root = cJSON_Parse(json_str);
    if (!root) return;
    cJSON *chrs = cJSON_GetObjectItem(root, "characteristics");
    cJSON *chr = NULL;
    fp2_device_t *d = app_config_fp2(fp2_idx);

    cJSON_ArrayForEach(chr, chrs) {
        cJSON *aid_j = cJSON_GetObjectItem(chr, "aid");
        cJSON *iid_j = cJSON_GetObjectItem(chr, "iid");
        cJSON *val_j = cJSON_GetObjectItem(chr, "value");
        if (!cJSON_IsNumber(aid_j) || !cJSON_IsNumber(iid_j) || !val_j) continue;

        uint16_t aid = (uint16_t)aid_j->valueint;
        uint16_t iid = (uint16_t)iid_j->valueint;

        if (d && aid == d->lux_aid && iid == d->lux_iid && cJSON_IsNumber(val_j)) {
            float lux = (float)val_j->valuedouble;
            if (fabsf(d->lux - lux) >= 0.5f) {
                d->lux = lux;
                for (int i = 0; i < MAX_ZONES; i++) {
                    zone_slot_t *z = app_config_zone(i);
                    if (z && z->used && z->fp2_idx == fp2_idx) z->lux = lux;
                }
                if (s_cbs.on_fp2_lux) s_cbs.on_fp2_lux(fp2_idx, lux);
            }
        } else {
            int zi = app_config_find_zone((uint8_t)fp2_idx, aid, iid);
            if (zi >= 0) {
                uint8_t occ = 0;
                if (cJSON_IsNumber(val_j)) occ = val_j->valueint ? 1 : 0;
                else if (cJSON_IsBool(val_j)) occ = cJSON_IsTrue(val_j) ? 1 : 0;
                zone_slot_t *z = app_config_zone(zi);
                if (z->occupied != occ) {
                    struct timeval tv;
                    gettimeofday(&tv, NULL);
                    struct tm tm_now;
                    localtime_r(&tv.tv_sec, &tm_now);
                    z->occupied = occ;
                    z->last_change_ms = now_ms();
                    ESP_LOGI(TAG, "[%02d:%02d:%02d.%03ld] FP2[%d] Zone[%d](%s) -> %s",
                             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec, (long)(tv.tv_usec / 1000),
                             fp2_idx, zi, z->name, occ ? "OCCUPIED" : "CLEAR");
                    if (s_cbs.on_zone_occupancy) s_cbs.on_zone_occupancy(zi, occ);
                }
            }
        }
    }
    cJSON_Delete(root);
}

static void handle_fp2_rx(int fp2_idx)
{
    fp2_conn_t *c = &s_conns[fp2_idx];
    uint8_t tmp[512];
    int n = hap_session_recv(&c->sess, tmp, sizeof(tmp));
    if (n < 0) {
        ESP_LOGW(TAG, "FP2[%d] connection lost", fp2_idx);
        close(c->sock);
        c->sock = -1;
        c->active = false;
        c->ev_len = 0;
        c->next_retry_ms = now_ms() + 3000;
        fp2_device_t *d = app_config_fp2(fp2_idx);
        if (d) d->connected = false;
        if (s_cbs.on_fp2_disconnected) s_cbs.on_fp2_disconnected(fp2_idx);
        return;
    }
    if (n == 0) return;
    c->last_rx_ms = now_ms();

    if (c->ev_len + (size_t)n >= sizeof(c->ev_buf) - 1) {
        c->ev_len = 0;
    }
    memcpy(c->ev_buf + c->ev_len, tmp, (size_t)n);
    c->ev_len += (size_t)n;
    c->ev_buf[c->ev_len] = '\0';

    /* Extract complete EVENT/1.0 frames */
    for (;;) {
        char *hdr_end = strstr(c->ev_buf, "\r\n\r\n");
        if (!hdr_end) break;
        char *cl = strcasestr(c->ev_buf, "Content-Length:");
        int content_len = (cl && cl < hdr_end) ? atoi(cl + 15) : 0;
        size_t total = (size_t)(hdr_end - c->ev_buf) + 4 + (size_t)content_len;
        if (c->ev_len < total) break;

        if (content_len > 0) {
            char saved = c->ev_buf[total];
            c->ev_buf[total] = '\0';
            process_hap_event_json(fp2_idx, hdr_end + 4);
            c->ev_buf[total] = saved;
        }
        size_t rem = c->ev_len - total;
        if (rem > 0) memmove(c->ev_buf, c->ev_buf + total, rem);
        c->ev_len = rem;
        c->ev_buf[c->ev_len] = '\0';
    }
}

static void refresh_ip_via_mdns(int fp2_idx)
{
    fp2_device_t *d = app_config_fp2(fp2_idx);
    if (!d || !d->hap_id[0]) return;
    hap_discovered_t found[MAX_DISCOVERED_HAP];
    int n = hap_controller_scan(found, MAX_DISCOVERED_HAP);
    for (int i = 0; i < n; i++) {
        if (strcasecmp(found[i].hap_id, d->hap_id) == 0) {
            if (strcmp(d->ip, found[i].ip) != 0 || d->port != found[i].port) {
                snprintf(d->ip, sizeof(d->ip), "%s", found[i].ip);
                d->port = found[i].port;
                app_config_save_fp2(fp2_idx);
                ESP_LOGI(TAG, "FP2[%d] IP refreshed via mDNS -> %s:%u", fp2_idx, d->ip, d->port);
            }
            break;
        }
    }
}

static bool send_hap_remove_pairing(int fp2_idx, hap_session_t *sess)
{
    fp2_device_t *d = app_config_fp2(fp2_idx);
    if (!d) return false;

    const char *ctrl_id = app_config_net()->ctrl_id;
    uint8_t tlv[96];
    hap_tlv_writer_t w;
    hap_tlv_writer_init(&w, tlv, sizeof(tlv));
    hap_tlv_write_u8(&w, HAP_TLV_STATE, 0x01);
    hap_tlv_write_u8(&w, HAP_TLV_METHOD, 0x04); /* Remove Pairing */
    hap_tlv_write(&w, HAP_TLV_IDENTIFIER, (const uint8_t *)ctrl_id, strlen(ctrl_id));

    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "POST /pairings HTTP/1.1\r\n"
                        "Host: %s:%u\r\n"
                        "Content-Type: application/pairing+tlv8\r\n"
                        "Content-Length: %u\r\n"
                        "\r\n",
                        d->ip, d->port, (unsigned)w.len);
    if (hap_session_send(sess, (const uint8_t *)hdr, (size_t)hlen) != 0) return false;
    if (hap_session_send(sess, tlv, w.len) != 0) return false;

    uint8_t resp[256];
    int got = 0;
    for (int tries = 0; tries < 10 && got < (int)sizeof(resp) - 1; tries++) {
        int n = hap_session_recv(sess, resp + got, sizeof(resp) - 1 - (size_t)got);
        if (n < 0) break;
        if (n == 0) continue;
        got += n;
        resp[got] = 0;
        if (strstr((char *)resp, "\r\n\r\n")) break;
    }
    bool ok = (got > 12 && strstr((char *)resp, "200 OK") != NULL);
    ESP_LOGI(TAG, "FP2[%d] POST /pairings (Remove Pairing) -> %s", fp2_idx, ok ? "200 OK" : "failed/no-reply");
    return ok;
}

static void hap_ctrl_task(void *param)
{
    (void)param;
    s_conns = calloc(MAX_FP2_DEVICES, sizeof(fp2_conn_t));
    if (!s_conns) { ESP_LOGE(TAG, "OOM s_conns"); vTaskDelete(NULL); return; }
    for (int i = 0; i < MAX_FP2_DEVICES; i++) s_conns[i].sock = -1;

    mdns_search_once_t *mdns_watch = NULL;
    uint32_t next_mdns_watch_ms = now_ms() + 10000;

    for (;;) {
        uint32_t t = now_ms();

        /* Non-blocking async mDNS c# watcher: detects zone add/delete/rename in Aqara Home */
        if (mdns_watch) {
            mdns_result_t *wres = NULL;
            if (mdns_query_async_get_results(mdns_watch, 0, &wres, NULL)) {
                for (mdns_result_t *r = wres; r; r = r->next) {
                    const char *hid = NULL;
                    uint32_t cnum = 0;
                    for (size_t k = 0; k < r->txt_count; k++) {
                        if (!r->txt[k].key || !r->txt[k].value) continue;
                        if (strcmp(r->txt[k].key, "id") == 0) hid = r->txt[k].value;
                        else if (strcmp(r->txt[k].key, "c#") == 0) cnum = (uint32_t)strtoul(r->txt[k].value, NULL, 10);
                    }
                    if (!hid || cnum == 0) continue;
                    int fi = app_config_find_fp2_by_hap_id(hid);
                    if (fi >= 0 && s_conns[fi].active) {
                        if (s_conns[fi].last_cnum == 0) {
                            s_conns[fi].last_cnum = cnum;
                        } else if (s_conns[fi].last_cnum != cnum) {
                            ESP_LOGI(TAG, "FP2[%d] mDNS c# changed (%u -> %u), auto-resyncing zones",
                                     fi, (unsigned)s_conns[fi].last_cnum, (unsigned)cnum);
                            s_conns[fi].last_cnum = cnum;
                            s_resync_req[fi] = true;
                        }
                    }
                }
                if (wres) mdns_query_results_free(wres);
                mdns_query_async_delete(mdns_watch);
                mdns_watch = NULL;
                next_mdns_watch_ms = now_ms() + 10000;
            }
        } else if ((int32_t)(t - next_mdns_watch_ms) >= 0) {
            bool any_active = false;
            for (int i = 0; i < MAX_FP2_DEVICES; i++) {
                if (s_conns[i].active) { any_active = true; break; }
            }
            if (any_active) {
                mdns_watch = mdns_query_async_new(NULL, "_hap", "_tcp", MDNS_TYPE_PTR, 1500, 16, NULL);
            }
            next_mdns_watch_ms = t + 10000;
        }

        /* Handle drop/resync requests and reconnect offline paired FP2s */
        for (int i = 0; i < MAX_FP2_DEVICES; i++) {
            fp2_conn_t *c = &s_conns[i];
            fp2_device_t *d = app_config_fp2(i);

            if (s_resync_req[i]) {
                s_resync_req[i] = false;
                if (c->active && c->sock >= 0 && d && d->used && d->paired) {
                    struct timeval tv4 = { .tv_sec = 4, .tv_usec = 0 };
                    setsockopt(c->sock, SOL_SOCKET, SO_RCVTIMEO, &tv4, sizeof(tv4));
                    bool changed = false;
                    if (sync_accessories_and_subscribe(i, &c->sess, &changed) == 0) {
                        struct timeval tv_ev = { .tv_sec = 0, .tv_usec = 200000 };
                        setsockopt(c->sock, SOL_SOCKET, SO_RCVTIMEO, &tv_ev, sizeof(tv_ev));
                        c->ev_len = 0;
                        if (s_cbs.on_fp2_ready) s_cbs.on_fp2_ready(i);
                    } else {
                        ESP_LOGW(TAG, "FP2[%d] online resync failed, reconnecting...", i);
                        close(c->sock);
                        c->sock = -1;
                        c->active = false;
                        d->connected = false;
                        c->next_retry_ms = now_ms() + 1000;
                    }
                }
            }

            if (s_unpair_req[i]) {
                s_unpair_req[i] = false;
                bool remote_ok = false;
                if (c->active && c->sock >= 0) {
                    remote_ok = send_hap_remove_pairing(i, &c->sess);
                    close(c->sock);
                    c->sock = -1;
                    c->active = false;
                } else if (d && d->used && d->paired) {
                    int tsock = tcp_connect_timeout(d->ip, d->port, 3000);
                    if (tsock >= 0) {
                        hap_session_t tsess;
                        if (do_pair_verify(i, tsock, &tsess) == 0) {
                            remote_ok = send_hap_remove_pairing(i, &tsess);
                        }
                        close(tsock);
                    }
                }
                app_config_lock();
                app_config_delete_fp2(i);
                app_config_unlock();
                hap_bridge_refresh_config();
                s_unpair_res[i] = remote_ok ? 1 : -1;
                continue;
            }

            if (s_drop_req[i]) {
                s_drop_req[i] = false;
                if (c->active && c->sock >= 0) {
                    close(c->sock);
                    c->sock = -1;
                    c->active = false;
                }
                if (d) d->connected = false;
                continue;
            }

            if (!d || !d->used || !d->paired) continue;
            if (c->active) continue;
            if (c->next_retry_ms && (int32_t)(t - c->next_retry_ms) < 0) continue;

            ESP_LOGI(TAG, "Connecting FP2[%d] %s (%s:%u)...", i, d->name, d->ip, d->port);
            int sock = tcp_connect_timeout(d->ip, d->port, 4000);
            if (sock < 0) {
                refresh_ip_via_mdns(i);
                sock = tcp_connect_timeout(d->ip, d->port, 4000);
            }
            if (sock < 0) {
                snprintf(d->last_err, sizeof(d->last_err), "TCP connect failed");
                c->next_retry_ms = now_ms() + 8000;
                continue;
            }
            if (do_pair_verify(i, sock, &c->sess) != 0) {
                close(sock);
                snprintf(d->last_err, sizeof(d->last_err), "Pair-Verify failed");
                c->next_retry_ms = now_ms() + 10000;
                continue;
            }
            if (sync_accessories_and_subscribe(i, &c->sess, NULL) != 0) {
                close(sock);
                snprintf(d->last_err, sizeof(d->last_err), "Accessories sync failed");
                c->next_retry_ms = now_ms() + 10000;
                continue;
            }

            /* Switch to short recv timeout for event loop */
            struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            c->sock = sock;
            c->active = true;
            c->ev_len = 0;
            c->last_rx_ms = now_ms();
            d->connected = true;
            d->last_err[0] = '\0';
            if (s_cbs.on_fp2_ready) s_cbs.on_fp2_ready(i);
        }

        /* Multiplex all active FP2 sockets via select() */
        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = -1;
        for (int i = 0; i < MAX_FP2_DEVICES; i++) {
            if (s_conns[i].active && s_conns[i].sock >= 0) {
                FD_SET(s_conns[i].sock, &rfds);
                if (s_conns[i].sock > maxfd) maxfd = s_conns[i].sock;
            }
        }

        if (maxfd < 0) {
            vTaskDelay(pdMS_TO_TICKS(500));
            continue;
        }

        struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
        int ready = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (ready > 0) {
            for (int i = 0; i < MAX_FP2_DEVICES; i++) {
                if (s_conns[i].active && s_conns[i].sock >= 0 &&
                    FD_ISSET(s_conns[i].sock, &rfds)) {
                    handle_fp2_rx(i);
                }
            }
        }
    }
}

int hap_controller_scan(hap_discovered_t *out, int max_out)
{
    mdns_result_t *results = NULL;
    esp_err_t err = mdns_query_ptr("_hap", "_tcp", 2500, max_out, &results);
    if (err != ESP_OK || !results) return 0;

    int count = 0;
    for (mdns_result_t *r = results; r && count < max_out; r = r->next) {
        if (!r->addr) continue;
        char ip[16] = {0};
        for (mdns_ip_addr_t *a = r->addr; a; a = a->next) {
            if (a->addr.type == ESP_IPADDR_TYPE_V4) {
                snprintf(ip, sizeof(ip), IPSTR, IP2STR(&a->addr.u_addr.ip4));
                break;
            }
        }
        if (!ip[0]) continue;

        hap_discovered_t *item = &out[count];
        memset(item, 0, sizeof(*item));
        snprintf(item->name, sizeof(item->name), "%s", r->instance_name ? r->instance_name : "HAP");
        snprintf(item->ip, sizeof(item->ip), "%s", ip);
        item->port = r->port;
        for (size_t i = 0; i < r->txt_count; i++) {
            if (strcmp(r->txt[i].key, "id") == 0 && r->txt[i].value) {
                snprintf(item->hap_id, sizeof(item->hap_id), "%s", r->txt[i].value);
            } else if (strcmp(r->txt[i].key, "sf") == 0 && r->txt[i].value) {
                item->unpaired = (atoi(r->txt[i].value) & 1) != 0;
            }
        }
        /* Skip our own built-in HomeKit Bridge mDNS entry */
        if (strcasecmp(item->hap_id, hap_bridge_get_id()) == 0) continue;
        count++;
    }
    mdns_query_results_free(results);
    return count;
}

bool hap_controller_unpair_and_delete(int fp2_idx)
{
    if (fp2_idx < 0 || fp2_idx >= MAX_FP2_DEVICES) return false;
    s_unpair_res[fp2_idx] = 0;
    s_unpair_req[fp2_idx] = true;
    for (int t = 0; t < 50; t++) {
        if (s_unpair_res[fp2_idx] != 0) break;
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    return s_unpair_res[fp2_idx] == 1;
}

void hap_controller_drop(int fp2_idx)
{
    if (fp2_idx >= 0 && fp2_idx < MAX_FP2_DEVICES) {
        s_drop_req[fp2_idx] = true;
    }
}

void hap_controller_resync(int fp2_idx)
{
    if (fp2_idx >= 0 && fp2_idx < MAX_FP2_DEVICES) {
        s_resync_req[fp2_idx] = true;
    }
}

void hap_controller_init(const hap_ctrl_callbacks_t *cbs)
{
    if (cbs) s_cbs = *cbs;
    mdns_init();
    mdns_hostname_set("fp2");
    mdns_instance_name_set("FP2 MIoT Bridge");
    mdns_service_add("FP2 Bridge Web", "_http", "_tcp", 80, NULL, 0);
    BaseType_t ok;
#if CONFIG_FREERTOS_UNICORE
    ok = xTaskCreate(hap_ctrl_task, "hap_ctrl", 16384, NULL, 4, NULL);
#else
    ok = xTaskCreatePinnedToCore(hap_ctrl_task, "hap_ctrl", 16384, NULL, 4, NULL, 1);
#endif
    if (ok != pdPASS) ESP_LOGE(TAG, "Failed to create hap_ctrl task!");
}
