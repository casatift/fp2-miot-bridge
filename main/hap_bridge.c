#include "hap_bridge.h"
#include "app_config.h"
#include "ed25519_compact.h"
#include "hap_crypto.h"
#include "hap_tlv8.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "cJSON.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "mbedtls/base64.h"
#include "mbedtls/sha512.h"
#include "mdns.h"
#include "nvs.h"

static const char *TAG = "HAP-BR";

#define HAP_BRIDGE_PORT     51827
#define HAP_BRIDGE_SETUP_ID "FP2B"
#define MAX_HK_CONTROLLERS  6
#define MAX_HK_CLIENTS      4
#define DEFAULT_HK_PIN      "111-22-333"

typedef struct {
    bool    used;
    char    id[40];
    uint8_t ltpk[32];
    uint8_t perms;
} hk_ctrl_t;

typedef struct {
    uint32_t  magic;
    uint8_t   ltsk[32];
    uint8_t   ltpk[32];
    char      hap_id[18];
    char      pin[12];
    bool      pin_custom;
    uint32_t  cfg_num;
    hk_ctrl_t ctrls[MAX_HK_CONTROLLERS];
} hk_persist_t;

typedef struct {
    int            sock;
    bool           encrypted;
    hap_session_t  sess;
    uint8_t        pv_shared[32];
    uint8_t        pv_key[32];
    uint8_t        pv_eph_pk[32];
    uint8_t        pv_cli_pk[32];
    bool           pv_pending;
    bool           sub_zones[MAX_ZONES];
    bool           sub_lux[MAX_FP2_DEVICES];
    char           rx_buf[2048];
    size_t         rx_len;
} hk_client_t;

typedef struct {
    uint8_t  type; /* 1=zone, 2=lux */
    int      idx;
    uint8_t  occ;
    float    lux;
} hk_ev_t;

static hk_persist_t       s_cfg;
static hk_client_t       *s_cli;
static hap_srp_server_t  *s_srp;
static bool               s_srp_active;
static QueueHandle_t      s_ev_q;
static bool               s_mdns_added;

static void save_hk_cfg(void)
{
    nvs_handle_t h;
    if (nvs_open("fp2br", NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_blob(h, "hkbr", &s_cfg, sizeof(s_cfg));
    nvs_commit(h);
    nvs_close(h);
}

static void load_hk_cfg(void)
{
    memset(&s_cfg, 0, sizeof(s_cfg));
    nvs_handle_t h;
    bool ok = false;
    if (nvs_open("fp2br", NVS_READONLY, &h) == ESP_OK) {
        size_t len = sizeof(s_cfg);
        if (nvs_get_blob(h, "hkbr", &s_cfg, &len) == ESP_OK && len == sizeof(s_cfg) && s_cfg.magic == 0x484B4252) {
            ok = true;
        }
        nvs_close(h);
    }
    if (!ok) {
        memset(&s_cfg, 0, sizeof(s_cfg));
        s_cfg.magic = 0x484B4252;
        esp_fill_random(s_cfg.ltsk, 32);
        ed25519_publickey(s_cfg.ltsk, s_cfg.ltpk);
        uint8_t mac[6];
        esp_read_mac(mac, ESP_MAC_WIFI_STA);
        snprintf(s_cfg.hap_id, sizeof(s_cfg.hap_id), "%02X:%02X:%02X:%02X:%02X:%02X",
                 (mac[0] | 0x02) & 0xFE, mac[1], mac[2], mac[3], mac[4], (uint8_t)(mac[5] ^ 0xA5));
        strcpy(s_cfg.pin, DEFAULT_HK_PIN);
        s_cfg.cfg_num = 1;
        save_hk_cfg();
    }
    ESP_LOGI(TAG, "HomeKit Bridge id=%s pin=%s paired=%d c#=%lu",
             s_cfg.hap_id, s_cfg.pin, hap_bridge_paired_count(), (unsigned long)s_cfg.cfg_num);
}

int hap_bridge_paired_count(void)
{
    int n = 0;
    for (int i = 0; i < MAX_HK_CONTROLLERS; i++) {
        if (s_cfg.ctrls[i].used) n++;
    }
    return n;
}

static hk_ctrl_t *find_ctrl(const char *id)
{
    for (int i = 0; i < MAX_HK_CONTROLLERS; i++) {
        if (s_cfg.ctrls[i].used && strcmp(s_cfg.ctrls[i].id, id) == 0) return &s_cfg.ctrls[i];
    }
    return NULL;
}

static bool add_ctrl(const char *id, const uint8_t ltpk[32], uint8_t perms)
{
    hk_ctrl_t *c = find_ctrl(id);
    if (!c) {
        for (int i = 0; i < MAX_HK_CONTROLLERS; i++) {
            if (!s_cfg.ctrls[i].used) { c = &s_cfg.ctrls[i]; break; }
        }
    }
    if (!c) return false;
    c->used = true;
    snprintf(c->id, sizeof(c->id), "%.39s", id);
    memcpy(c->ltpk, ltpk, 32);
    c->perms = perms;
    save_hk_cfg();
    return true;
}

static void remove_ctrl(const char *id)
{
    hk_ctrl_t *c = find_ctrl(id);
    if (c) {
        memset(c, 0, sizeof(*c));
        save_hk_cfg();
    }
}

static void compute_setup_hash(char out[12])
{
    char src[32];
    int slen = snprintf(src, sizeof(src), "%s%s", HAP_BRIDGE_SETUP_ID, s_cfg.hap_id);
    uint8_t digest[64];
    mbedtls_sha512((const unsigned char *)src, (size_t)slen, digest, 0);
    size_t olen = 0;
    mbedtls_base64_encode((unsigned char *)out, 12, &olen, digest, 4);
    out[olen] = '\0';
}

void hap_bridge_get_setup_uri(char *out, size_t cap)
{
    uint32_t pin_num = 0;
    for (const char *p = s_cfg.pin; *p; p++) {
        if (*p >= '0' && *p <= '9') pin_num = pin_num * 10u + (uint32_t)(*p - '0');
    }
    /* HAP-R2 §14.1: Version(3b)=0 | Reserved(4b)=0 | Category(8b)=2(Bridge) | Flags(4b)=2(IP) | Pin(27b) */
    uint64_t payload = ((uint64_t)2 << 31) | ((uint64_t)2 << 27) | (uint64_t)(pin_num & 0x07FFFFFFu);
    static const char B36[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    char b36[10];
    b36[9] = '\0';
    for (int i = 8; i >= 0; i--) {
        b36[i] = B36[payload % 36u];
        payload /= 36u;
    }
    snprintf(out, cap, "X-HM://%s%s", b36, HAP_BRIDGE_SETUP_ID);
}

static void update_mdns(void)
{
    char c_str[12], sf_str[4], sh_str[12];
    snprintf(c_str, sizeof(c_str), "%lu", (unsigned long)s_cfg.cfg_num);
    snprintf(sf_str, sizeof(sf_str), "%d", hap_bridge_paired_count() == 0 ? 1 : 0);
    compute_setup_hash(sh_str);

    mdns_txt_item_t txt[] = {
        { "c#", c_str },
        { "ff", "0" },
        { "id", s_cfg.hap_id },
        { "md", "FP2-MIoT-Bridge" },
        { "pv", "1.1" },
        { "s#", "1" },
        { "sf", sf_str },
        { "ci", "2" }, /* Bridge */
        { "sh", sh_str },
    };
    if (!s_mdns_added) {
        if (mdns_service_add("FP2-MIoT-Bridge", "_hap", "_tcp", HAP_BRIDGE_PORT,
                             txt, sizeof(txt) / sizeof(txt[0])) == ESP_OK) {
            s_mdns_added = true;
        }
    } else {
        mdns_service_txt_set("_hap", "_tcp", txt, sizeof(txt) / sizeof(txt[0]));
    }
}

void hap_bridge_set_pin(const char *pin, bool only_if_default)
{
    if (!pin || !pin[0]) return;
    if (only_if_default && s_cfg.pin_custom) return;

    char digits[12] = {0};
    int dn = 0;
    for (const char *p = pin; *p && dn < 8; p++) {
        if (*p >= '0' && *p <= '9') digits[dn++] = *p;
    }
    if (dn != 8) return;
    snprintf(s_cfg.pin, sizeof(s_cfg.pin), "%.3s-%.2s-%.3s", digits, digits + 3, digits + 5);
    s_cfg.pin_custom = true;
    save_hk_cfg();
    ESP_LOGI(TAG, "HomeKit Bridge setup PIN updated to %s", s_cfg.pin);
}

const char *hap_bridge_get_pin(void) { return s_cfg.pin; }
const char *hap_bridge_get_id(void)  { return s_cfg.hap_id; }

void hap_bridge_reset_pairings(void)
{
    memset(s_cfg.ctrls, 0, sizeof(s_cfg.ctrls));
    save_hk_cfg();
    update_mdns();
    ESP_LOGW(TAG, "All Apple Home pairings cleared (sf=1)");
}

void hap_bridge_refresh_config(void)
{
    s_cfg.cfg_num++;
    if (s_cfg.cfg_num > 65535) s_cfg.cfg_num = 1;
    save_hk_cfg();
    update_mdns();
}

static int cli_send(hk_client_t *c, const void *data, size_t len)
{
    if (c->encrypted) {
        return hap_session_send(&c->sess, (const uint8_t *)data, len);
    }
    const uint8_t *p = (const uint8_t *)data;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(c->sock, p + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static void send_http_resp(hk_client_t *c, int code, const char *reason,
                           const char *ctype, const void *body, size_t blen)
{
    char hdr[256];
    int hlen;
    if (code == 204) {
        hlen = snprintf(hdr, sizeof(hdr), "HTTP/1.1 204 No Content\r\n\r\n");
    } else {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %u\r\n"
                        "\r\n",
                        code, reason, ctype, (unsigned)blen);
    }
    cli_send(c, hdr, (size_t)hlen);
    if (blen > 0 && body) cli_send(c, body, blen);
}

static void send_tlv_err(hk_client_t *c, uint8_t state, uint8_t err_code)
{
    uint8_t out[16];
    hap_tlv_writer_t w;
    hap_tlv_writer_init(&w, out, sizeof(out));
    hap_tlv_write_u8(&w, HAP_TLV_STATE, state);
    hap_tlv_write_u8(&w, HAP_TLV_ERROR, err_code);
    send_http_resp(c, 200, "OK", "application/pairing+tlv8", out, w.len);
}

/* ---------------- POST /pair-setup (M1..M6) ---------------- */
static void handle_pair_setup(hk_client_t *c, const uint8_t *body, size_t blen)
{
    uint8_t state = 0;
    if (hap_tlv_find(body, blen, HAP_TLV_STATE, &state, 1) != 1) {
        send_tlv_err(c, 2, 0x02);
        return;
    }

    if (state == 1) {
        if (hap_bridge_paired_count() > 0) {
            send_tlv_err(c, 2, 0x06); /* Unavailable (already paired) */
            return;
        }
        if (!s_srp) s_srp = calloc(1, sizeof(hap_srp_server_t));
        if (!s_srp || hap_srp_server_start(s_srp, "Pair-Setup", s_cfg.pin) != 0) {
            send_tlv_err(c, 2, 0x01);
            return;
        }
        s_srp_active = true;
        uint8_t *out = malloc(512);
        if (!out) { send_tlv_err(c, 2, 0x01); return; }
        hap_tlv_writer_t w;
        hap_tlv_writer_init(&w, out, 512);
        hap_tlv_write_u8(&w, HAP_TLV_STATE, 2);
        hap_tlv_write(&w, HAP_TLV_PUBLIC_KEY, s_srp->pub_B, 384);
        hap_tlv_write(&w, HAP_TLV_SALT, s_srp->salt, 16);
        send_http_resp(c, 200, "OK", "application/pairing+tlv8", out, w.len);
        free(out);
    } else if (state == 3) {
        if (!s_srp_active || !s_srp) { send_tlv_err(c, 4, 0x02); return; }
        uint8_t *pub_A = malloc(384);
        uint8_t m1[64];
        if (!pub_A) { send_tlv_err(c, 4, 0x01); return; }
        int a_len = hap_tlv_find(body, blen, HAP_TLV_PUBLIC_KEY, pub_A, 384);
        int m_len = hap_tlv_find(body, blen, HAP_TLV_PROOF, m1, 64);
        if (a_len <= 0 || m_len != 64 ||
            hap_srp_server_verify(s_srp, "Pair-Setup", pub_A, (size_t)a_len, m1) != 0) {
            free(pub_A);
            send_tlv_err(c, 4, 0x02); /* Authentication */
            return;
        }
        free(pub_A);
        uint8_t out[96];
        hap_tlv_writer_t w;
        hap_tlv_writer_init(&w, out, sizeof(out));
        hap_tlv_write_u8(&w, HAP_TLV_STATE, 4);
        hap_tlv_write(&w, HAP_TLV_PROOF, s_srp->M2, 64);
        send_http_resp(c, 200, "OK", "application/pairing+tlv8", out, w.len);
    } else if (state == 5) {
        if (!s_srp_active || !s_srp) { send_tlv_err(c, 6, 0x02); return; }
        uint8_t enc[512], pt[512];
        int elen = hap_tlv_find(body, blen, HAP_TLV_ENCRYPTED_DATA, enc, sizeof(enc));
        if (elen <= 16) { send_tlv_err(c, 6, 0x02); return; }

        uint8_t enc_key[32], nonce[12];
        hap_hkdf_sha512(s_srp->K, 64, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", enc_key, 32);
        hap_nonce_from_str("PS-Msg05", nonce);
        if (hap_chacha_decrypt(enc_key, nonce, NULL, 0, enc, (size_t)(elen - 16),
                               enc + elen - 16, pt) != 0) {
            send_tlv_err(c, 6, 0x02);
            return;
        }

        uint8_t cid[48], cpk[32], csig[64];
        int cid_len = hap_tlv_find(pt, (size_t)(elen - 16), HAP_TLV_IDENTIFIER, cid, sizeof(cid) - 1);
        int cpk_len = hap_tlv_find(pt, (size_t)(elen - 16), HAP_TLV_PUBLIC_KEY, cpk, 32);
        int csg_len = hap_tlv_find(pt, (size_t)(elen - 16), HAP_TLV_SIGNATURE, csig, 64);
        if (cid_len <= 0 || cpk_len != 32 || csg_len != 64) { send_tlv_err(c, 6, 0x02); return; }
        cid[cid_len] = '\0';

        uint8_t devX[32], info[128];
        hap_hkdf_sha512(s_srp->K, 64, "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info", devX, 32);
        size_t ilen = 0;
        memcpy(info + ilen, devX, 32); ilen += 32;
        memcpy(info + ilen, cid, (size_t)cid_len); ilen += (size_t)cid_len;
        memcpy(info + ilen, cpk, 32); ilen += 32;
        if (ed25519_verify(info, ilen, cpk, csig) != 0) { send_tlv_err(c, 6, 0x02); return; }

        add_ctrl((const char *)cid, cpk, 0x01 /* admin */);

        /* M6: sign AccessoryInfo and encrypt */
        uint8_t accX[32], asig[64];
        hap_hkdf_sha512(s_srp->K, 64, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info", accX, 32);
        size_t aid_len = strlen(s_cfg.hap_id);
        ilen = 0;
        memcpy(info + ilen, accX, 32); ilen += 32;
        memcpy(info + ilen, s_cfg.hap_id, aid_len); ilen += aid_len;
        memcpy(info + ilen, s_cfg.ltpk, 32); ilen += 32;
        ed25519_sign(info, ilen, s_cfg.ltsk, s_cfg.ltpk, asig);

        uint8_t sub_pt[256], sub_ct[256 + 16];
        hap_tlv_writer_t sw;
        hap_tlv_writer_init(&sw, sub_pt, sizeof(sub_pt));
        hap_tlv_write(&sw, HAP_TLV_IDENTIFIER, (const uint8_t *)s_cfg.hap_id, aid_len);
        hap_tlv_write(&sw, HAP_TLV_PUBLIC_KEY, s_cfg.ltpk, 32);
        hap_tlv_write(&sw, HAP_TLV_SIGNATURE, asig, 64);

        hap_nonce_from_str("PS-Msg06", nonce);
        hap_chacha_encrypt(enc_key, nonce, NULL, 0, sub_pt, sw.len, sub_ct, sub_ct + sw.len);

        uint8_t out[320];
        hap_tlv_writer_t w;
        hap_tlv_writer_init(&w, out, sizeof(out));
        hap_tlv_write_u8(&w, HAP_TLV_STATE, 6);
        hap_tlv_write(&w, HAP_TLV_ENCRYPTED_DATA, sub_ct, sw.len + 16);
        send_http_resp(c, 200, "OK", "application/pairing+tlv8", out, w.len);

        s_srp_active = false;
        free(s_srp); s_srp = NULL;
        update_mdns();
        ESP_LOGI(TAG, "Apple Home paired! controller=%s", (const char *)cid);
    }
}

/* ---------------- POST /pair-verify (M1..M4) ---------------- */
static void handle_pair_verify(hk_client_t *c, const uint8_t *body, size_t blen)
{
    uint8_t state = 0;
    if (hap_tlv_find(body, blen, HAP_TLV_STATE, &state, 1) != 1) {
        send_tlv_err(c, 2, 0x02);
        return;
    }

    if (state == 1) {
        if (hap_tlv_find(body, blen, HAP_TLV_PUBLIC_KEY, c->pv_cli_pk, 32) != 32) {
            send_tlv_err(c, 2, 0x02);
            return;
        }
        uint8_t eph_sk[32];
        if (hap_x25519_keygen(eph_sk, c->pv_eph_pk) != 0 ||
            hap_x25519_shared(eph_sk, c->pv_cli_pk, c->pv_shared) != 0) {
            send_tlv_err(c, 2, 0x01);
            return;
        }
        hap_hkdf_sha512(c->pv_shared, 32, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info", c->pv_key, 32);

        size_t aid_len = strlen(s_cfg.hap_id);
        uint8_t vinfo[128], asig[64];
        size_t vlen = 0;
        memcpy(vinfo + vlen, c->pv_eph_pk, 32); vlen += 32;
        memcpy(vinfo + vlen, s_cfg.hap_id, aid_len); vlen += aid_len;
        memcpy(vinfo + vlen, c->pv_cli_pk, 32); vlen += 32;
        ed25519_sign(vinfo, vlen, s_cfg.ltsk, s_cfg.ltpk, asig);

        uint8_t sub_pt[192], sub_ct[192 + 16], nonce[12];
        hap_tlv_writer_t sw;
        hap_tlv_writer_init(&sw, sub_pt, sizeof(sub_pt));
        hap_tlv_write(&sw, HAP_TLV_IDENTIFIER, (const uint8_t *)s_cfg.hap_id, aid_len);
        hap_tlv_write(&sw, HAP_TLV_SIGNATURE, asig, 64);

        hap_nonce_from_str("PV-Msg02", nonce);
        hap_chacha_encrypt(c->pv_key, nonce, NULL, 0, sub_pt, sw.len, sub_ct, sub_ct + sw.len);

        uint8_t out[320];
        hap_tlv_writer_t w;
        hap_tlv_writer_init(&w, out, sizeof(out));
        hap_tlv_write_u8(&w, HAP_TLV_STATE, 2);
        hap_tlv_write(&w, HAP_TLV_PUBLIC_KEY, c->pv_eph_pk, 32);
        hap_tlv_write(&w, HAP_TLV_ENCRYPTED_DATA, sub_ct, sw.len + 16);
        c->pv_pending = true;
        send_http_resp(c, 200, "OK", "application/pairing+tlv8", out, w.len);
    } else if (state == 3) {
        if (!c->pv_pending) { send_tlv_err(c, 4, 0x02); return; }
        uint8_t enc[256], pt[256], nonce[12];
        int elen = hap_tlv_find(body, blen, HAP_TLV_ENCRYPTED_DATA, enc, sizeof(enc));
        if (elen <= 16) { send_tlv_err(c, 4, 0x02); return; }

        hap_nonce_from_str("PV-Msg03", nonce);
        if (hap_chacha_decrypt(c->pv_key, nonce, NULL, 0, enc, (size_t)(elen - 16),
                               enc + elen - 16, pt) != 0) {
            send_tlv_err(c, 4, 0x02);
            return;
        }

        uint8_t cid[48], csig[64];
        int cid_len = hap_tlv_find(pt, (size_t)(elen - 16), HAP_TLV_IDENTIFIER, cid, sizeof(cid) - 1);
        int csg_len = hap_tlv_find(pt, (size_t)(elen - 16), HAP_TLV_SIGNATURE, csig, 64);
        if (cid_len <= 0 || csg_len != 64) { send_tlv_err(c, 4, 0x02); return; }
        cid[cid_len] = '\0';

        hk_ctrl_t *ctrl = find_ctrl((const char *)cid);
        if (!ctrl) { send_tlv_err(c, 4, 0x02); return; }

        uint8_t vinfo[128];
        size_t vlen = 0;
        memcpy(vinfo + vlen, c->pv_cli_pk, 32); vlen += 32;
        memcpy(vinfo + vlen, cid, (size_t)cid_len); vlen += (size_t)cid_len;
        memcpy(vinfo + vlen, c->pv_eph_pk, 32); vlen += 32;
        if (ed25519_verify(vinfo, vlen, ctrl->ltpk, csig) != 0) {
            send_tlv_err(c, 4, 0x02);
            return;
        }

        uint8_t out[16];
        hap_tlv_writer_t w;
        hap_tlv_writer_init(&w, out, sizeof(out));
        hap_tlv_write_u8(&w, HAP_TLV_STATE, 4);
        send_http_resp(c, 200, "OK", "application/pairing+tlv8", out, w.len);

        /* Switch socket to encrypted HAP session (Accessory sends with Read key, recvs with Write key) */
        uint8_t a2c_key[32], c2a_key[32];
        hap_hkdf_sha512(c->pv_shared, 32, "Control-Salt", "Control-Read-Encryption-Key", a2c_key, 32);
        hap_hkdf_sha512(c->pv_shared, 32, "Control-Salt", "Control-Write-Encryption-Key", c2a_key, 32);
        hap_session_init(&c->sess, c->sock, a2c_key, c2a_key);
        c->encrypted = true;
        c->pv_pending = false;
        ESP_LOGI(TAG, "Apple Home session verified (%s)", (const char *)cid);
    }
}

/* ---------------- POST /pairings (Add / Remove / List) ---------------- */
static void handle_pairings(hk_client_t *c, const uint8_t *body, size_t blen)
{
    uint8_t method = 0;
    if (hap_tlv_find(body, blen, HAP_TLV_METHOD, &method, 1) != 1) {
        send_tlv_err(c, 2, 0x02);
        return;
    }

    uint8_t out[512];
    hap_tlv_writer_t w;
    hap_tlv_writer_init(&w, out, sizeof(out));
    hap_tlv_write_u8(&w, HAP_TLV_STATE, 2);

    if (method == 0x03) { /* Add Pairing */
        uint8_t cid[48], cpk[32], perms = 0;
        int clen = hap_tlv_find(body, blen, HAP_TLV_IDENTIFIER, cid, sizeof(cid) - 1);
        int plen = hap_tlv_find(body, blen, HAP_TLV_PUBLIC_KEY, cpk, 32);
        hap_tlv_find(body, blen, HAP_TLV_PERMISSIONS, &perms, 1);
        if (clen > 0 && plen == 32) {
            cid[clen] = '\0';
            add_ctrl((const char *)cid, cpk, perms);
        }
    } else if (method == 0x04) { /* Remove Pairing */
        uint8_t cid[48];
        int clen = hap_tlv_find(body, blen, HAP_TLV_IDENTIFIER, cid, sizeof(cid) - 1);
        if (clen > 0) {
            cid[clen] = '\0';
            remove_ctrl((const char *)cid);
            update_mdns();
            ESP_LOGI(TAG, "Removed Apple Home controller %s (remaining=%d)",
                     (const char *)cid, hap_bridge_paired_count());
        }
    } else if (method == 0x05) { /* List Pairings */
        bool first = true;
        for (int i = 0; i < MAX_HK_CONTROLLERS; i++) {
            if (!s_cfg.ctrls[i].used) continue;
            if (!first) hap_tlv_write(&w, 0xFF, NULL, 0);
            first = false;
            hap_tlv_write(&w, HAP_TLV_IDENTIFIER, (const uint8_t *)s_cfg.ctrls[i].id, strlen(s_cfg.ctrls[i].id));
            hap_tlv_write(&w, HAP_TLV_PUBLIC_KEY, s_cfg.ctrls[i].ltpk, 32);
            hap_tlv_write_u8(&w, HAP_TLV_PERMISSIONS, s_cfg.ctrls[i].perms);
        }
    }
    send_http_resp(c, 200, "OK", "application/pairing+tlv8", out, w.len);
}

/* ---------------- Accessory Attribute Helpers ---------------- */
/* Mapping:
 *   aid = 1              -> Bridge itself
 *   aid = 2 + fp2_idx    -> Bridged Aqara FP2 accessory
 *     iid = 11           -> LightSensor.CurrentAmbientLightLevel (0x6B)
 *     iid = 21 + zi*4    -> Zone[zi] OccupancySensor.OccupancyDetected (0x71)
 */
static cJSON *make_chr_str(int iid, const char *type, const char *val)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "iid", iid);
    cJSON_AddStringToObject(o, "type", type);
    cJSON_AddStringToObject(o, "format", "string");
    cJSON *p = cJSON_AddArrayToObject(o, "perms");
    cJSON_AddItemToArray(p, cJSON_CreateString("pr"));
    cJSON_AddStringToObject(o, "value", val);
    return o;
}

static cJSON *make_info_svc(const char *name, const char *model, const char *serial)
{
    cJSON *svc = cJSON_CreateObject();
    cJSON_AddNumberToObject(svc, "iid", 1);
    cJSON_AddStringToObject(svc, "type", "3E");
    cJSON *chrs = cJSON_AddArrayToObject(svc, "characteristics");

    cJSON *id_c = cJSON_CreateObject();
    cJSON_AddNumberToObject(id_c, "iid", 2);
    cJSON_AddStringToObject(id_c, "type", "14"); /* Identify */
    cJSON_AddStringToObject(id_c, "format", "bool");
    cJSON *p = cJSON_AddArrayToObject(id_c, "perms");
    cJSON_AddItemToArray(p, cJSON_CreateString("pw"));
    cJSON_AddItemToArray(chrs, id_c);

    cJSON_AddItemToArray(chrs, make_chr_str(3, "20", "Aqara Bridge"));
    cJSON_AddItemToArray(chrs, make_chr_str(4, "21", model));
    cJSON_AddItemToArray(chrs, make_chr_str(5, "23", name));
    cJSON_AddItemToArray(chrs, make_chr_str(6, "30", serial));
    cJSON_AddItemToArray(chrs, make_chr_str(7, "52", "1.0.0"));
    return svc;
}

static void handle_get_accessories(hk_client_t *c)
{
    cJSON *root = cJSON_CreateObject();
    cJSON *accs = cJSON_AddArrayToObject(root, "accessories");

    /* aid=1: Bridge */
    cJSON *b_acc = cJSON_CreateObject();
    cJSON_AddNumberToObject(b_acc, "aid", 1);
    cJSON *b_svcs = cJSON_AddArrayToObject(b_acc, "services");
    cJSON_AddItemToArray(b_svcs, make_info_svc("FP2-MIoT-Bridge", "ESP32-Bridge", s_cfg.hap_id));
    cJSON_AddItemToArray(accs, b_acc);

    /* aid = 2 + fp2_idx: each paired FP2 */
    app_config_lock();
    for (int f = 0; f < MAX_FP2_DEVICES; f++) {
        fp2_device_t *d = app_config_fp2(f);
        if (!d || !d->used || !d->paired) continue;

        cJSON *acc = cJSON_CreateObject();
        cJSON_AddNumberToObject(acc, "aid", 2 + f);
        cJSON *svcs = cJSON_AddArrayToObject(acc, "services");
        cJSON_AddItemToArray(svcs, make_info_svc(d->name, "FP2-Bridged", d->hap_id[0] ? d->hap_id : d->name));

        /* LightSensor (0x84) */
        cJSON *lsvc = cJSON_CreateObject();
        cJSON_AddNumberToObject(lsvc, "iid", 10);
        cJSON_AddStringToObject(lsvc, "type", "84");
        cJSON *lchrs = cJSON_AddArrayToObject(lsvc, "characteristics");
        cJSON *lux_c = cJSON_CreateObject();
        cJSON_AddNumberToObject(lux_c, "iid", 11);
        cJSON_AddStringToObject(lux_c, "type", "6B");
        cJSON_AddStringToObject(lux_c, "format", "float");
        cJSON_AddStringToObject(lux_c, "unit", "lux");
        cJSON_AddNumberToObject(lux_c, "minValue", 0.0001);
        cJSON_AddNumberToObject(lux_c, "maxValue", 100000);
        cJSON *lp = cJSON_AddArrayToObject(lux_c, "perms");
        cJSON_AddItemToArray(lp, cJSON_CreateString("pr"));
        cJSON_AddItemToArray(lp, cJSON_CreateString("ev"));
        cJSON_AddNumberToObject(lux_c, "value", d->lux < 0.0001f ? 0.0001 : d->lux);
        cJSON_AddItemToArray(lchrs, lux_c);
        cJSON_AddItemToArray(lchrs, make_chr_str(12, "23", "Illuminance"));
        cJSON_AddItemToArray(svcs, lsvc);

        /* OccupancySensor (0x86) per zone */
        for (int zi = 0; zi < MAX_ZONES; zi++) {
            zone_slot_t *z = app_config_zone(zi);
            if (!z || !z->used || z->fp2_idx != f) continue;

            int base_iid = 20 + zi * 4;
            cJSON *osvc = cJSON_CreateObject();
            cJSON_AddNumberToObject(osvc, "iid", base_iid);
            cJSON_AddStringToObject(osvc, "type", "86");
            cJSON *ochrs = cJSON_AddArrayToObject(osvc, "characteristics");

            cJSON *oc = cJSON_CreateObject();
            cJSON_AddNumberToObject(oc, "iid", base_iid + 1);
            cJSON_AddStringToObject(oc, "type", "71");
            cJSON_AddStringToObject(oc, "format", "uint8");
            cJSON_AddNumberToObject(oc, "minValue", 0);
            cJSON_AddNumberToObject(oc, "maxValue", 1);
            cJSON_AddNumberToObject(oc, "minStep", 1);
            cJSON *op = cJSON_AddArrayToObject(oc, "perms");
            cJSON_AddItemToArray(op, cJSON_CreateString("pr"));
            cJSON_AddItemToArray(op, cJSON_CreateString("ev"));
            cJSON_AddNumberToObject(oc, "value", z->occupied ? 1 : 0);
            cJSON_AddItemToArray(ochrs, oc);
            cJSON_AddItemToArray(ochrs, make_chr_str(base_iid + 2, "23", z->name));
            cJSON_AddItemToArray(svcs, osvc);
        }
        cJSON_AddItemToArray(accs, acc);
    }
    app_config_unlock();

    char *js = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (js) {
        send_http_resp(c, 200, "OK", "application/hap+json", js, strlen(js));
        free(js);
    }
}

static void handle_get_characteristics(hk_client_t *c, const char *uri)
{
    const char *q = strstr(uri, "id=");
    if (!q) { send_http_resp(c, 400, "Bad Request", "application/hap+json", "{}", 2); return; }
    q += 3;

    cJSON *root = cJSON_CreateObject();
    cJSON *arr  = cJSON_AddArrayToObject(root, "characteristics");

    char copy[256];
    snprintf(copy, sizeof(copy), "%.255s", q);
    char *amp = strchr(copy, '&');
    if (amp) *amp = '\0';

    char *tok = strtok(copy, ",");
    while (tok) {
        int aid = 0, iid = 0;
        if (sscanf(tok, "%d.%d", &aid, &iid) == 2) {
            cJSON *it = cJSON_CreateObject();
            cJSON_AddNumberToObject(it, "aid", aid);
            cJSON_AddNumberToObject(it, "iid", iid);
            int f = aid - 2;
            if (f >= 0 && f < MAX_FP2_DEVICES) {
                fp2_device_t *d = app_config_fp2(f);
                if (iid == 11 && d && d->used) {
                    cJSON_AddNumberToObject(it, "value", d->lux < 0.0001f ? 0.0001 : d->lux);
                } else if (iid >= 21 && ((iid - 21) % 4 == 0)) {
                    int zi = (iid - 21) / 4;
                    zone_slot_t *z = app_config_zone(zi);
                    cJSON_AddNumberToObject(it, "value", (z && z->used && z->occupied) ? 1 : 0);
                } else {
                    cJSON_AddNumberToObject(it, "value", 0);
                }
            } else {
                cJSON_AddNumberToObject(it, "value", 0);
            }
            cJSON_AddItemToArray(arr, it);
        }
        tok = strtok(NULL, ",");
    }

    char *js = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (js) {
        send_http_resp(c, 200, "OK", "application/hap+json", js, strlen(js));
        free(js);
    }
}

static void handle_put_characteristics(hk_client_t *c, const char *body)
{
    cJSON *root = cJSON_Parse(body);
    if (root) {
        cJSON *arr = cJSON_GetObjectItem(root, "characteristics");
        cJSON *it = NULL;
        cJSON_ArrayForEach(it, arr) {
            cJSON *aid_j = cJSON_GetObjectItem(it, "aid");
            cJSON *iid_j = cJSON_GetObjectItem(it, "iid");
            cJSON *ev_j  = cJSON_GetObjectItem(it, "ev");
            if (!cJSON_IsNumber(aid_j) || !cJSON_IsNumber(iid_j)) continue;
            int f = aid_j->valueint - 2;
            int iid = iid_j->valueint;
            if (f >= 0 && f < MAX_FP2_DEVICES && cJSON_IsBool(ev_j)) {
                bool en = cJSON_IsTrue(ev_j);
                if (iid == 11) {
                    c->sub_lux[f] = en;
                } else if (iid >= 21 && ((iid - 21) % 4 == 0)) {
                    int zi = (iid - 21) / 4;
                    if (zi >= 0 && zi < MAX_ZONES) c->sub_zones[zi] = en;
                }
            }
        }
        cJSON_Delete(root);
    }
    send_http_resp(c, 204, "No Content", "", NULL, 0);
}

static void push_event_to_clients(const hk_ev_t *ev)
{
    char payload[128];
    int aid = 0, iid = 0;

    if (ev->type == 1) {
        zone_slot_t *z = app_config_zone(ev->idx);
        if (!z || !z->used) return;
        aid = 2 + z->fp2_idx;
        iid = 21 + ev->idx * 4;
        snprintf(payload, sizeof(payload), "{\"characteristics\":[{\"aid\":%d,\"iid\":%d,\"value\":%u}]}",
                 aid, iid, ev->occ ? 1 : 0);
    } else {
        aid = 2 + ev->idx;
        iid = 11;
        float v = ev->lux < 0.0001f ? 0.0001f : ev->lux;
        snprintf(payload, sizeof(payload), "{\"characteristics\":[{\"aid\":%d,\"iid\":%d,\"value\":%.2f}]}",
                 aid, iid, v);
    }

    char frame[256];
    int flen = snprintf(frame, sizeof(frame),
                        "EVENT/1.0 200 OK\r\n"
                        "Content-Type: application/hap+json\r\n"
                        "Content-Length: %u\r\n"
                        "\r\n%s",
                        (unsigned)strlen(payload), payload);

    for (int i = 0; i < MAX_HK_CLIENTS; i++) {
        hk_client_t *c = &s_cli[i];
        if (c->sock < 0 || !c->encrypted) continue;
        bool want = (ev->type == 1) ? c->sub_zones[ev->idx] : c->sub_lux[ev->idx];
        if (!want) continue;
        if (cli_send(c, frame, (size_t)flen) != 0) {
            close(c->sock);
            c->sock = -1;
            c->encrypted = false;
        }
    }
}

static void dispatch_http(hk_client_t *c, const char *req_line, const uint8_t *body, size_t blen)
{
    char method[8] = {0}, uri[192] = {0};
    sscanf(req_line, "%7s %191s", method, uri);

    if (strcmp(uri, "/pair-setup") == 0) {
        handle_pair_setup(c, body, blen);
    } else if (strcmp(uri, "/pair-verify") == 0) {
        handle_pair_verify(c, body, blen);
    } else if (!c->encrypted) {
        send_http_resp(c, 401, "Unauthorized", "application/hap+json", "{\"status\":-70401}", 17);
    } else if (strcmp(uri, "/pairings") == 0) {
        handle_pairings(c, body, blen);
    } else if (strcmp(uri, "/accessories") == 0) {
        handle_get_accessories(c);
    } else if (strncmp(uri, "/characteristics", 16) == 0) {
        if (strcmp(method, "GET") == 0) handle_get_characteristics(c, uri);
        else handle_put_characteristics(c, (const char *)body);
    } else {
        send_http_resp(c, 404, "Not Found", "application/hap+json", "{}", 2);
    }
}

static void handle_client_rx(hk_client_t *c)
{
    uint8_t tmp[512];
    int n = c->encrypted ? hap_session_recv(&c->sess, tmp, sizeof(tmp))
                         : (int)recv(c->sock, tmp, sizeof(tmp), 0);
    if (n <= 0) {
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        close(c->sock);
        c->sock = -1;
        c->encrypted = false;
        c->rx_len = 0;
        return;
    }

    if (c->rx_len + (size_t)n >= sizeof(c->rx_buf) - 1) c->rx_len = 0;
    memcpy(c->rx_buf + c->rx_len, tmp, (size_t)n);
    c->rx_len += (size_t)n;
    c->rx_buf[c->rx_len] = '\0';

    for (;;) {
        char *hdr_end = strstr(c->rx_buf, "\r\n\r\n");
        if (!hdr_end) break;
        char *cl = strcasestr(c->rx_buf, "Content-Length:");
        int content_len = (cl && cl < hdr_end) ? atoi(cl + 15) : 0;
        size_t hdr_len = (size_t)(hdr_end - c->rx_buf) + 4;
        size_t total = hdr_len + (size_t)content_len;
        if (c->rx_len < total) break;

        char req_line[224] = {0};
        char *eol = strstr(c->rx_buf, "\r\n");
        if (eol) {
            size_t rl = (size_t)(eol - c->rx_buf);
            if (rl >= sizeof(req_line)) rl = sizeof(req_line) - 1;
            memcpy(req_line, c->rx_buf, rl);
        }

        uint8_t *body_copy = NULL;
        if (content_len > 0) {
            body_copy = malloc((size_t)content_len + 1);
            if (body_copy) {
                memcpy(body_copy, c->rx_buf + hdr_len, (size_t)content_len);
                body_copy[content_len] = 0;
            }
        }

        size_t rem = c->rx_len - total;
        if (rem > 0) memmove(c->rx_buf, c->rx_buf + total, rem);
        c->rx_len = rem;
        c->rx_buf[c->rx_len] = '\0';

        dispatch_http(c, req_line, body_copy ? body_copy : (const uint8_t *)"", (size_t)content_len);
        free(body_copy);
        if (c->sock < 0) break;
    }
}

static void hap_bridge_task(void *arg)
{
    (void)arg;
    s_cli = calloc(MAX_HK_CLIENTS, sizeof(hk_client_t));
    if (!s_cli) { ESP_LOGE(TAG, "OOM s_cli"); vTaskDelete(NULL); return; }
    for (int i = 0; i < MAX_HK_CLIENTS; i++) s_cli[i].sock = -1;

    int lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lsock < 0) { ESP_LOGE(TAG, "socket failed"); vTaskDelete(NULL); return; }
    int opt = 1;
    setsockopt(lsock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(HAP_BRIDGE_PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(lsock, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lsock, 4) != 0) {
        ESP_LOGE(TAG, "bind/listen :%d failed", HAP_BRIDGE_PORT);
        close(lsock);
        vTaskDelete(NULL);
        return;
    }

    update_mdns();
    ESP_LOGI(TAG, "HomeKit Bridge listening on TCP:%d (PIN=%s)", HAP_BRIDGE_PORT, s_cfg.pin);

    for (;;) {
        hk_ev_t ev;
        while (xQueueReceive(s_ev_q, &ev, 0) == pdTRUE) {
            push_event_to_clients(&ev);
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lsock, &rfds);
        int maxfd = lsock;
        for (int i = 0; i < MAX_HK_CLIENTS; i++) {
            if (s_cli[i].sock >= 0) {
                FD_SET(s_cli[i].sock, &rfds);
                if (s_cli[i].sock > maxfd) maxfd = s_cli[i].sock;
            }
        }

        struct timeval tv = { .tv_sec = 0, .tv_usec = 80000 };
        int ready = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (ready <= 0) continue;

        if (FD_ISSET(lsock, &rfds)) {
            int ns = accept(lsock, NULL, NULL);
            if (ns >= 0) {
                struct timeval rtv = { .tv_sec = 2, .tv_usec = 0 };
                setsockopt(ns, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
                int slot = -1;
                for (int i = 0; i < MAX_HK_CLIENTS; i++) {
                    if (s_cli[i].sock < 0) { slot = i; break; }
                }
                if (slot < 0) {
                    close(s_cli[0].sock);
                    slot = 0;
                }
                memset(&s_cli[slot], 0, sizeof(hk_client_t));
                s_cli[slot].sock = ns;
            }
        }

        for (int i = 0; i < MAX_HK_CLIENTS; i++) {
            if (s_cli[i].sock >= 0 && FD_ISSET(s_cli[i].sock, &rfds)) {
                handle_client_rx(&s_cli[i]);
            }
        }
    }
}

void hap_bridge_init(void)
{
    load_hk_cfg();
    s_ev_q = xQueueCreate(32, sizeof(hk_ev_t));
    BaseType_t ok;
#if CONFIG_FREERTOS_UNICORE
    ok = xTaskCreate(hap_bridge_task, "hap_br", 16384, NULL, 4, NULL);
#else
    ok = xTaskCreatePinnedToCore(hap_bridge_task, "hap_br", 16384, NULL, 4, NULL, 1);
#endif
    if (ok != pdPASS) ESP_LOGE(TAG, "Failed to create hap_br task!");
}

void hap_bridge_notify_zone(int zone_idx, uint8_t occupied)
{
    if (!s_ev_q || zone_idx < 0 || zone_idx >= MAX_ZONES) return;
    hk_ev_t ev = { .type = 1, .idx = zone_idx, .occ = occupied ? 1 : 0 };
    xQueueSend(s_ev_q, &ev, 0);
}

void hap_bridge_notify_lux(int fp2_idx, float lux)
{
    if (!s_ev_q || fp2_idx < 0 || fp2_idx >= MAX_FP2_DEVICES) return;
    hk_ev_t ev = { .type = 2, .idx = fp2_idx, .lux = lux };
    xQueueSend(s_ev_q, &ev, 0);
}
