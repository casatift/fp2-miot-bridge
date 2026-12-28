#include "app_config.h"

#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char *TAG = "CFG";
static const char *NVS_NS = "fp2br";

static SemaphoreHandle_t s_mtx;
static bridge_net_cfg_t  s_net;
static fp2_device_t      s_fp2[MAX_FP2_DEVICES];
static zone_slot_t       s_zones[MAX_ZONES];

typedef struct {
    bool     used;
    bool     paired;
    char     name[40];
    char     hap_id[24];
    char     ip[16];
    uint16_t port;
    uint8_t  ctrl_sk[32];
    uint8_t  ctrl_pk[32];
    uint8_t  acc_pk[32];
    uint16_t lux_aid;
    uint16_t lux_iid;
} fp2_persist_t;

typedef struct {
    bool                 used;
    uint8_t              fp2_idx;
    uint16_t             aid;
    uint16_t             iid;
    char                 name[40];
    bool                 miot_enabled;
    bool                 miot_bound;
    uint8_t              miot_mac_air[6];
    miot_auth_identity_t miot_id;
    uint32_t             miot_fcnt;
} zone_persist_t;

static void generate_uuid(char out[40])
{
    uint8_t r[16];
    esp_fill_random(r, sizeof(r));
    r[6] = (uint8_t)((r[6] & 0x0F) | 0x40);
    r[8] = (uint8_t)((r[8] & 0x3F) | 0x80);
    snprintf(out, 40,
             "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
             r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]);
}

static void generate_zone_mac_air(int zone_idx, uint8_t mac_air[6])
{
    /* Generate a true hardware-random BLE Random Static MAC (LSB order).
     * Random Static address requires top two bits of MSB (mac_air[5]) == 11b. */
    for (int tries = 0; tries < 16; tries++) {
        esp_fill_random(mac_air, 6);
        mac_air[5] |= 0xC0;
        bool dup = false;
        for (int i = 0; i < MAX_ZONES; i++) {
            if (i != zone_idx && s_zones[i].used &&
                memcmp(s_zones[i].miot_mac_air, mac_air, 6) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) break;
    }
}

void app_config_lock(void)
{
    if (s_mtx) xSemaphoreTakeRecursive(s_mtx, portMAX_DELAY);
}

void app_config_unlock(void)
{
    if (s_mtx) xSemaphoreGiveRecursive(s_mtx);
}

void app_config_init(void)
{
    s_mtx = xSemaphoreCreateRecursiveMutex();
    memset(&s_net, 0, sizeof(s_net));
    memset(s_fp2, 0, sizeof(s_fp2));
    memset(s_zones, 0, sizeof(s_zones));

    s_net.mqtt_port = 1883;
    strcpy(s_net.mqtt_prefix, "fp2bridge");
    strcpy(s_net.ha_disc_prefix, "homeassistant");

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open failed");
        generate_uuid(s_net.ctrl_id);
        return;
    }

    size_t len = sizeof(s_net);
    if (nvs_get_blob(h, "net", &s_net, &len) != ESP_OK || len != sizeof(s_net)) {
        memset(&s_net, 0, sizeof(s_net));
        s_net.mqtt_port = 1883;
        strcpy(s_net.mqtt_prefix, "fp2bridge");
        strcpy(s_net.ha_disc_prefix, "homeassistant");
        generate_uuid(s_net.ctrl_id);
        nvs_set_blob(h, "net", &s_net, sizeof(s_net));
        nvs_commit(h);
        ESP_LOGI(TAG, "Initialized default net cfg, ctrl_id=%s", s_net.ctrl_id);
    } else {
        if (s_net.mqtt_port == 0) s_net.mqtt_port = 1883;
        if (s_net.ctrl_id[0] == '\0') {
            generate_uuid(s_net.ctrl_id);
            nvs_set_blob(h, "net", &s_net, sizeof(s_net));
            nvs_commit(h);
        }
    }

    for (int i = 0; i < MAX_FP2_DEVICES; i++) {
        char key[16];
        snprintf(key, sizeof(key), "fp2_%d", i);
        fp2_persist_t p;
        len = sizeof(p);
        if (nvs_get_blob(h, key, &p, &len) == ESP_OK && len == sizeof(p) && p.used) {
            s_fp2[i].used    = p.used;
            s_fp2[i].paired  = p.paired;
            memcpy(s_fp2[i].name, p.name, sizeof(p.name));
            memcpy(s_fp2[i].hap_id, p.hap_id, sizeof(p.hap_id));
            memcpy(s_fp2[i].ip, p.ip, sizeof(p.ip));
            s_fp2[i].port    = p.port;
            memcpy(s_fp2[i].ctrl_sk, p.ctrl_sk, 32);
            memcpy(s_fp2[i].ctrl_pk, p.ctrl_pk, 32);
            memcpy(s_fp2[i].acc_pk, p.acc_pk, 32);
            s_fp2[i].lux_aid = p.lux_aid;
            s_fp2[i].lux_iid = p.lux_iid;
            s_fp2[i].lux     = 10.0f;
            ESP_LOGI(TAG, "Loaded FP2[%d]: %s (%s:%u, id=%s, paired=%d)",
                     i, s_fp2[i].name, s_fp2[i].ip, s_fp2[i].port,
                     s_fp2[i].hap_id, s_fp2[i].paired);
        }
    }

    for (int i = 0; i < MAX_ZONES; i++) {
        char key[16];
        snprintf(key, sizeof(key), "zn_%d", i);
        zone_persist_t p;
        len = sizeof(p);
        if (nvs_get_blob(h, key, &p, &len) == ESP_OK && len == sizeof(p) && p.used) {
            s_zones[i].used         = p.used;
            s_zones[i].fp2_idx      = p.fp2_idx;
            s_zones[i].aid          = p.aid;
            s_zones[i].iid          = p.iid;
            memcpy(s_zones[i].name, p.name, sizeof(p.name));
            s_zones[i].miot_enabled = p.miot_enabled;
            s_zones[i].miot_bound   = p.miot_bound;
            memcpy(s_zones[i].miot_mac_air, p.miot_mac_air, 6);
            s_zones[i].miot_id      = p.miot_id;
            s_zones[i].miot_fcnt    = p.miot_fcnt ? p.miot_fcnt : 1;
            s_zones[i].lux          = 10.0f;
            /* Also load separate fcnt key if newer */
            snprintf(key, sizeof(key), "zf_%d", i);
            uint32_t fc = 0;
            if (nvs_get_u32(h, key, &fc) == ESP_OK && fc > s_zones[i].miot_fcnt) {
                s_zones[i].miot_fcnt = fc;
            }
            ESP_LOGI(TAG, "Loaded Zone[%d]: fp2=%u aid=%u iid=%u name=%s miot_en=%d bound=%d",
                     i, s_zones[i].fp2_idx, s_zones[i].aid, s_zones[i].iid,
                     s_zones[i].name, s_zones[i].miot_enabled, s_zones[i].miot_bound);
        }
    }

    nvs_close(h);
}

bridge_net_cfg_t *app_config_net(void)
{
    return &s_net;
}

void app_config_save_net(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_blob(h, "net", &s_net, sizeof(s_net));
    nvs_commit(h);
    nvs_close(h);
}

fp2_device_t *app_config_fp2(int idx)
{
    if (idx < 0 || idx >= MAX_FP2_DEVICES) return NULL;
    return &s_fp2[idx];
}

int app_config_find_fp2_by_hap_id(const char *hap_id)
{
    if (!hap_id || !hap_id[0]) return -1;
    for (int i = 0; i < MAX_FP2_DEVICES; i++) {
        if (s_fp2[i].used && strcasecmp(s_fp2[i].hap_id, hap_id) == 0) {
            return i;
        }
    }
    return -1;
}

int app_config_alloc_fp2(void)
{
    for (int i = 0; i < MAX_FP2_DEVICES; i++) {
        if (!s_fp2[i].used) {
            memset(&s_fp2[i], 0, sizeof(s_fp2[i]));
            s_fp2[i].used = true;
            s_fp2[i].lux  = 10.0f;
            return i;
        }
    }
    return -1;
}

void app_config_save_fp2(int idx)
{
    if (idx < 0 || idx >= MAX_FP2_DEVICES) return;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    char key[16];
    snprintf(key, sizeof(key), "fp2_%d", idx);
    fp2_persist_t p;
    memset(&p, 0, sizeof(p));
    p.used    = s_fp2[idx].used;
    p.paired  = s_fp2[idx].paired;
    memcpy(p.name, s_fp2[idx].name, sizeof(p.name));
    memcpy(p.hap_id, s_fp2[idx].hap_id, sizeof(p.hap_id));
    memcpy(p.ip, s_fp2[idx].ip, sizeof(p.ip));
    p.port    = s_fp2[idx].port;
    memcpy(p.ctrl_sk, s_fp2[idx].ctrl_sk, 32);
    memcpy(p.ctrl_pk, s_fp2[idx].ctrl_pk, 32);
    memcpy(p.acc_pk, s_fp2[idx].acc_pk, 32);
    p.lux_aid = s_fp2[idx].lux_aid;
    p.lux_iid = s_fp2[idx].lux_iid;
    nvs_set_blob(h, key, &p, sizeof(p));
    nvs_commit(h);
    nvs_close(h);
}

void app_config_delete_fp2(int idx)
{
    if (idx < 0 || idx >= MAX_FP2_DEVICES) return;
    app_config_delete_zones_for_fp2((uint8_t)idx);
    memset(&s_fp2[idx], 0, sizeof(s_fp2[idx]));
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    char key[16];
    snprintf(key, sizeof(key), "fp2_%d", idx);
    nvs_erase_key(h, key);
    nvs_commit(h);
    nvs_close(h);
}

zone_slot_t *app_config_zone(int idx)
{
    if (idx < 0 || idx >= MAX_ZONES) return NULL;
    return &s_zones[idx];
}

int app_config_find_zone(uint8_t fp2_idx, uint16_t aid, uint16_t iid)
{
    for (int i = 0; i < MAX_ZONES; i++) {
        if (s_zones[i].used &&
            s_zones[i].fp2_idx == fp2_idx &&
            s_zones[i].aid == aid &&
            s_zones[i].iid == iid) {
            return i;
        }
    }
    return -1;
}

int app_config_alloc_zone(uint8_t fp2_idx, uint16_t aid, uint16_t iid, const char *name)
{
    int existing = app_config_find_zone(fp2_idx, aid, iid);
    if (existing >= 0) {
        if (name && name[0] && strcmp(s_zones[existing].name, name) != 0) {
            snprintf(s_zones[existing].name, sizeof(s_zones[existing].name), "%s", name);
            app_config_save_zone(existing);
        }
        return existing;
    }
    for (int i = 0; i < MAX_ZONES; i++) {
        if (!s_zones[i].used) {
            memset(&s_zones[i], 0, sizeof(s_zones[i]));
            s_zones[i].used         = true;
            s_zones[i].fp2_idx      = fp2_idx;
            s_zones[i].aid          = aid;
            s_zones[i].iid          = iid;
            s_zones[i].miot_enabled = true;
            s_zones[i].miot_bound   = false;
            s_zones[i].miot_fcnt    = 1;
            s_zones[i].lux          = 10.0f;
            generate_zone_mac_air(i, s_zones[i].miot_mac_air);
            if (name && name[0]) {
                snprintf(s_zones[i].name, sizeof(s_zones[i].name), "%s", name);
            } else {
                snprintf(s_zones[i].name, sizeof(s_zones[i].name), "FP2_%u_Z%u", fp2_idx + 1, iid);
            }
            app_config_save_zone(i);
            return i;
        }
    }
    return -1;
}

void app_config_save_zone(int idx)
{
    if (idx < 0 || idx >= MAX_ZONES) return;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    char key[16];
    snprintf(key, sizeof(key), "zn_%d", idx);
    zone_persist_t p;
    memset(&p, 0, sizeof(p));
    p.used         = s_zones[idx].used;
    p.fp2_idx      = s_zones[idx].fp2_idx;
    p.aid          = s_zones[idx].aid;
    p.iid          = s_zones[idx].iid;
    memcpy(p.name, s_zones[idx].name, sizeof(p.name));
    p.miot_enabled = s_zones[idx].miot_enabled;
    p.miot_bound   = s_zones[idx].miot_bound;
    memcpy(p.miot_mac_air, s_zones[idx].miot_mac_air, 6);
    p.miot_id      = s_zones[idx].miot_id;
    p.miot_fcnt    = s_zones[idx].miot_fcnt;
    nvs_set_blob(h, key, &p, sizeof(p));
    nvs_commit(h);
    nvs_close(h);
}

void app_config_save_zone_fcnt(int idx)
{
    if (idx < 0 || idx >= MAX_ZONES) return;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    char key[16];
    snprintf(key, sizeof(key), "zf_%d", idx);
    nvs_set_u32(h, key, s_zones[idx].miot_fcnt);
    nvs_commit(h);
    nvs_close(h);
}

void app_config_reset_zone_miot(int idx)
{
    if (idx < 0 || idx >= MAX_ZONES) return;
    s_zones[idx].miot_bound = false;
    memset(&s_zones[idx].miot_id, 0, sizeof(s_zones[idx].miot_id));
    s_zones[idx].miot_fcnt = 1;
    generate_zone_mac_air(idx, s_zones[idx].miot_mac_air);
    app_config_save_zone(idx);
}

void app_config_delete_zone(int idx)
{
    if (idx < 0 || idx >= MAX_ZONES) return;
    memset(&s_zones[idx], 0, sizeof(s_zones[idx]));
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    char key[16];
    snprintf(key, sizeof(key), "zn_%d", idx);
    nvs_erase_key(h, key);
    snprintf(key, sizeof(key), "zf_%d", idx);
    nvs_erase_key(h, key);
    nvs_commit(h);
    nvs_close(h);
}

void app_config_delete_zones_for_fp2(uint8_t fp2_idx)
{
    nvs_handle_t h;
    bool open_ok = (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK);
    for (int i = 0; i < MAX_ZONES; i++) {
        if (s_zones[i].used && s_zones[i].fp2_idx == fp2_idx) {
            memset(&s_zones[i], 0, sizeof(s_zones[i]));
            if (open_ok) {
                char key[16];
                snprintf(key, sizeof(key), "zn_%d", i);
                nvs_erase_key(h, key);
                snprintf(key, sizeof(key), "zf_%d", i);
                nvs_erase_key(h, key);
            }
        }
    }
    if (open_ok) {
        nvs_commit(h);
        nvs_close(h);
    }
}
