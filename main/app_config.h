#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "miot_ble/miot_auth.h"

#ifdef __cplusplus
extern "C" {
#endif

#include "sdkconfig.h"

#if CONFIG_IDF_TARGET_ESP32C3
#define MAX_FP2_DEVICES  4
#define MAX_ZONES        16
#elif defined(CONFIG_SPIRAM) && CONFIG_SPIRAM
#define MAX_FP2_DEVICES  12
#define MAX_ZONES        64
#else
#define MAX_FP2_DEVICES  8
#define MAX_ZONES        32
#endif

typedef struct {
    char     wifi_ssid[33];
    char     wifi_pass[65];
    char     mqtt_host[64];
    uint16_t mqtt_port;        /* default 1883 */
    char     mqtt_user[33];
    char     mqtt_pass[65];
    char     mqtt_prefix[32];  /* e.g. "fp2bridge" */
    char     ha_disc_prefix[32]; /* default "homeassistant" */
    char     ctrl_id[40];      /* HAP Controller UUID, persisted */
} bridge_net_cfg_t;

typedef struct {
    bool     used;
    bool     paired;
    char     name[40];
    char     hap_id[24];       /* HAP mDNS id, e.g. "12:34:56:78:9A:BC" */
    char     ip[16];
    uint16_t port;
    uint8_t  ctrl_sk[32];      /* Ed25519 seed (private) */
    uint8_t  ctrl_pk[32];      /* Ed25519 public */
    uint8_t  acc_pk[32];       /* FP2 Ed25519 LTPK */
    uint16_t lux_aid;
    uint16_t lux_iid;
    /* Runtime fields (not persisted) */
    bool     connected;
    float    lux;
    char     last_err[64];
} fp2_device_t;

typedef struct {
    bool                 used;
    uint8_t              fp2_idx;
    uint16_t             aid;
    uint16_t             iid;
    char                 name[40];
    bool                 miot_enabled;
    bool                 miot_bound;
    uint8_t              miot_mac_air[6];   /* LSB order, Random Static (mac_air[5] |= 0xC0) */
    miot_auth_identity_t miot_id;
    uint32_t             miot_fcnt;
    /* Runtime fields (not persisted) */
    uint8_t              occupied;          /* 0=clear, 1=occupied */
    float                lux;
    uint32_t             last_change_ms;
} zone_slot_t;

void app_config_init(void);
void app_config_lock(void);
void app_config_unlock(void);

bridge_net_cfg_t *app_config_net(void);
void app_config_save_net(void);

fp2_device_t *app_config_fp2(int idx);
int  app_config_find_fp2_by_hap_id(const char *hap_id);
int  app_config_alloc_fp2(void);
void app_config_save_fp2(int idx);
void app_config_delete_fp2(int idx);

zone_slot_t *app_config_zone(int idx);
int  app_config_find_zone(uint8_t fp2_idx, uint16_t aid, uint16_t iid);
int  app_config_alloc_zone(uint8_t fp2_idx, uint16_t aid, uint16_t iid, const char *name);
void app_config_save_zone(int idx);
void app_config_save_zone_fcnt(int idx);
void app_config_reset_zone_miot(int idx);
void app_config_delete_zone(int idx);
void app_config_delete_zones_for_fp2(uint8_t fp2_idx);

#ifdef __cplusplus
}
#endif
