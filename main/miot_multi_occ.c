#include "miot_multi_occ.h"
#include "app_config.h"
#include "miot_gatt.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#include "miot_ble/miot_auth.h"
#include "miot_ble/miot_device.h"
#include "miot_ble/miot_beacon.h"

void miot_port_esp32_crypto_init(void);

static const char *TAG = "MIOT-OCC";

/* Linptech Human Presence Sensor ES3 Battery (linp.sensor_occupy.es2) */
#define OCC_PID                 0x50FB
#define OCC_NAME                "ES3BB"
#define OCC_OBJ_STATE           0x484E   /* 2.p.1078 u8: 0=clear, 1=occupied */
#define OCC_OBJ_ILLUM           0x4805   /* 2.p.1005 f32: lux */
#define OCC_OBJ_NO_ONE_DUR      0x484F   /* 2.p.1079 u8: 0..255 min */
#define OCC_OBJ_HAS_SOMEONE_DUR 0x4850   /* 2.p.1080 u8: 0..255 min */
#define OCC_OBJ_BATTERY         0x100A   /* standard u8: % */

/* BLE 5.0 Extended Advertising instances (with legacy_pdu = 1):
 *   inst 0: connectable pairing / background auto-sync slot 0
 *   inst 1: connectable background auto-sync slot 1
 *   inst 2..4: up to 3 concurrent non-connectable MiBeacon v5 data burst slots
 */
#define ADV_INST_PAIR        0        /* Connectable pairing / sync slot 0 */
#define ADV_INST_SYNC2       1        /* Connectable background auto-sync slot 1 */
#define ADV_INST_DATA_BASE   2        /* Non-connectable encrypted MiBeacon v5 base */
#define ADV_INST_BEACON      ADV_INST_DATA_BASE
#if CONFIG_BT_NIMBLE_EXT_ADV
#define DATA_SLOT_COUNT      3        /* 3 concurrent BLE 5.0 burst slots (S3 / C3) */
#else
#define DATA_SLOT_COUNT      1        /* 1 legacy slot (classic ESP32 BLE 4.2) */
#endif

#define PAIR_TIMEOUT_MS      120000
#define BURST_COUNT          4
#define BURST_GAP_MS         60
#define BURST_INTERLEAVE_MS  20
#define BURST_POOL_MAX       24
#define AUTO_SYNC_ROT_MS     2000

typedef struct {
    int      zone_idx;
    uint16_t obj_id;
    uint8_t  u8_val;
    float    f32_val;
    uint32_t ts_ms;
} burst_item_t;

typedef struct {
    bool     active;
    uint8_t  prio;       /* 1=occupancy state (high), 0=lux/dur/battery (low) */
    int      zone_idx;
    uint16_t obj_id;
    uint8_t  u8_val;
    float    f32_val;
    uint32_t ts_ms;
    uint8_t  rem;
    uint32_t next_tx_ms;
} burst_slot_t;

static QueueHandle_t s_burst_q;
static burst_slot_t  s_pool[BURST_POOL_MAX];
static bool          s_ble_ready;
static int           s_pair_zone = -1;
static bool          s_sync_mode;
static int           s_auto_zone = -1; /* zone matched automatically via BLE_GAP_EVENT_CONNECT */
static uint32_t      s_pair_deadline_ms;
static bool          s_pair_was_bound;
static uint32_t      s_state_since_ms[MAX_ZONES];
static uint8_t       s_dur_stage[MAX_ZONES];

static int active_gatt_zone(void)
{
    return (s_pair_zone >= 0) ? s_pair_zone : s_auto_zone;
}

/* ES3 GATT Spec backing state (S3/S6 settings for Mi Home App sync) */
static uint8_t  v_es3_state    = 0;
static uint8_t  v_es3_no_dur   = 0;
static uint8_t  v_es3_has_dur  = 0;
static uint8_t  v_es3_led      = 1;
static uint8_t  v_es3_batt     = 100;
static uint32_t v_es3_ts       = 0;
static uint32_t v_es3_det_reg  = 0x00FF;
static uint32_t v_es3_cmd      = 0;
static uint16_t v_es3_keep_t   = 15;
static uint8_t  v_es3_sens     = 2;
static uint8_t  v_es3_mode     = 2;
static uint16_t v_es3_no_set   = 2;
static uint16_t v_es3_has_set  = 2;
static uint8_t  v_es3_act_way  = 0;
static uint32_t v_es3_int_reg  = 0x00FF;
static uint8_t  v_es3_rst_rad  = 0;
static uint8_t  v_es3_est_ok   = 1;
static uint8_t  v_es3_perf     = 1;

static void es3_on_prop_set(const miot_prop_t *p)
{
    int zi = active_gatt_zone();
    if (p->siid == 6 && p->piid == 13) {
        ESP_LOGI(TAG, "Zone[%d] Mi Home SET 6.13 no-one-time-set=%u min", zi, (unsigned)v_es3_no_set);
    } else if (p->siid == 6 && p->piid == 14) {
        ESP_LOGI(TAG, "Zone[%d] Mi Home SET 6.14 has-someone-time-set=%u min", zi, (unsigned)v_es3_has_set);
    } else {
        ESP_LOGI(TAG, "Zone[%d] Mi Home SET %u.%u (%s)", zi, p->siid, p->piid, p->name ? p->name : "");
    }
}

static miot_prop_t s_es3_props[] = {
    { 2, 1078, MIOT_TYPE_U8,   MIOT_PROP_R,  1, &v_es3_state,   0, 255,   NULL,            "occupancy" },
    { 2, 1079, MIOT_TYPE_U8,   MIOT_PROP_R,  1, &v_es3_no_dur,  0, 255,   NULL,            "no-one-dur" },
    { 2, 1080, MIOT_TYPE_U8,   MIOT_PROP_R,  1, &v_es3_has_dur, 0, 255,   NULL,            "has-one-dur" },
    { 3, 1,    MIOT_TYPE_BOOL, MIOT_PROP_RW, 1, &v_es3_led,     0, 1,     es3_on_prop_set, "led" },
    { 4, 1003, MIOT_TYPE_U8,   MIOT_PROP_R,  1, &v_es3_batt,    0, 100,   NULL,            "battery" },
    { 6, 1,    MIOT_TYPE_U32,  MIOT_PROP_RW, 4, &v_es3_ts,      0, 0,     es3_on_prop_set, "timestamp" },
    { 6, 7,    MIOT_TYPE_U32,  MIOT_PROP_RW, 4, &v_es3_det_reg, 0, 0,     es3_on_prop_set, "detect-region" },
    { 6, 9,    MIOT_TYPE_U32,  MIOT_PROP_RW, 4, &v_es3_cmd,     0, 0,     es3_on_prop_set, "cmd" },
    { 6, 10,   MIOT_TYPE_U16,  MIOT_PROP_RW, 2, &v_es3_keep_t,  0, 65535, es3_on_prop_set, "keep-presence-time" },
    { 6, 11,   MIOT_TYPE_U8,   MIOT_PROP_RW, 1, &v_es3_sens,    0, 255,   es3_on_prop_set, "sensitivity" },
    { 6, 12,   MIOT_TYPE_U8,   MIOT_PROP_RW, 1, &v_es3_mode,    0, 255,   es3_on_prop_set, "detect-mode" },
    { 6, 13,   MIOT_TYPE_U16,  MIOT_PROP_RW, 2, &v_es3_no_set,  0, 65535, es3_on_prop_set, "no-one-time-set" },
    { 6, 14,   MIOT_TYPE_U16,  MIOT_PROP_RW, 2, &v_es3_has_set, 0, 65535, es3_on_prop_set, "has-someone-time-set" },
    { 6, 15,   MIOT_TYPE_U8,   MIOT_PROP_RW, 1, &v_es3_act_way, 0, 255,   es3_on_prop_set, "activate-conn" },
    { 6, 16,   MIOT_TYPE_U32,  MIOT_PROP_RW, 4, &v_es3_int_reg, 0, 0,     es3_on_prop_set, "interest-region" },
    { 6, 19,   MIOT_TYPE_U8,   MIOT_PROP_RW, 1, &v_es3_rst_rad, 0, 255,   es3_on_prop_set, "restart-radar" },
    { 6, 20,   MIOT_TYPE_U8,   MIOT_PROP_R,  1, &v_es3_est_ok,  0, 255,   NULL,            "estmate-ok" },
    { 6, 21,   MIOT_TYPE_U8,   MIOT_PROP_RW, 1, &v_es3_perf,    0, 255,   es3_on_prop_set, "radar-perf" },
};

static bool es3_on_get(void *user, uint8_t siid, uint16_t piid, miot_spec_value_t *out)
{
    (void)user;
    if (siid == 2 && piid == 1005) {
        zone_slot_t *z = app_config_zone(active_gatt_zone());
        out->type = MIOT_TYPE_FLOAT;
        out->val.f = z ? z->lux : 50.0f;
        return true;
    }
    return false;
}

static bool es3_on_set(void *user, uint8_t siid, uint16_t piid, const miot_spec_value_t *val)
{
    (void)user; (void)val;
    ESP_LOGI(TAG, "Zone[%d] Mi Home SET (fallback ok) %u.%u", active_gatt_zone(), siid, piid);
    return true;
}

static miot_auth_t   s_auth;
static miot_device_t s_dev;
static miot_port_t   s_port;

static uint32_t now_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

static uint32_t port_time_now(void *user) { (void)user; return now_ms(); }

static int port_random(void *user, uint8_t *out, size_t len)
{
    (void)user;
    esp_fill_random(out, len);
    return 0;
}

static void port_log(void *user, int level, const char *tag, const char *fmt, ...)
{
    (void)user;
    va_list ap;
    va_start(ap, fmt);
    char buf[192];
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (level == MIOT_LOG_ERROR)      ESP_LOGE(tag, "%s", buf);
    else if (level == MIOT_LOG_WARN)  ESP_LOGW(tag, "%s", buf);
    else                              ESP_LOGI(tag, "%s", buf);
}

static void id_save(void *user, const miot_auth_identity_t *id)
{
    (void)user;
    int zi = active_gatt_zone();
    if (zi < 0 || zi >= MAX_ZONES) return;
    zone_slot_t *z = app_config_zone(zi);
    if (!z || !z->used) return;
    z->miot_id    = *id;
    z->miot_bound = true;
    app_config_save_zone(zi);
    ESP_LOGI(TAG, "Zone[%d] (%s) bound to Mi Home! did=%02X%02X%02X%02X",
             zi, z->name, id->did[0], id->did[1], id->did[2], id->did[3]);
}

static bool id_load(void *user, miot_auth_identity_t *id)
{
    (void)user;
    int zi = active_gatt_zone();
    if (zi < 0 || zi >= MAX_ZONES) return false;
    zone_slot_t *z = app_config_zone(zi);
    if (!z || !z->used || !z->miot_bound) return false;
    *id = z->miot_id;
    return true;
}

static int gap_event_cb(struct ble_gap_event *event, void *arg);

/* Build AD + ScanRsp raw payloads for Legacy PDU Extended Advertising */
static int build_adv_data(const uint8_t *frame, uint8_t flen, uint8_t out[31])
{
    /* Flags (3B) + Complete 16-bit UUID 0xFE95 (4B) + Service Data 0xFE95 (4 + flen) */
    int n = 0;
    /* Flags */
    out[n++] = 2; out[n++] = 0x01; out[n++] = 0x06;
    /* 16-bit UUID 0xFE95 */
    out[n++] = 3; out[n++] = 0x03; out[n++] = 0x95; out[n++] = 0xFE;
    /* Service Data */
    if (n + 4 + flen > 31) return -1;
    out[n++] = (uint8_t)(3 + flen);
    out[n++] = 0x16;
    out[n++] = 0x95;
    out[n++] = 0xFE;
    memcpy(out + n, frame, flen);
    n += flen;
    return n;
}

static int build_scan_rsp(bool bound, uint8_t fcnt, const uint8_t mac_air[6], uint8_t out[31])
{
    int n = 0;
    size_t nlen = strlen(OCC_NAME);
    out[n++] = (uint8_t)(1 + nlen);
    out[n++] = 0x09; /* Complete Local Name */
    memcpy(out + n, OCC_NAME, nlen);
    n += (int)nlen;

    uint8_t mfr[14];
    int m = 0;
    mfr[m++] = 0x8F; mfr[m++] = 0x03;
    mfr[m++] = 0x30;
    mfr[m++] = (uint8_t)(bound ? 0x00 : 0x20);
    mfr[m++] = (uint8_t)(OCC_PID & 0xFF);
    mfr[m++] = (uint8_t)(OCC_PID >> 8);
    mfr[m++] = fcnt;
    memcpy(mfr + m, mac_air, 6); m += 6;
    mfr[m++] = 0x08;

    out[n++] = (uint8_t)(1 + m);
    out[n++] = 0xFF; /* Manufacturer Specific */
    memcpy(out + n, mfr, m);
    n += m;
    return n;
}

static void stop_ext_inst(uint8_t inst)
{
#if CONFIG_BT_NIMBLE_EXT_ADV
    if (ble_gap_ext_adv_active(inst)) {
        ble_gap_ext_adv_stop(inst);
    }
    ble_gap_ext_adv_remove(inst);
#else
    (void)inst;
    if (ble_gap_adv_active()) {
        ble_gap_adv_stop();
    }
#endif
}

static int start_ext_adv(uint8_t inst, const uint8_t mac_air[6],
                         bool connectable, uint16_t itvl_min, uint16_t itvl_max,
                         const uint8_t *frame, uint8_t flen,
                         bool bound, uint8_t fcnt, int max_events)
{
    stop_ext_inst(inst);

    uint8_t adv_buf[31], rsp_buf[31];
    int adv_len = build_adv_data(frame, flen, adv_buf);
    if (adv_len < 0) return -1;
    int rsp_len = build_scan_rsp(bound, fcnt, mac_air, rsp_buf);

#if CONFIG_BT_NIMBLE_EXT_ADV
    struct ble_gap_ext_adv_params p;
    memset(&p, 0, sizeof(p));
    p.connectable   = connectable ? 1 : 0;
    p.scannable     = 1;
    p.legacy_pdu    = 1;
    p.own_addr_type = BLE_OWN_ADDR_RANDOM;
    p.primary_phy   = BLE_HCI_LE_PHY_1M;
    p.secondary_phy = BLE_HCI_LE_PHY_1M;
    p.itvl_min      = itvl_min;
    p.itvl_max      = itvl_max;
    p.sid           = inst;

    int rc = ble_gap_ext_adv_configure(inst, &p, NULL, gap_event_cb, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "ext_adv_configure inst=%u rc=%d", inst, rc);
        return rc;
    }

    ble_addr_t addr;
    addr.type = BLE_ADDR_RANDOM;
    memcpy(addr.val, mac_air, 6);
    addr.val[5] |= 0xC0; /* Enforce Random Static MSB */
    rc = ble_gap_ext_adv_set_addr(inst, &addr);
    if (rc != 0) {
        ESP_LOGE(TAG, "ext_adv_set_addr inst=%u rc=%d", inst, rc);
        return rc;
    }

    struct os_mbuf *om_adv = os_msys_get_pkthdr(adv_len, 0);
    if (!om_adv) return -1;
    os_mbuf_append(om_adv, adv_buf, adv_len);
    rc = ble_gap_ext_adv_set_data(inst, om_adv);
    if (rc != 0) {
        ESP_LOGE(TAG, "ext_adv_set_data inst=%u rc=%d", inst, rc);
        return rc;
    }

    struct os_mbuf *om_rsp = os_msys_get_pkthdr(rsp_len, 0);
    if (!om_rsp) return -1;
    os_mbuf_append(om_rsp, rsp_buf, rsp_len);
    rc = ble_gap_ext_adv_rsp_set_data(inst, om_rsp);
    if (rc != 0) {
        ESP_LOGE(TAG, "ext_adv_rsp_set_data inst=%u rc=%d", inst, rc);
        return rc;
    }

    rc = ble_gap_ext_adv_start(inst, 0, max_events);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "ext_adv_start inst=%u rc=%d", inst, rc);
    }
    return rc;
#else
    (void)inst;
    (void)max_events;
    uint8_t rnd_addr[6];
    memcpy(rnd_addr, mac_air, 6);
    rnd_addr[5] |= 0xC0; /* Random Static MSB */
    int rc = ble_hs_id_set_rnd(rnd_addr);
    if (rc != 0) {
        ESP_LOGE(TAG, "set_rnd_addr rc=%d", rc);
        return rc;
    }
    rc = ble_gap_adv_set_data(adv_buf, (uint8_t)adv_len);
    if (rc != 0) {
        ESP_LOGE(TAG, "adv_set_data rc=%d", rc);
        return rc;
    }
    rc = ble_gap_adv_rsp_set_data(rsp_buf, (uint8_t)rsp_len);
    if (rc != 0) {
        ESP_LOGE(TAG, "adv_rsp_set_data rc=%d", rc);
        return rc;
    }
    struct ble_gap_adv_params p;
    memset(&p, 0, sizeof(p));
    p.conn_mode = (connectable && !miot_gatt_is_connected()) ? BLE_GAP_CONN_MODE_UND : BLE_GAP_CONN_MODE_NON;
    p.disc_mode = BLE_GAP_DISC_MODE_GEN;
    p.itvl_min  = itvl_min;
    p.itvl_max  = itvl_max;
    int32_t dur_ms = (max_events > 0) ? (int32_t)(max_events * 45) : BLE_HS_FOREVER;
    rc = ble_gap_adv_start(BLE_OWN_ADDR_RANDOM, NULL, dur_ms, &p, gap_event_cb, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "adv_start rc=%d", rc);
    }
    return rc;
#endif
}

static void start_pairing_adv(bool connectable)
{
    if (s_pair_zone < 0) return;
    zone_slot_t *z = app_config_zone(s_pair_zone);
    if (!z || !z->used) return;

    miot_beacon_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pid = OCC_PID;
    memcpy(cfg.mac_air, z->miot_mac_air, 6);

    uint8_t frame[32];
    int fl;
    bool bound_flag = false;

    if (s_sync_mode && z->miot_bound) {
        memcpy(cfg.beacon_key, z->miot_id.bind_key, 16);
        uint8_t objs[8];
        size_t n = miot_beacon_obj_u8(objs, OCC_OBJ_STATE, z->occupied);
        z->miot_fcnt++;
        fl = miot_beacon_frame_v5_nomac(&cfg, z->miot_fcnt, objs, n, frame, sizeof(frame));
        if (fl < 0) return;
        frame[1] = 0x5B; /* v5 | auth=2 | registered=1 | wake/connectable */
        bound_flag = true;
    } else {
        fl = miot_beacon_frame_hello(&cfg, z->miot_fcnt, 2, frame, sizeof(frame));
        if (fl < 0) return;
        frame[1] = 0x2A; /* v2 | registered=0 | authMode=2 | solicited=1 */
    }

    uint8_t inst = connectable ? ADV_INST_PAIR : ADV_INST_BEACON;
    start_ext_adv(inst, z->miot_mac_air, connectable, 160, 240,
                  frame, (uint8_t)fl, bound_flag, (uint8_t)z->miot_fcnt, 0);
}

static void stop_all_data_slots(void)
{
    for (int s = 0; s < DATA_SLOT_COUNT; s++) {
        stop_ext_inst((uint8_t)(ADV_INST_DATA_BASE + s));
    }
}

static void send_zone_beacon(uint8_t inst, int zone_idx, uint16_t obj_id, uint8_t u8_val, float f32_val,
                             bool wake_flag, int max_events)
{
    zone_slot_t *z = app_config_zone(zone_idx);
    if (!z || !z->used || !z->miot_enabled || !z->miot_bound) return;

    miot_beacon_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pid = OCC_PID;
    memcpy(cfg.mac_air, z->miot_mac_air, 6);
    memcpy(cfg.beacon_key, z->miot_id.bind_key, 16);

    uint8_t objs[16];
    size_t n = 0;
    if (obj_id == OCC_OBJ_ILLUM) {
        n = miot_beacon_obj_f32(objs, OCC_OBJ_ILLUM, f32_val);
    } else if (obj_id == OCC_OBJ_BATTERY) {
        n = miot_beacon_obj_u8(objs, OCC_OBJ_BATTERY, 100);
    } else {
        n = miot_beacon_obj_u8(objs, obj_id, u8_val);
    }

    z->miot_fcnt++;
    if ((z->miot_fcnt % BURST_COUNT) == 0) {
        app_config_save_zone_fcnt(zone_idx);
    }

    uint8_t frame[32];
    int fl = miot_beacon_frame_v5_nomac(&cfg, z->miot_fcnt, objs, n, frame, sizeof(frame));
    if (fl < 0) return;
    if (wake_flag) frame[1] = 0x5B;

    /* Non-connectable legacy PDU beacon with this zone's unique Random Static MAC */
    uint16_t itvl = wake_flag ? 32 : 48; /* 20ms fast burst on state change, 30ms for heartbeat */
    start_ext_adv(inst, z->miot_mac_air, false, itvl, itvl,
                  frame, (uint8_t)fl, true, (uint8_t)z->miot_fcnt, max_events);
}

#if CONFIG_BT_NIMBLE_EXT_ADV
static void start_auto_sync_slot(uint8_t inst, int zone_idx)
{
    zone_slot_t *z = app_config_zone(zone_idx);
    if (!z || !z->used || !z->miot_bound) return;

    /* Minimal bound connectable MiBeacon v5 header (MAC included, NO telemetry object)
     * so Mi Home App can discover & connect automatically without spamming Hub logs. */
    uint8_t frame[11];
    frame[0] = 0x10; /* MAC include, no encrypt, no object */
    frame[1] = 0x5B; /* v5 | auth=2 | registered=1 | solicited/connectable=1 */
    frame[2] = (uint8_t)(OCC_PID & 0xFF);
    frame[3] = (uint8_t)(OCC_PID >> 8);
    frame[4] = (uint8_t)(z->miot_fcnt & 0xFF);
    memcpy(frame + 5, z->miot_mac_air, 6);

    start_ext_adv(inst, z->miot_mac_air, true, 240, 320,
                  frame, sizeof(frame), true, (uint8_t)(z->miot_fcnt & 0xFF), 0);
}
#endif

static int find_bound_zone_by_mac(const uint8_t mac_air[6])
{
    for (int i = 0; i < MAX_ZONES; i++) {
        zone_slot_t *z = app_config_zone(i);
        if (!z || !z->used || !z->miot_bound) continue;
        uint8_t m[6];
        memcpy(m, z->miot_mac_air, 6);
        m[5] |= 0xC0;
        if (memcmp(m, mac_air, 6) == 0) return i;
    }
    return -1;
}

static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            if (s_pair_zone < 0) {
                struct ble_gap_conn_desc desc;
                if (ble_gap_conn_find(event->connect.conn_handle, &desc) == 0) {
                    int zi = find_bound_zone_by_mac(desc.our_id_addr.val);
                    if (zi >= 0) {
                        zone_slot_t *z = app_config_zone(zi);
                        s_auto_zone = zi;
                        v_es3_state   = z->occupied;
                        v_es3_no_dur  = z->occupied ? 0 : s_dur_stage[zi];
                        v_es3_has_dur = z->occupied ? s_dur_stage[zi] : 0;
                        miot_auth_port_t ap;
                        memset(&ap, 0, sizeof(ap));
                        ap.notify_0010 = miot_gatt_notify_auth_0010;
                        ap.notify_0019 = miot_gatt_notify_auth_0019;
                        ap.save        = id_save;
                        ap.load        = id_load;
                        ap.random      = port_random;
                        miot_auth_init(&s_auth, &ap);
                        miot_device_session_reset(&s_dev);
                        ESP_LOGI(TAG, "Auto GATT sync connected -> Zone[%d] (%s)", zi, z->name);
                    }
                }
                stop_ext_inst(ADV_INST_PAIR);
#if CONFIG_BT_NIMBLE_EXT_ADV
                stop_ext_inst(ADV_INST_SYNC2);
#endif
            }
            miot_gatt_on_connect(event->connect.conn_handle, BLE_ATT_MTU_DFLT);
            /* Keep non-connectable pairing beacon alive during GATT auth (-28 fix) */
            if (s_pair_zone >= 0) {
                start_pairing_adv(false);
            }
        } else if (s_pair_zone >= 0) {
            start_pairing_adv(true);
        }
        return 0;

    case BLE_GAP_EVENT_DISCONNECT:
        miot_gatt_on_disconnect();
        miot_auth_on_disconnect(&s_auth);
        miot_device_session_reset(&s_dev);
        stop_all_data_slots();
        if (s_auto_zone >= 0) {
            ESP_LOGI(TAG, "Auto GATT sync finished for Zone[%d]", s_auto_zone);
            s_auto_zone = -1;
        }
        if (s_pair_zone >= 0) {
            zone_slot_t *z = app_config_zone(s_pair_zone);
            if (!s_sync_mode && z && z->miot_bound) {
                ESP_LOGI(TAG, "Zone[%d] pairing completed, exiting pairing mode", s_pair_zone);
                int done_z = s_pair_zone;
                s_pair_zone = -1;
                stop_ext_inst(ADV_INST_PAIR);
                miot_multi_occ_notify_state(done_z, z->occupied);
                miot_multi_occ_notify_lux(done_z, z->lux);
                burst_item_t bat = {
                    .zone_idx = done_z,
                    .obj_id   = OCC_OBJ_BATTERY,
                    .u8_val   = 100,
                    .ts_ms    = now_ms(),
                };
                if (s_burst_q) xQueueSend(s_burst_q, &bat, 0);
            } else {
                start_pairing_adv(true);
            }
        }
        return 0;

    case BLE_GAP_EVENT_MTU:
        miot_gatt_on_mtu(event->mtu.value);
        return 0;

    case BLE_GAP_EVENT_SUBSCRIBE:
        miot_gatt_on_subscribe(event->subscribe.attr_handle, event->subscribe.cur_notify);
        return 0;

    default:
        return 0;
    }
}

static void on_ble_sync(void)
{
    ble_hs_util_ensure_addr(1);
    s_ble_ready = true;
#if CONFIG_BT_NIMBLE_EXT_ADV
    ESP_LOGI(TAG, "NimBLE BLE 5.0 Extended Adv ready (PID=0x%04X)", OCC_PID);
#else
    ESP_LOGI(TAG, "NimBLE BLE 4.2 Legacy Adv ready (PID=0x%04X)", OCC_PID);
#endif
}

static void host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static void pool_upsert(const burst_item_t *ev)
{
    uint8_t prio = (ev->obj_id == OCC_OBJ_STATE) ? 1 : 0;

    /* Coalesce: overwrite pending entry for the same (zone_idx, obj_id) */
    for (int i = 0; i < BURST_POOL_MAX; i++) {
        if (s_pool[i].active && s_pool[i].zone_idx == ev->zone_idx && s_pool[i].obj_id == ev->obj_id) {
            s_pool[i].u8_val     = ev->u8_val;
            s_pool[i].f32_val    = ev->f32_val;
            s_pool[i].ts_ms      = ev->ts_ms;
            s_pool[i].prio       = prio;
            s_pool[i].rem        = BURST_COUNT;
            s_pool[i].next_tx_ms = 0;
            return;
        }
    }

    int slot = -1;
    for (int i = 0; i < BURST_POOL_MAX; i++) {
        if (!s_pool[i].active) { slot = i; break; }
    }
    /* If pool is full and incoming is high-priority occupancy, evict a low-priority entry */
    if (slot < 0 && prio == 1) {
        for (int i = 0; i < BURST_POOL_MAX; i++) {
            if (s_pool[i].active && s_pool[i].prio == 0) { slot = i; break; }
        }
    }
    if (slot < 0) return;

    s_pool[slot].active     = true;
    s_pool[slot].prio       = prio;
    s_pool[slot].zone_idx   = ev->zone_idx;
    s_pool[slot].obj_id     = ev->obj_id;
    s_pool[slot].u8_val     = ev->u8_val;
    s_pool[slot].f32_val    = ev->f32_val;
    s_pool[slot].ts_ms      = ev->ts_ms;
    s_pool[slot].rem        = BURST_COUNT;
    s_pool[slot].next_tx_ms = 0;
}

static void drain_burst_queue(uint32_t wait_ms)
{
    burst_item_t ev;
    if (wait_ms > 0) {
        if (xQueueReceive(s_burst_q, &ev, pdMS_TO_TICKS(wait_ms)) == pdTRUE) {
            pool_upsert(&ev);
        }
    }
    while (xQueueReceive(s_burst_q, &ev, 0) == pdTRUE) {
        pool_upsert(&ev);
    }
}

static bool pool_item_better(const burst_slot_t *a, const burst_slot_t *b)
{
    if (a->prio != b->prio) return a->prio > b->prio;               /* high-prio occupancy first */
    bool a_first = (a->rem == BURST_COUNT);
    bool b_first = (b->rem == BURST_COUNT);
    if (a_first != b_first) return a_first;                         /* first packet beats retries */
    return (int32_t)(a->next_tx_ms - b->next_tx_ms) < 0;            /* earliest due first */
}

static void occ_scheduler_task(void *param)
{
    (void)param;
    int logged_in = 0;
    int auto_rot_idx = 0;
    uint32_t last_auto_rot = 0;

    for (;;) {
        uint32_t t = now_ms();

        if (!s_ble_ready) {
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        if (s_pair_zone >= 0 || s_auto_zone >= 0) {
            miot_auth_poll(&s_auth, t);
            if (s_auth.logged_in && !logged_in) {
                logged_in = 1;
                miot_device_set_session_keys(&s_dev, miot_auth_session_keys(&s_auth));
            }
            if (!s_auth.logged_in) logged_in = 0;

            if (s_pair_zone >= 0) {
                if (s_auth.bound && !s_pair_was_bound) {
                    s_pair_was_bound = true;
                    ESP_LOGI(TAG, "Zone[%d] auth bound flag set", s_pair_zone);
                }
                if (!miot_gatt_is_connected() && (int32_t)(t - s_pair_deadline_ms) > 0) {
                    ESP_LOGW(TAG, "Zone[%d] pairing timeout", s_pair_zone);
                    miot_multi_occ_stop_pairing();
                }
            }
            vTaskDelay(pdMS_TO_TICKS(25));
            continue;
        }
        logged_in = 0;

        /* Pull any newly arrived events into the priority coalescing pool */
        drain_burst_queue(0);

        /* Dispatch up to DATA_SLOT_COUNT concurrent due items (round-robin interleaved) */
        t = now_ms();
        int picked[DATA_SLOT_COUNT];
        int n_picked = 0;
        for (int s = 0; s < DATA_SLOT_COUNT; s++) {
            int best = -1;
            for (int i = 0; i < BURST_POOL_MAX; i++) {
                if (!s_pool[i].active) continue;
                if (s_pool[i].next_tx_ms != 0 && (int32_t)(t - s_pool[i].next_tx_ms) < 0) continue;
                /* Avoid picking the same entry or two entries for the same zone in one concurrent batch */
                bool dup = false;
                for (int k = 0; k < n_picked; k++) {
                    if (picked[k] == i || s_pool[picked[k]].zone_idx == s_pool[i].zone_idx) {
                        dup = true;
                        break;
                    }
                }
                if (dup) continue;
                if (best < 0 || pool_item_better(&s_pool[i], &s_pool[best])) {
                    best = i;
                }
            }
            if (best < 0) break;
            picked[n_picked++] = best;
        }

        if (n_picked > 0) {
            for (int s = 0; s < n_picked && s_pair_zone < 0; s++) {
                burst_slot_t *it = &s_pool[picked[s]];
                uint8_t inst = (uint8_t)(ADV_INST_DATA_BASE + s);
                send_zone_beacon(inst, it->zone_idx, it->obj_id, it->u8_val, it->f32_val, true, 3);
                if (it->rem == BURST_COUNT) {
                    if (it->obj_id == OCC_OBJ_STATE) {
                        ESP_LOGI(TAG, "Zone[%d] BLE burst[s%d] state=%u sent in %lu ms",
                                 it->zone_idx, s, it->u8_val, (unsigned long)(now_ms() - it->ts_ms));
                    } else if (it->obj_id == OCC_OBJ_HAS_SOMEONE_DUR || it->obj_id == OCC_OBJ_NO_ONE_DUR) {
                        ESP_LOGI(TAG, "Zone[%d] BLE burst[s%d] %s=%u min",
                                 it->zone_idx, s,
                                 it->obj_id == OCC_OBJ_HAS_SOMEONE_DUR ? "has-someone-dur" : "no-one-dur",
                                 it->u8_val);
                    }
                }
                if (it->rem > 1) {
                    it->rem--;
                    it->next_tx_ms = now_ms() + BURST_GAP_MS;
                } else {
                    it->active = false;
                }
            }
            /* Compute next wake delay: short interleave if more due, else until earliest next_tx_ms */
            uint32_t now2 = now_ms();
            uint32_t wait_ms = 250;
            bool more_due = false;
            for (int i = 0; i < BURST_POOL_MAX; i++) {
                if (!s_pool[i].active) continue;
                if (s_pool[i].next_tx_ms == 0 || (int32_t)(now2 - s_pool[i].next_tx_ms) >= 0) {
                    more_due = true;
                    break;
                }
                uint32_t rem_ms = s_pool[i].next_tx_ms - now2;
                if (rem_ms < wait_ms) wait_ms = rem_ms;
            }
            if (more_due) {
                vTaskDelay(pdMS_TO_TICKS(BURST_INTERLEAVE_MS));
            } else {
                /* Wait on queue so a new high-priority event wakes us in <1ms */
                drain_burst_queue(wait_ms);
            }
            continue;
        }

        /* Idle or waiting for future retries: compute exact wait until next scheduled retry */
        uint32_t wait_ms = 250;
        for (int i = 0; i < BURST_POOL_MAX; i++) {
            if (!s_pool[i].active) continue;
            if (s_pool[i].next_tx_ms == 0 || (int32_t)(t - s_pool[i].next_tx_ms) >= 0) {
                wait_ms = 0;
                break;
            }
            uint32_t rem_ms = s_pool[i].next_tx_ms - t;
            if (rem_ms < wait_ms) wait_ms = rem_ms;
        }
        if (wait_ms > 0) {
            drain_burst_queue(wait_ms);
        }

        /* Duration counter matching Linptech ES3 (0..255 min, step 1 min):
         * occupied: 1..255 min (#1080 / 0x4850)
         * clear:    1..255 min (#1079 / 0x484F) */
        t = now_ms();
        for (int i = 0; i < MAX_ZONES; i++) {
            zone_slot_t *z = app_config_zone(i);
            if (!z || !z->used || !z->miot_enabled || !z->miot_bound || s_state_since_ms[i] == 0) continue;
            if (s_dur_stage[i] >= 255) continue;
            uint32_t elapsed_min = (t - s_state_since_ms[i]) / 60000u;
            if (elapsed_min > 255u) elapsed_min = 255u;
            if (elapsed_min > s_dur_stage[i]) {
                s_dur_stage[i] = (uint8_t)elapsed_min;
                burst_item_t dev_ev = {
                    .zone_idx = i,
                    .obj_id   = z->occupied ? OCC_OBJ_HAS_SOMEONE_DUR : OCC_OBJ_NO_ONE_DUR,
                    .u8_val   = s_dur_stage[i],
                    .ts_ms    = t,
                };
                xQueueSend(s_burst_q, &dev_ev, 0);
            }
        }

#if CONFIG_BT_NIMBLE_EXT_ADV
        /* Background auto-connectable rotation (2 slots every 2s across all bound zones) */
        if (!miot_gatt_is_connected() && (t - last_auto_rot >= AUTO_SYNC_ROT_MS)) {
            last_auto_rot = t;
            int bound_list[MAX_ZONES];
            int bn = 0;
            for (int i = 0; i < MAX_ZONES; i++) {
                zone_slot_t *z = app_config_zone(i);
                if (z && z->used && z->miot_enabled && z->miot_bound) {
                    bound_list[bn++] = i;
                }
            }
            if (bn == 0) {
                stop_ext_inst(ADV_INST_PAIR);
                stop_ext_inst(ADV_INST_SYNC2);
            } else if (bn == 1) {
                if (!ble_gap_ext_adv_active(ADV_INST_PAIR)) {
                    start_auto_sync_slot(ADV_INST_PAIR, bound_list[0]);
                }
                stop_ext_inst(ADV_INST_SYNC2);
            } else if (bn == 2) {
                if (!ble_gap_ext_adv_active(ADV_INST_PAIR)) {
                    start_auto_sync_slot(ADV_INST_PAIR, bound_list[0]);
                }
                if (!ble_gap_ext_adv_active(ADV_INST_SYNC2)) {
                    start_auto_sync_slot(ADV_INST_SYNC2, bound_list[1]);
                }
            } else {
                int z0 = bound_list[auto_rot_idx % bn];
                int z1 = bound_list[(auto_rot_idx + 1) % bn];
                auto_rot_idx = (auto_rot_idx + 2) % bn;
                start_auto_sync_slot(ADV_INST_PAIR, z0);
                start_auto_sync_slot(ADV_INST_SYNC2, z1);
            }
        }
#endif
    }
}

void miot_multi_occ_init(void)
{
    s_burst_q = xQueueCreate(64, sizeof(burst_item_t));

    miot_port_esp32_crypto_init();

    memset(&s_port, 0, sizeof(s_port));
    s_port.send_notify = miot_gatt_notify_spec;
    s_port.time_now    = port_time_now;
    s_port.random      = port_random;
    s_port.log         = port_log;

    miot_device_init(&s_dev, &s_port);
    miot_device_attach(&s_dev, s_es3_props, sizeof(s_es3_props) / sizeof(s_es3_props[0]),
                       es3_on_get, es3_on_set, NULL);

    miot_auth_port_t ap;
    memset(&ap, 0, sizeof(ap));
    ap.notify_0010 = miot_gatt_notify_auth_0010;
    ap.notify_0019 = miot_gatt_notify_auth_0019;
    ap.save        = id_save;
    ap.load        = id_load;
    ap.random      = port_random;
    miot_auth_init(&s_auth, &ap);
    miot_auth_prepare(&s_auth);

    if (nimble_port_init() != ESP_OK) {
        ESP_LOGE(TAG, "nimble_port_init failed");
        return;
    }
    esp_log_level_set("NimBLE", ESP_LOG_WARN);

    ble_hs_cfg.sync_cb = on_ble_sync;
    ble_svc_gap_init();
    ble_svc_gatt_init();
    ble_svc_gap_device_name_set(OCC_NAME);
    miot_gatt_set_pid(OCC_PID);
    miot_gatt_register_svcs();
    miot_gatt_bind(&s_auth, &s_dev);
    ble_att_set_preferred_mtu(247);

    nimble_port_freertos_init(host_task);
    xTaskCreate(occ_scheduler_task, "miot_occ", 8192, NULL, 5, NULL);
}

bool miot_multi_occ_start_pairing(int zone_idx)
{
    if (!s_ble_ready || zone_idx < 0 || zone_idx >= MAX_ZONES) return false;
    zone_slot_t *z = app_config_zone(zone_idx);
    if (!z || !z->used) return false;

    miot_multi_occ_stop_pairing();

    /* Reset previous binding for this zone so Mi Home sees it as unbound */
    app_config_reset_zone_miot(zone_idx);

    s_pair_zone        = zone_idx;
    s_sync_mode        = false;
    s_pair_was_bound   = false;
    s_pair_deadline_ms = now_ms() + PAIR_TIMEOUT_MS;

    miot_auth_port_t ap;
    memset(&ap, 0, sizeof(ap));
    ap.notify_0010 = miot_gatt_notify_auth_0010;
    ap.notify_0019 = miot_gatt_notify_auth_0019;
    ap.save        = id_save;
    ap.load        = id_load;
    ap.random      = port_random;
    miot_auth_init(&s_auth, &ap);
    miot_auth_prepare(&s_auth);
    miot_device_session_reset(&s_dev);

    ESP_LOGI(TAG, "Start Mi Home pairing for Zone[%d] (%s) MAC=%02X:%02X:%02X:%02X:%02X:%02X",
             zone_idx, z->name,
             z->miot_mac_air[5], z->miot_mac_air[4], z->miot_mac_air[3],
             z->miot_mac_air[2], z->miot_mac_air[1], z->miot_mac_air[0]);

    start_pairing_adv(true);
    return true;
}

void miot_multi_occ_stop_pairing(void)
{
    if (s_pair_zone >= 0) {
        s_pair_zone = -1;
        s_sync_mode = false;
        stop_ext_inst(ADV_INST_PAIR);
        stop_all_data_slots();
#if CONFIG_BT_NIMBLE_EXT_ADV
        stop_ext_inst(ADV_INST_SYNC2);
#endif
    }
}

bool miot_multi_occ_start_sync(int zone_idx)
{
    if (!s_ble_ready || zone_idx < 0 || zone_idx >= MAX_ZONES) return false;
    zone_slot_t *z = app_config_zone(zone_idx);
    if (!z || !z->used || !z->miot_bound) return false;

    miot_multi_occ_stop_pairing();

    s_pair_zone        = zone_idx;
    s_sync_mode        = true;
    s_pair_was_bound   = true;
    s_pair_deadline_ms = now_ms() + PAIR_TIMEOUT_MS;

    v_es3_state   = z->occupied;
    v_es3_no_dur  = z->occupied ? 0 : s_dur_stage[zone_idx];
    v_es3_has_dur = z->occupied ? s_dur_stage[zone_idx] : 0;

    miot_auth_port_t ap;
    memset(&ap, 0, sizeof(ap));
    ap.notify_0010 = miot_gatt_notify_auth_0010;
    ap.notify_0019 = miot_gatt_notify_auth_0019;
    ap.save        = id_save;
    ap.load        = id_load;
    ap.random      = port_random;
    miot_auth_init(&s_auth, &ap);
    miot_auth_prepare(&s_auth);
    miot_device_session_reset(&s_dev);

    ESP_LOGI(TAG, "Start Mi Home GATT sync for Zone[%d] (%s) MAC=%02X:%02X:%02X:%02X:%02X:%02X",
             zone_idx, z->name,
             z->miot_mac_air[5], z->miot_mac_air[4], z->miot_mac_air[3],
             z->miot_mac_air[2], z->miot_mac_air[1], z->miot_mac_air[0]);

    start_pairing_adv(true);
    return true;
}

int miot_multi_occ_pairing_zone(void)
{
    return s_pair_zone;
}

bool miot_multi_occ_is_sync_mode(void)
{
    return s_pair_zone >= 0 && s_sync_mode;
}

void miot_multi_occ_notify_state(int zone_idx, uint8_t occupied)
{
    if (!s_burst_q || zone_idx < 0 || zone_idx >= MAX_ZONES) return;
    zone_slot_t *z = app_config_zone(zone_idx);
    if (!z || !z->used) return;
    s_state_since_ms[zone_idx] = now_ms();
    if (s_state_since_ms[zone_idx] == 0) s_state_since_ms[zone_idx] = 1;
    s_dur_stage[zone_idx] = 0;
    if (!z->miot_enabled || !z->miot_bound) return;
    burst_item_t ev = {
        .zone_idx = zone_idx,
        .obj_id   = OCC_OBJ_STATE,
        .u8_val   = occupied ? 1 : 0,
        .f32_val  = z->lux,
        .ts_ms    = now_ms(),
    };
    xQueueSendToFront(s_burst_q, &ev, 0);
}

void miot_multi_occ_notify_lux(int zone_idx, float lux)
{
    if (!s_burst_q || zone_idx < 0 || zone_idx >= MAX_ZONES) return;
    zone_slot_t *z = app_config_zone(zone_idx);
    if (!z || !z->used || !z->miot_enabled || !z->miot_bound) return;
    burst_item_t ev = {
        .zone_idx = zone_idx,
        .obj_id   = OCC_OBJ_ILLUM,
        .u8_val   = z->occupied,
        .f32_val  = lux,
        .ts_ms    = now_ms(),
    };
    xQueueSend(s_burst_q, &ev, 0);
}
