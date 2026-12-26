#include "miot_gatt.h"

#include <string.h>
#include "esp_log.h"
#include "nimble/nimble_port.h"
#include "host/ble_hs.h"
#include "host/util/util.h"

static const char *TAG = "MIOT-GATT";

static const ble_uuid16_t s_svc_uuid = BLE_UUID16_INIT(0xFE95);
static const ble_uuid16_t s_c10_uuid = BLE_UUID16_INIT(0x0010);
static const ble_uuid16_t s_c19_uuid = BLE_UUID16_INIT(0x0019);
static const ble_uuid16_t s_c1a_uuid = BLE_UUID16_INIT(0x001A);
static const ble_uuid16_t s_c1b_uuid = BLE_UUID16_INIT(0x001B);

static miot_auth_t   *s_auth;
static miot_device_t *s_dev;
static uint16_t s_conn = BLE_HS_CONN_HANDLE_NONE;
static uint16_t s_mtu  = BLE_ATT_MTU_DFLT;
static uint16_t s_h10, s_h19, s_h1a, s_h1b;

static int is_auth_cmd(const uint8_t *d, uint16_t len)
{
    if (len == 1 && d[0] == 0xA4) return 1;
    if (len != 4) return 0;
    if (d[1] || d[2] || d[3]) return 0;
    return d[0] == 0x24 || (d[0] & 0x7F) == 0x22;
}

static int gatt_access(uint16_t conn_handle, uint16_t attr_handle,
                       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn_handle; (void)attr_handle; (void)arg;
    uint16_t u = ble_uuid_u16(ctxt->chr->uuid);
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) return 0;

    uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
    if (len > 512) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;

    uint8_t buf[512];
    uint16_t got = 0;
    if (ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof(buf), &got) != 0) {
        return BLE_ATT_ERR_UNLIKELY;
    }

    switch (u) {
    case 0x0010:
        if (is_auth_cmd(buf, got)) {
            if (s_auth) miot_auth_on_0010(s_auth, buf, got);
        } else if (s_dev) {
            miot_device_on_rx(s_dev, buf, got);
        }
        break;
    case 0x0019:
        if (s_auth) miot_auth_on_0019(s_auth, buf, got);
        break;
    case 0x001A:
    case 0x001B:
        if (s_dev) miot_device_on_rx(s_dev, buf, got);
        break;
    default:
        return BLE_ATT_ERR_UNLIKELY;
    }
    return 0;
}

static const struct ble_gatt_chr_def s_chrs[] = {
    {
        .uuid = &s_c10_uuid.u,
        .access_cb = gatt_access,
        .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_NOTIFY,
        .val_handle = &s_h10,
    },
    {
        .uuid = &s_c19_uuid.u,
        .access_cb = gatt_access,
        .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_NOTIFY,
        .val_handle = &s_h19,
    },
    {
        .uuid = &s_c1a_uuid.u,
        .access_cb = gatt_access,
        .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_NOTIFY,
        .val_handle = &s_h1a,
    },
    {
        .uuid = &s_c1b_uuid.u,
        .access_cb = gatt_access,
        .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
        .val_handle = &s_h1b,
    },
    { 0 },
};

static const struct ble_gatt_svc_def s_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_svc_uuid.u,
        .characteristics = s_chrs,
    },
    { 0 },
};

void miot_gatt_register_svcs(void)
{
    int rc = ble_gatts_count_cfg(s_svcs);
    if (rc != 0) { ESP_LOGE(TAG, "count_cfg rc=%d", rc); return; }
    rc = ble_gatts_add_svcs(s_svcs);
    if (rc != 0) { ESP_LOGE(TAG, "add_svcs rc=%d", rc); return; }
}

void miot_gatt_bind(miot_auth_t *auth, miot_device_t *dev)
{
    s_auth = auth;
    s_dev  = dev;
}

void miot_gatt_on_connect(uint16_t conn_handle, uint16_t mtu)
{
    s_conn = conn_handle;
    s_mtu  = mtu ? mtu : BLE_ATT_MTU_DFLT;
    ESP_LOGI(TAG, "GATT connected conn=%u mtu=%u", conn_handle, s_mtu);
}

void miot_gatt_on_disconnect(void)
{
    ESP_LOGI(TAG, "GATT disconnected");
    s_conn = BLE_HS_CONN_HANDLE_NONE;
    s_mtu  = BLE_ATT_MTU_DFLT;
}

void miot_gatt_on_mtu(uint16_t mtu)
{
    s_mtu = mtu ? mtu : BLE_ATT_MTU_DFLT;
}

int miot_gatt_is_connected(void)
{
    return s_conn != BLE_HS_CONN_HANDLE_NONE;
}

static int notify_chr(uint16_t handle, const uint8_t *d, size_t len)
{
    if (s_conn == BLE_HS_CONN_HANDLE_NONE || handle == 0) return -1;
    uint16_t max = s_mtu > 3 ? (uint16_t)(s_mtu - 3) : 20;
    if (len > max) return -1;
    struct os_mbuf *om = ble_hs_mbuf_from_flat(d, (uint16_t)len);
    if (!om) return -1;
    int rc = ble_gatts_notify_custom(s_conn, handle, om);
    return (rc == 0 || rc == BLE_HS_EDONE) ? 0 : -1;
}

int miot_gatt_notify_spec(void *user, const uint8_t *d, size_t len)
{
    (void)user;
    return notify_chr(s_h10, d, len);
}

int miot_gatt_notify_auth_0010(void *user, const uint8_t *d, size_t len)
{
    (void)user;
    return notify_chr(s_h10, d, len);
}

int miot_gatt_notify_auth_0019(void *user, const uint8_t *d, size_t len)
{
    (void)user;
    return notify_chr(s_h19, d, len);
}
