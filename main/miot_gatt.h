#pragma once

#include <stddef.h>
#include <stdint.h>
#include "miot_ble/miot_auth.h"
#include "miot_ble/miot_device.h"

#ifdef __cplusplus
extern "C" {
#endif

void miot_gatt_register_svcs(void);
void miot_gatt_set_pid(uint16_t pid);
void miot_gatt_bind(miot_auth_t *auth, miot_device_t *dev);
void miot_gatt_on_connect(uint16_t conn_handle, uint16_t mtu);
void miot_gatt_on_disconnect(void);
void miot_gatt_on_mtu(uint16_t mtu);
void miot_gatt_on_subscribe(uint16_t attr_handle, int notify);
int  miot_gatt_is_connected(void);

int  miot_gatt_notify_spec(void *user, const uint8_t *d, size_t len);
int  miot_gatt_notify_auth_0010(void *user, const uint8_t *d, size_t len);
int  miot_gatt_notify_auth_0019(void *user, const uint8_t *d, size_t len);

#ifdef __cplusplus
}
#endif
