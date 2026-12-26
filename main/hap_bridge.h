#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Initialize built-in HomeKit Bridge (HAP-IP Accessory Server on TCP:51827). */
void hap_bridge_init(void);

/** Set 8-digit HomeKit setup code (auto-formats "12345678" -> "123-45-678").
 *  Called automatically when the first FP2 is paired, or manually from Web UI. */
void hap_bridge_set_pin(const char *pin, bool only_if_default);

/** Get current 8-digit HomeKit setup code (format "XXX-XX-XXX"). */
const char *hap_bridge_get_pin(void);

/** Get HomeKit Setup QR payload URI (format "X-HM://<9-char-base36>FP2B"). */
void hap_bridge_get_setup_uri(char *out, size_t cap);

/** Get Bridge HAP ID (e.g. "C6:C7:BB:7A:1E:5A"). */
const char *hap_bridge_get_id(void);

/** Return number of paired Apple Home controllers (0 = unpaired). */
int  hap_bridge_paired_count(void);

/** Clear all paired Apple Home controllers so Bridge can be re-paired. */
void hap_bridge_reset_pairings(void);

/** Bump HAP configuration number (c#) and refresh mDNS TXT (call when FP2/zones change). */
void hap_bridge_refresh_config(void);

/** Push zone occupancy change to subscribed Apple Home controllers. */
void hap_bridge_notify_zone(int zone_idx, uint8_t occupied);

/** Push FP2 illuminance change to subscribed Apple Home controllers. */
void hap_bridge_notify_lux(int fp2_idx, float lux);

#ifdef __cplusplus
}
#endif
