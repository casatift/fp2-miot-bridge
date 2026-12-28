#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_DISCOVERED_HAP 12

typedef struct {
    char     name[48];
    char     hap_id[24];
    char     ip[16];
    uint16_t port;
    bool     unpaired;    /* sf == 1 means ready to pair */
} hap_discovered_t;

typedef struct {
    void (*on_fp2_ready)(int fp2_idx);
    void (*on_fp2_disconnected)(int fp2_idx);
    void (*on_zone_occupancy)(int zone_idx, uint8_t occupied);
    void (*on_fp2_lux)(int fp2_idx, float lux);
} hap_ctrl_callbacks_t;

/** Initialize mDNS and start multi-FP2 HAP-IP Controller background task. */
void hap_controller_init(const hap_ctrl_callbacks_t *cbs);

/** Scan LAN via mDNS (_hap._tcp) for HomeKit accessories (e.g. Aqara FP2). */
int  hap_controller_scan(hap_discovered_t *out, int max_out);

/** Pair a new FP2 using its 8-digit HomeKit setup code (format "XXX-XX-XXX").
 *  Returns allocated fp2_idx (>=0) on success, or <0 on failure. */
int  hap_controller_pair(const char *ip, uint16_t port,
                         const char *hap_id, const char *name,
                         const char *pin, char *err_msg, size_t err_cap);

/** Unpair FP2 cleanly via HAP POST /pairings (Method=Remove) and delete local config.
 *  Returns true if FP2 acknowledged unpair (ready to re-pair with Apple Home),
 *  false if FP2 was unreachable (local config still deleted). */
bool hap_controller_unpair_and_delete(int fp2_idx);

/** Request immediate reconnect/disconnect for an FP2 slot. */
void hap_controller_drop(int fp2_idx);

/** Request immediate /accessories resync (add/delete/rename zones) for an FP2 slot. */
void hap_controller_resync(int fp2_idx);

#ifdef __cplusplus
}
#endif
