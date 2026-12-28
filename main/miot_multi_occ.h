#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Initialize NimBLE + miot-ble-sdk multi-zone virtual occupancy engine (PID 0x4683). */
void miot_multi_occ_init(void);

/** Enter Mi Home pairing mode for a specific zone slot (single-slot on-demand GATT).
 *  Timeout is 120 seconds or until binding succeeds. */
bool miot_multi_occ_start_pairing(int zone_idx);

/** Enter 2-minute connectable bound GATT sync mode for an already-bound zone
 *  (lets Mi Home App connect to read/write ES3 custom duration 6.13/6.14 without re-pairing). */
bool miot_multi_occ_start_sync(int zone_idx);

/** Cancel active Mi Home pairing/sync mode and return to normal multi-zone beacon rotation. */
void miot_multi_occ_stop_pairing(void);

/** Returns currently pairing/syncing zone index, or -1 if none. */
int  miot_multi_occ_pairing_zone(void);

/** Returns true if active GATT window is bound sync mode (false = fresh pairing). */
bool miot_multi_occ_is_sync_mode(void);

/** Notify engine that a zone's occupancy changed (triggers immediate burst broadcast). */
void miot_multi_occ_notify_state(int zone_idx, uint8_t occupied);

/** Notify engine that a zone's illuminance changed (triggers broadcast on significant delta). */
void miot_multi_occ_notify_lux(int zone_idx, float lux);

#ifdef __cplusplus
}
#endif
