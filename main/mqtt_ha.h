#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void mqtt_ha_init(void);
bool mqtt_ha_is_connected(void);

/** Publish HA MQTT Discovery configs + current states for an FP2 and all its zones. */
void mqtt_ha_publish_fp2_discovery(int fp2_idx);

/** Publish single zone occupancy ("ON"/"OFF"). */
void mqtt_ha_publish_zone_state(int zone_idx, uint8_t occupied);

/** Publish FP2 illuminance (lux). */
void mqtt_ha_publish_fp2_lux(int fp2_idx, float lux);

#ifdef __cplusplus
}
#endif
