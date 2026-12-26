#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Start wildcard UDP:53 DNS responder (resolves all A queries to 192.168.4.1) for Captive Portal. */
void captive_dns_start(void);

/** Stop Captive Portal DNS responder when AP is not active. */
void captive_dns_stop(void);

/** Returns true if Captive Portal AP mode is active. */
bool captive_dns_is_running(void);

#ifdef __cplusplus
}
#endif
