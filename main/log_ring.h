#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Hook ESP-IDF logging into an 8 KB in-RAM ring buffer (while keeping serial output). */
void log_ring_init(void);

/** Copy recent log text into `out` (null-terminated). Returns bytes written. */
size_t log_ring_read(char *out, size_t cap);

/** Clear ring buffer. */
void log_ring_clear(void);

#ifdef __cplusplus
}
#endif
