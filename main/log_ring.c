#include "log_ring.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"

#if CONFIG_IDF_TARGET_ESP32C3
#define LOG_RING_SIZE 4096
#else
#define LOG_RING_SIZE 8192
#endif

static char           s_ring[LOG_RING_SIZE];
static size_t         s_head;
static size_t         s_used;
static portMUX_TYPE   s_mux = portMUX_INITIALIZER_UNLOCKED;
static vprintf_like_t s_orig_vprintf;

static void ring_append(const char *data, size_t len)
{
    portENTER_CRITICAL(&s_mux);
    for (size_t i = 0; i < len; i++) {
        char c = data[i];
        /* Strip ANSI color escape sequences would be nice, keep printable + newline */
        s_ring[s_head] = c;
        s_head = (s_head + 1) % LOG_RING_SIZE;
        if (s_used < LOG_RING_SIZE) s_used++;
    }
    portEXIT_CRITICAL(&s_mux);
}

static int ring_vprintf(const char *fmt, va_list args)
{
    va_list copy;
    va_copy(copy, args);
    int ret = s_orig_vprintf ? s_orig_vprintf(fmt, args) : vprintf(fmt, args);

    char tmp[256];
    int n = vsnprintf(tmp, sizeof(tmp), fmt, copy);
    va_end(copy);
    if (n > 0) {
        if (n >= (int)sizeof(tmp)) n = (int)sizeof(tmp) - 1;
        ring_append(tmp, (size_t)n);
    }
    return ret;
}

void log_ring_init(void)
{
    s_head = 0;
    s_used = 0;
    s_orig_vprintf = esp_log_set_vprintf(ring_vprintf);
}

size_t log_ring_read(char *out, size_t cap)
{
    if (!out || cap == 0) return 0;
    portENTER_CRITICAL(&s_mux);
    size_t to_copy = (s_used < cap - 1) ? s_used : (cap - 1);
    size_t start = (s_head + LOG_RING_SIZE - to_copy) % LOG_RING_SIZE;
    for (size_t i = 0; i < to_copy; i++) {
        out[i] = s_ring[(start + i) % LOG_RING_SIZE];
    }
    out[to_copy] = '\0';
    portEXIT_CRITICAL(&s_mux);
    return to_copy;
}

void log_ring_clear(void)
{
    portENTER_CRITICAL(&s_mux);
    s_head = 0;
    s_used = 0;
    portEXIT_CRITICAL(&s_mux);
}
