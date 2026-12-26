#include "hap_tlv8.h"
#include <string.h>

void hap_tlv_writer_init(hap_tlv_writer_t *w, uint8_t *buf, size_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
}

int hap_tlv_write(hap_tlv_writer_t *w, uint8_t tag, const uint8_t *val, size_t len)
{
    if (len == 0) {
        if (w->len + 2 > w->cap) return -1;
        w->buf[w->len++] = tag;
        w->buf[w->len++] = 0;
        return 0;
    }
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > 255) chunk = 255;
        if (w->len + 2 + chunk > w->cap) return -1;
        w->buf[w->len++] = tag;
        w->buf[w->len++] = (uint8_t)chunk;
        memcpy(w->buf + w->len, val + off, chunk);
        w->len += chunk;
        off += chunk;
    }
    return 0;
}

int hap_tlv_write_u8(hap_tlv_writer_t *w, uint8_t tag, uint8_t val)
{
    return hap_tlv_write(w, tag, &val, 1);
}

int hap_tlv_find(const uint8_t *tlv, size_t tlv_len, uint8_t tag,
                 uint8_t *out, size_t out_cap)
{
    size_t pos = 0;
    size_t out_len = 0;
    int found = 0;

    while (pos + 2 <= tlv_len) {
        uint8_t t = tlv[pos];
        uint8_t l = tlv[pos + 1];
        pos += 2;
        if (pos + l > tlv_len) return -1;
        if (t == tag) {
            if (out_len + l > out_cap) return -1;
            if (out && l > 0) memcpy(out + out_len, tlv + pos, l);
            out_len += l;
            found = 1;
        }
        pos += l;
    }
    return found ? (int)out_len : -1;
}
