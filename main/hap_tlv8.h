#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* HAP TLV8 tags (HAP Spec Table 4-6) */
#define HAP_TLV_METHOD          0x00
#define HAP_TLV_IDENTIFIER      0x01
#define HAP_TLV_SALT            0x02
#define HAP_TLV_PUBLIC_KEY      0x03
#define HAP_TLV_PROOF           0x04
#define HAP_TLV_ENCRYPTED_DATA  0x05
#define HAP_TLV_STATE           0x06
#define HAP_TLV_ERROR           0x07
#define HAP_TLV_RETRY_DELAY     0x08
#define HAP_TLV_CERTIFICATE     0x09
#define HAP_TLV_SIGNATURE       0x0A
#define HAP_TLV_PERMISSIONS     0x0B
#define HAP_TLV_FRAGMENT_DATA   0x0C
#define HAP_TLV_FRAGMENT_LAST   0x0D

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
} hap_tlv_writer_t;

void hap_tlv_writer_init(hap_tlv_writer_t *w, uint8_t *buf, size_t cap);
int  hap_tlv_write(hap_tlv_writer_t *w, uint8_t tag, const uint8_t *val, size_t len);
int  hap_tlv_write_u8(hap_tlv_writer_t *w, uint8_t tag, uint8_t val);

/** Find and reassemble fragmented TLV8 value for `tag` into `out`.
 *  Returns value length on success, or -1 if not found / buffer too small. */
int  hap_tlv_find(const uint8_t *tlv, size_t tlv_len, uint8_t tag,
                  uint8_t *out, size_t out_cap);

#ifdef __cplusplus
}
#endif
