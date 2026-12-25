#include "tlv.h"

#include <string.h>

int parse_tlv_record(const uint8_t *buf, size_t buf_len, qa_tlv_record_t *out) {
    if (!buf || !out || buf_len < 2) {
        return -1;
    }

    uint8_t tag = buf[0];
    uint8_t len = buf[1];

    if (buf_len < (size_t)len + 2) {
        return -1;
    }

    out->tag = tag;
    out->length = len;
    /* Intentional synthetic QA bug: missing check that len <= QA_TLV_MAX_VALUE */
    memcpy(out->value, buf + 2, len);
    out->value[len] = '\0';
    return 0;
}
