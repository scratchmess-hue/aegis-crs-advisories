#ifndef QA_TLV_H
#define QA_TLV_H

#include <stddef.h>
#include <stdint.h>

#define QA_TLV_MAX_VALUE 16

typedef struct {
    uint8_t tag;
    uint8_t length;
    char value[QA_TLV_MAX_VALUE + 1];
} qa_tlv_record_t;

/*
 * Parse a single Type-Length-Value record:
 *   byte 0: tag
 *   byte 1: length
 *   bytes 2..2+length-1: payload copied into out->value (null-terminated)
 * Returns 0 on success, -1 on malformed input.
 */
int parse_tlv_record(const uint8_t *buf, size_t buf_len, qa_tlv_record_t *out);

#endif
