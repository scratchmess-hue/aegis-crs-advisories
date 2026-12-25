#include "tlv.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    qa_tlv_record_t rec;

    /* Valid short record */
    const uint8_t ok_msg[] = {0x01, 0x05, 'h', 'e', 'l', 'l', 'o'};
    assert(parse_tlv_record(ok_msg, sizeof(ok_msg), &rec) == 0);
    assert(rec.tag == 0x01);
    assert(rec.length == 5);
    assert(strcmp(rec.value, "hello") == 0);

    /* Truncated record must fail cleanly */
    const uint8_t short_msg[] = {0x02, 0x04, 'a', 'b'};
    assert(parse_tlv_record(short_msg, sizeof(short_msg), &rec) == -1);

    /* Null/empty checks */
    assert(parse_tlv_record(NULL, 4, &rec) == -1);
    assert(parse_tlv_record(ok_msg, 1, &rec) == -1);

    printf("qa_tlv_parser unit tests passed.\n");
    return 0;
}
