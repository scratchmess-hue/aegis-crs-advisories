#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "tlv.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    qa_tlv_record_t rec;
    memset(&rec, 0, sizeof(rec));
    (void)parse_tlv_record(data, size, &rec);
    return 0;
}
