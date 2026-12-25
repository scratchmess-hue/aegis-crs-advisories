CC ?= clang-21
CFLAGS ?= -Wall -Wextra -O1 -g

.PHONY: test clean

test: test_tlv
	@if [ -x /system/bin/linker64 ]; then /system/bin/linker64 $(CURDIR)/test_tlv; else ./test_tlv; fi

test_tlv: tlv.c test_tlv.c tlv.h
	$(CC) $(CFLAGS) -I. tlv.c test_tlv.c -o test_tlv

clean:
	rm -f test_tlv
