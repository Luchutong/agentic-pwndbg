CC = gcc
CFLAGS = -g -O0 -fno-omit-frame-pointer -fPIE
LDFLAGS = -pie

targets = bin/target_basic bin/target_heap bin/target_interactive bin/target_exec bin/target_ezheap bin/gadget_blob

.PHONY: all clean

all: $(targets)

bin/%: %.c | bin
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

bin/gadget_blob: gadget_blob.S | bin
	$(CC) -nostdlib -static -no-pie -Wl,--build-id=none -o $@ $<

bin:
	mkdir -p $@

clean:
	rm -f $(targets)
