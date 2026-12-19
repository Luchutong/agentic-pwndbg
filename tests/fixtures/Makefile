CC = gcc
CFLAGS = -g -O0 -fno-omit-frame-pointer -fPIE
LDFLAGS = -pie

targets = bin/target_basic bin/target_heap bin/target_interactive bin/target_exec bin/target_ezheap

.PHONY: all clean

all: $(targets)

bin/%: %.c | bin
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

bin:
	mkdir -p $@

clean:
	rm -f $(targets)
