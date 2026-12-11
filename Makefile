CC := gcc
CFLAGS := -O2 -Wall -Wextra -pthread

.PHONY: all
all: pulse_bench

pulse_bench: pulse_bench.c
	$(CC) $(CFLAGS) -o $@ $< -lm
