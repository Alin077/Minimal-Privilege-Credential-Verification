CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -O2 -pthread

all: Sandbox test_binaries/cpu_hog test_binaries/memory_hog test_binaries/sleeper

Sandbox: Sandbox.c
	$(CC) $(CFLAGS) -o Sandbox Sandbox.c

test_binaries/cpu_hog: test_binaries/cpu_hog.c
	$(CC) $(CFLAGS) -o test_binaries/cpu_hog test_binaries/cpu_hog.c

test_binaries/memory_hog: test_binaries/memory_hog.c
	$(CC) $(CFLAGS) -o test_binaries/memory_hog test_binaries/memory_hog.c

test_binaries/sleeper: test_binaries/sleeper.c
	$(CC) $(CFLAGS) -o test_binaries/sleeper test_binaries/sleeper.c

clean:
	rm -f Sandbox test_binaries/cpu_hog test_binaries/memory_hog test_binaries/sleeper
	rm -rf logs

.PHONY: all clean

