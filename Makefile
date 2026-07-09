CC := gcc
CFLAGS := -D_GNU_SOURCE -std=c11 -Wall -Wextra -Wpedantic -O2

all: Backend Frontend

Backend: src/Backend.c src/common.h
	$(CC) $(CFLAGS) -o Backend src/Backend.c

Frontend: src/Frontend.c src/common.h
	$(CC) $(CFLAGS) -o Frontend src/Frontend.c

clean:
	rm -f Backend Frontend

.PHONY: all clean
