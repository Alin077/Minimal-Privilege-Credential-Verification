# Task 2: User Space Malware Analysis Sandbox

This folder contains a user-space sandbox controller written in C. It runs an untrusted executable as a separate child process, monitors it externally from the parent process, and enforces termination policies using operating system signals.

## Files

- `Sandbox.c` - sandbox controller.
- `test_binaries/cpu_hog.c` - unsafe test program that consumes CPU indefinitely.
- `test_binaries/memory_hog.c` - unsafe test program that allocates memory repeatedly.
- `test_binaries/sleeper.c` - unsafe test program that runs too long.
- `Makefile` - builds the sandbox and test binaries.
- `logs/` - created at runtime for sandbox evidence.

## Build

Run on Linux, Kali, Ubuntu, or WSL:

```sh
make
```

## Run Tests

Normal time-limit termination:

```sh
./Sandbox --time 3 --mem 50 ./test_binaries/sleeper
```

CPU monitoring:

```sh
./Sandbox --time 5 --mem 50 ./test_binaries/cpu_hog
```

Memory-limit termination:

```sh
./Sandbox --time 10 --mem 30 ./test_binaries/memory_hog
```

Each execution writes a log file into `logs/`. Use those logs and terminal output as evidence for Task 2 testing.

## What The Sandbox Demonstrates

- `fork()` creates a monitored child process.
- `execve()` replaces the child with the untrusted binary.
- The parent remains outside the untrusted program and supervises it.
- Multiple `pthread` monitor threads run concurrently.
- Shared state is protected using C11 atomic variables and a mutex for logging.
- Time and memory usage are observed externally using `/proc`.
- Termination is enforced using `SIGTERM`, followed by `SIGKILL` if needed.

