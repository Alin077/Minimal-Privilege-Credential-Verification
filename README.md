# Minimal Privilege Credential Verification and Sandbox Coursework

This repository contains the practical implementation for Task 1 and Task 2.

- Task 1: Privilege separation in password validation.
- Task 2: User-space malware analysis sandbox.

## Task 1: Privilege-Separated Password Validation

This folder contains the coding part for Task 1. It uses two independent C executables:

- `Frontend.c` collects username/password input.
- `Backend.c` performs validation in a separate process over a UNIX domain socket.

The implementation demonstrates:

- Process isolation with two separate executables.
- Optional backend startup from the frontend using `fork()` and `execve()`.
- Local IPC using `AF_UNIX` sockets.
- Linux peer credential checking using `SO_PEERCRED`.
- Shared memory using `shm_open`, `ftruncate`, and `mmap`.
- Runtime UID checks using `geteuid()` and `/proc/self/status`.
- An actual `setresuid()` call to permanently drop privileges.
- Request rejection when the message is not a password-validation request.
- Explicit password clearing using `explicit_bzero()` where available.

## Build on Linux, WSL, or a Linux VM

```sh
make
```

## Run

Terminal 1:

```sh
./Backend
```

Terminal 2:

```sh
./Frontend
```

Demo credentials:

```text
Username: student
Password: Password123!
```

The backend intentionally accepts one client, validates the request, calls `setresuid()`, verifies the new effective UID, prints `/proc/self/status`, and exits. This makes the privilege transition easy to observe for coursework evidence.

You can also run only `./Frontend`; if the backend socket is missing, the frontend will start `./Backend` using `fork()` and `execve()`.

## Optional root/setuid-style test

For a stronger privilege-dropping demonstration on a Linux VM:

```sh
sudo chown root:root Backend
sudo chmod u+s Backend
./Backend
```

Then run `./Frontend` as a normal user from another terminal. After validation, the backend should print that its effective UID has changed away from root. Do this only in a disposable coursework VM/WSL environment.

## Notes

The `auth.db` file is a tiny demo credential store so the program can be tested. A production system should use a proper password hashing scheme such as yescrypt, bcrypt, scrypt, or Argon2 through a trusted system library.

## Task 2: User-Space Malware Analysis Sandbox

Task 2 is located in:

```text
Task2/
```

It contains:

- `Task2/Sandbox.c`
- `Task2/test_binaries/cpu_hog.c`
- `Task2/test_binaries/memory_hog.c`
- `Task2/test_binaries/sleeper.c`
- `Task2/Makefile`
- `Task2/README.md`

Build and test Task 2 on Linux, Kali, Ubuntu, or WSL:

```sh
cd Task2
make
./Sandbox --time 3 --mem 50 ./test_binaries/sleeper
./Sandbox --time 5 --mem 50 ./test_binaries/cpu_hog
./Sandbox --time 10 --mem 30 ./test_binaries/memory_hog
```

The sandbox demonstrates `fork()`, `execve()`, parent-side monitoring, `/proc` resource observation, `pthread` concurrent monitors, C11 atomic shared state, and signal-based termination using `SIGTERM` and `SIGKILL`.
