# Privilege-Separated Password Validation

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
