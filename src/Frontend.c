#define _GNU_SOURCE

#include "common.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

extern char **environ;

static int try_connect_backend(int quiet)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, AUTH_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        if (!quiet) {
            perror("connect");
        }
        close(fd);
        return -1;
    }

    return fd;
}

static int start_backend_with_execve(void)
{
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }

    if (pid == 0) {
        char *const argv[] = {"./Backend", NULL};
        execve("./Backend", argv, environ);
        perror("execve ./Backend");
        _exit(127);
    }

    return 0;
}

static int connect_backend(void)
{
    int fd = try_connect_backend(1);
    if (fd >= 0) {
        return fd;
    }

    if (errno != ENOENT && errno != ECONNREFUSED) {
        return try_connect_backend(0);
    }

    printf("Backend is not running; starting it with fork() and execve().\n");
    if (start_backend_with_execve() != 0) {
        return -1;
    }

    for (int i = 0; i < 20; i++) {
        usleep(100000);
        fd = try_connect_backend(1);
        if (fd >= 0) {
            return fd;
        }
    }

    fprintf(stderr, "Backend did not become ready\n");
    return -1;
}

static int read_password(char *buffer, size_t size)
{
    struct termios old_term;
    struct termios new_term;

    if (tcgetattr(STDIN_FILENO, &old_term) != 0) {
        perror("tcgetattr");
        return -1;
    }

    new_term = old_term;
    new_term.c_lflag &= (tcflag_t)~ECHO;

    printf("Password: ");
    fflush(stdout);

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &new_term) != 0) {
        perror("tcsetattr");
        return -1;
    }

    if (fgets(buffer, (int)size, stdin) == NULL) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
        return -1;
    }

    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
    printf("\n");

    buffer[strcspn(buffer, "\n")] = '\0';
    return 0;
}

int main(void)
{
    char username[AUTH_MAX_USER];
    char shm_name[AUTH_SHM_NAME];
    char *password = MAP_FAILED;
    int shm_fd = -1;
    int sock = -1;
    int rc = EXIT_FAILURE;

    printf("Username: ");
    fflush(stdout);
    if (fgets(username, sizeof(username), stdin) == NULL) {
        fprintf(stderr, "Failed to read username\n");
        goto cleanup;
    }
    username[strcspn(username, "\n")] = '\0';

    if (username[0] == '\0') {
        fprintf(stderr, "Username cannot be empty\n");
        goto cleanup;
    }

    snprintf(shm_name, sizeof(shm_name), "/privsep_auth_%ld", (long)getpid());

    shm_fd = shm_open(shm_name, O_CREAT | O_EXCL | O_RDWR, S_IRUSR | S_IWUSR);
    if (shm_fd < 0) {
        perror("shm_open");
        goto cleanup;
    }

    if (ftruncate(shm_fd, AUTH_PASSWORD_MAX) != 0) {
        perror("ftruncate");
        goto cleanup;
    }

    password = mmap(NULL, AUTH_PASSWORD_MAX, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (password == MAP_FAILED) {
        perror("mmap");
        goto cleanup;
    }

    if (read_password(password, AUTH_PASSWORD_MAX) != 0) {
        fprintf(stderr, "Failed to read password\n");
        goto cleanup;
    }

    struct auth_request req;
    memset(&req, 0, sizeof(req));
    req.magic = AUTH_MAGIC;
    req.op = AUTH_OP_VALIDATE;
    req.password_len = (uint32_t)strnlen(password, AUTH_PASSWORD_MAX);
    strncpy(req.username, username, sizeof(req.username) - 1);
    strncpy(req.shm_name, shm_name, sizeof(req.shm_name) - 1);

    sock = connect_backend();
    if (sock < 0) {
        goto cleanup;
    }

    if (write(sock, &req, sizeof(req)) != (ssize_t)sizeof(req)) {
        perror("write");
        goto cleanup;
    }

    struct auth_response resp;
    memset(&resp, 0, sizeof(resp));
    if (read(sock, &resp, sizeof(resp)) != (ssize_t)sizeof(resp)) {
        perror("read");
        goto cleanup;
    }

    if (resp.magic != AUTH_MAGIC) {
        fprintf(stderr, "Backend returned an invalid response\n");
        goto cleanup;
    }

    printf("%s\n", resp.message);
    rc = resp.ok ? EXIT_SUCCESS : EXIT_FAILURE;

cleanup:
    if (password != MAP_FAILED) {
        secure_bzero(password, AUTH_PASSWORD_MAX);
        munmap(password, AUTH_PASSWORD_MAX);
    }
    if (shm_fd >= 0) {
        close(shm_fd);
        shm_unlink(shm_name);
    }
    if (sock >= 0) {
        close(sock);
    }
    secure_bzero(username, sizeof(username));
    secure_bzero(shm_name, sizeof(shm_name));
    return rc;
}
