#define _GNU_SOURCE

#include "common.h"

#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SO_PEERCRED
#error "This program requires Linux SO_PEERCRED support."
#endif

#define AUTH_DB_PATH "./auth.db"

static void print_identity(const char *label)
{
    FILE *status = fopen("/proc/self/status", "r");
    char line[256];

    printf("[%s] ruid=%ld euid=%ld\n", label, (long)getuid(), (long)geteuid());

    if (status == NULL) {
        perror("fopen /proc/self/status");
        return;
    }

    while (fgets(line, sizeof(line), status) != NULL) {
        if (strncmp(line, "Uid:", 4) == 0) {
            printf("[%s] /proc/self/status %s", label, line);
            break;
        }
    }

    fclose(status);
}

static int constant_time_equal(const char *a, const char *b)
{
    size_t alen = strlen(a);
    size_t blen = strlen(b);
    size_t max = alen > blen ? alen : blen;
    unsigned char diff = (unsigned char)(alen ^ blen);

    for (size_t i = 0; i < max; i++) {
        unsigned char ac = i < alen ? (unsigned char)a[i] : 0;
        unsigned char bc = i < blen ? (unsigned char)b[i] : 0;
        diff |= (unsigned char)(ac ^ bc);
    }

    return diff == 0;
}

static int validate_password(const char *username, const char *password)
{
    FILE *db = fopen(AUTH_DB_PATH, "r");
    char line[512];
    int ok = 0;

    if (db == NULL) {
        perror("fopen auth.db");
        return 0;
    }

    while (fgets(line, sizeof(line), db) != NULL) {
        char *colon = strchr(line, ':');
        char *stored_user = line;
        char *stored_password;

        if (colon == NULL || line[0] == '#') {
            continue;
        }

        *colon = '\0';
        stored_password = colon + 1;
        stored_password[strcspn(stored_password, "\r\n")] = '\0';

        if (constant_time_equal(username, stored_user) &&
            constant_time_equal(password, stored_password)) {
            ok = 1;
            break;
        }
    }

    fclose(db);
    return ok;
}

static int drop_privileges_permanently(uid_t target_uid)
{
    gid_t target_gid = getgid();

    if (setresgid(target_gid, target_gid, target_gid) != 0) {
        perror("setresgid");
        return -1;
    }

    if (setresuid(target_uid, target_uid, target_uid) != 0) {
        perror("setresuid");
        return -1;
    }

    if (geteuid() != target_uid) {
        fprintf(stderr, "Privilege drop check failed: euid=%ld expected=%ld\n",
                (long)geteuid(), (long)target_uid);
        return -1;
    }

    if (setuid(0) == 0) {
        fprintf(stderr, "Privilege drop was reversible; refusing to continue\n");
        return -1;
    }

    return 0;
}

static int create_server_socket(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    unlink(AUTH_SOCKET_PATH);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, AUTH_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    if (chmod(AUTH_SOCKET_PATH, S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP) != 0) {
        perror("chmod socket");
        close(fd);
        return -1;
    }

    if (listen(fd, 8) != 0) {
        perror("listen");
        close(fd);
        return -1;
    }

    return fd;
}

static int get_peer_uid(int client_fd, uid_t *uid_out)
{
    struct ucred cred;
    socklen_t len = sizeof(cred);

    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        perror("getsockopt SO_PEERCRED");
        return -1;
    }

    *uid_out = cred.uid;
    printf("[backend] accepted pid=%ld uid=%ld gid=%ld\n",
           (long)cred.pid, (long)cred.uid, (long)cred.gid);
    return 0;
}

static int request_is_valid(const struct auth_request *req)
{
    if (req->magic != AUTH_MAGIC || req->op != AUTH_OP_VALIDATE) {
        return 0;
    }

    if (req->password_len == 0 || req->password_len >= AUTH_PASSWORD_MAX) {
        return 0;
    }

    if (req->username[AUTH_MAX_USER - 1] != '\0' ||
        req->shm_name[AUTH_SHM_NAME - 1] != '\0') {
        return 0;
    }

    if (strncmp(req->shm_name, "/privsep_auth_", 14) != 0) {
        return 0;
    }

    return 1;
}

static void handle_client(int client_fd)
{
    struct auth_request req;
    struct auth_response resp;
    uid_t peer_uid = (uid_t)-1;
    int shm_fd = -1;
    char *password = MAP_FAILED;

    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    resp.magic = AUTH_MAGIC;

    if (get_peer_uid(client_fd, &peer_uid) != 0) {
        snprintf(resp.message, sizeof(resp.message), "Authentication rejected: peer credentials unavailable");
        goto send_response;
    }

    if (read(client_fd, &req, sizeof(req)) != (ssize_t)sizeof(req)) {
        snprintf(resp.message, sizeof(resp.message), "Authentication rejected: malformed request");
        goto send_response;
    }

    if (!request_is_valid(&req)) {
        snprintf(resp.message, sizeof(resp.message), "Authentication rejected: request is not a validation request");
        goto send_response;
    }

    shm_fd = shm_open(req.shm_name, O_RDWR, 0);
    if (shm_fd < 0) {
        snprintf(resp.message, sizeof(resp.message), "Authentication rejected: shared password buffer unavailable");
        goto send_response;
    }

    password = mmap(NULL, AUTH_PASSWORD_MAX, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (password == MAP_FAILED) {
        snprintf(resp.message, sizeof(resp.message), "Authentication rejected: shared memory map failed");
        goto send_response;
    }

    password[AUTH_PASSWORD_MAX - 1] = '\0';
    resp.ok = validate_password(req.username, password) ? 1u : 0u;

    secure_bzero(password, AUTH_PASSWORD_MAX);

    if (drop_privileges_permanently(peer_uid) != 0) {
        resp.ok = 0;
        snprintf(resp.message, sizeof(resp.message), "Authentication rejected: privilege drop failed");
        goto send_response;
    }

    print_identity("after-drop");

    snprintf(resp.message, sizeof(resp.message), "%s", resp.ok ? "Authentication successful" : "Authentication failed");

send_response:
    if (password != MAP_FAILED) {
        munmap(password, AUTH_PASSWORD_MAX);
    }
    if (shm_fd >= 0) {
        close(shm_fd);
    }
    write(client_fd, &resp, sizeof(resp));
    close(client_fd);
    secure_bzero(&req, sizeof(req));
}

int main(void)
{
    int server_fd;

    print_identity("startup");

    server_fd = create_server_socket();
    if (server_fd < 0) {
        return EXIT_FAILURE;
    }

    printf("[backend] listening on %s\n", AUTH_SOCKET_PATH);
    printf("[backend] demo accepts one client, validates, drops privileges, then exits\n");

    int client_fd = accept4(server_fd, NULL, NULL, SOCK_CLOEXEC);
    if (client_fd < 0) {
        perror("accept4");
        close(server_fd);
        unlink(AUTH_SOCKET_PATH);
        return EXIT_FAILURE;
    }

    handle_client(client_fd);

    close(server_fd);
    unlink(AUTH_SOCKET_PATH);
    return EXIT_SUCCESS;
}
