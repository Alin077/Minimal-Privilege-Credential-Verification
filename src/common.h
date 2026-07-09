#ifndef PRIVSEP_AUTH_COMMON_H
#define PRIVSEP_AUTH_COMMON_H

#include <stdint.h>
#include <string.h>

#define AUTH_SOCKET_PATH "/tmp/privsep_auth.sock"
#define AUTH_MAGIC 0x41555448u
#define AUTH_OP_VALIDATE 1u
#define AUTH_MAX_USER 64
#define AUTH_SHM_NAME 128
#define AUTH_PASSWORD_MAX 256

struct auth_request {
    uint32_t magic;
    uint32_t op;
    uint32_t password_len;
    char username[AUTH_MAX_USER];
    char shm_name[AUTH_SHM_NAME];
};

struct auth_response {
    uint32_t magic;
    uint32_t ok;
    char message[128];
};

static inline void secure_bzero(void *ptr, unsigned long len)
{
#if defined(__GLIBC__)
    explicit_bzero(ptr, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
#endif
}

#endif
