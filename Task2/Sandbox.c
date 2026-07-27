#define _GNU_SOURCE

#include <stdatomic.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define DEFAULT_TIME_LIMIT 5
#define DEFAULT_MEMORY_LIMIT_MB 64
#define CHECK_INTERVAL_MS 200

struct sandbox_state {
    pid_t child_pid;
    int time_limit_seconds;
    long memory_limit_kb;
    time_t start_time;
    FILE *log_file;
    pthread_mutex_t log_lock;
    atomic_int child_finished;
    atomic_int termination_requested;
};

static void log_event(struct sandbox_state *state, const char *fmt, ...)
{
    va_list args;
    time_t now = time(NULL);

    pthread_mutex_lock(&state->log_lock);
    fprintf(stdout, "[%ld] ", (long)now);
    fprintf(state->log_file, "[%ld] ", (long)now);

    va_start(args, fmt);
    vfprintf(stdout, fmt, args);
    va_end(args);

    va_start(args, fmt);
    vfprintf(state->log_file, fmt, args);
    va_end(args);

    fprintf(stdout, "\n");
    fprintf(state->log_file, "\n");
    fflush(stdout);
    fflush(state->log_file);
    pthread_mutex_unlock(&state->log_lock);
}

static void sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int child_is_alive(pid_t pid)
{
    if (kill(pid, 0) == 0) {
        return 1;
    }
    return errno != ESRCH;
}

static void request_termination(struct sandbox_state *state, const char *reason)
{
    int expected = 0;

    if (!atomic_compare_exchange_strong(&state->termination_requested, &expected, 1)) {
        return;
    }

    log_event(state, "policy violation: %s", reason);
    log_event(state, "sending SIGTERM to child pid=%ld", (long)state->child_pid);
    kill(state->child_pid, SIGTERM);

    for (int i = 0; i < 10; i++) {
        if (!child_is_alive(state->child_pid)) {
            return;
        }
        sleep_ms(100);
    }

    if (child_is_alive(state->child_pid)) {
        log_event(state, "child ignored SIGTERM; sending SIGKILL");
        kill(state->child_pid, SIGKILL);
    }
}

static long read_proc_value_kb(pid_t pid, const char *key)
{
    char path[128];
    char line[256];
    FILE *fp;

    snprintf(path, sizeof(path), "/proc/%ld/status", (long)pid);
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char label[64];
        long value;
        char unit[32];

        if (sscanf(line, "%63s %ld %31s", label, &value, unit) == 3 &&
            strcmp(label, key) == 0) {
            fclose(fp);
            return value;
        }
    }

    fclose(fp);
    return -1;
}

static int read_proc_cpu_ticks(pid_t pid, unsigned long long *utime, unsigned long long *stime)
{
    char path[128];
    char line[1024];
    char *after_comm;
    char *token;
    int field = 3;
    FILE *fp;

    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    after_comm = strrchr(line, ')');
    if (after_comm == NULL || after_comm[1] != ' ') {
        return -1;
    }

    token = strtok(after_comm + 2, " ");
    while (token != NULL) {
        if (field == 14) {
            *utime = strtoull(token, NULL, 10);
        } else if (field == 15) {
            *stime = strtoull(token, NULL, 10);
            return 0;
        }

        token = strtok(NULL, " ");
        field++;
    }

    return -1;
}

static void *time_monitor_thread(void *arg)
{
    struct sandbox_state *state = arg;

    while (!atomic_load(&state->child_finished)) {
        time_t elapsed = time(NULL) - state->start_time;

        if (elapsed > state->time_limit_seconds) {
            request_termination(state, "execution time limit exceeded");
            return NULL;
        }

        sleep_ms(CHECK_INTERVAL_MS);
    }

    return NULL;
}

static void *memory_monitor_thread(void *arg)
{
    struct sandbox_state *state = arg;

    while (!atomic_load(&state->child_finished)) {
        long vmrss = read_proc_value_kb(state->child_pid, "VmRSS:");

        if (vmrss > 0) {
            log_event(state, "memory monitor: VmRSS=%ld KB", vmrss);
        }

        if (vmrss > state->memory_limit_kb) {
            request_termination(state, "memory limit exceeded");
            return NULL;
        }

        sleep_ms(500);
    }

    return NULL;
}

static void *cpu_monitor_thread(void *arg)
{
    struct sandbox_state *state = arg;
    long ticks_per_second = sysconf(_SC_CLK_TCK);

    while (!atomic_load(&state->child_finished)) {
        unsigned long long utime_ticks = 0;
        unsigned long long stime_ticks = 0;

        if (ticks_per_second > 0 &&
            read_proc_cpu_ticks(state->child_pid, &utime_ticks, &stime_ticks) == 0) {
            double user_seconds = (double)utime_ticks / (double)ticks_per_second;
            double system_seconds = (double)stime_ticks / (double)ticks_per_second;

            log_event(state, "cpu monitor: child user_cpu=%.2fs system_cpu=%.2fs",
                      user_seconds, system_seconds);
        }

        sleep_ms(700);
    }

    return NULL;
}

static void usage(const char *program)
{
    fprintf(stderr,
            "Usage: %s [--time seconds] [--mem megabytes] /path/to/untrusted [args...]\n",
            program);
}

static FILE *open_log_file(void)
{
    char path[256];
    time_t now = time(NULL);

    if (mkdir("logs", 0700) != 0 && errno != EEXIST) {
        perror("mkdir logs");
        return NULL;
    }

    snprintf(path, sizeof(path), "logs/sandbox_%ld.log", (long)now);
    return fopen(path, "w");
}

int main(int argc, char *argv[])
{
    struct sandbox_state state;
    pthread_t time_thread;
    pthread_t memory_thread;
    pthread_t cpu_thread;
    int target_index = 1;
    int child_status = 0;

    memset(&state, 0, sizeof(state));
    state.time_limit_seconds = DEFAULT_TIME_LIMIT;
    state.memory_limit_kb = DEFAULT_MEMORY_LIMIT_MB * 1024L;
    pthread_mutex_init(&state.log_lock, NULL);
    atomic_init(&state.child_finished, 0);
    atomic_init(&state.termination_requested, 0);

    while (target_index < argc) {
        if (strcmp(argv[target_index], "--time") == 0 && target_index + 1 < argc) {
            state.time_limit_seconds = atoi(argv[target_index + 1]);
            target_index += 2;
        } else if (strcmp(argv[target_index], "--mem") == 0 && target_index + 1 < argc) {
            state.memory_limit_kb = atol(argv[target_index + 1]) * 1024L;
            target_index += 2;
        } else {
            break;
        }
    }

    if (target_index >= argc) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    state.log_file = open_log_file();
    if (state.log_file == NULL) {
        return EXIT_FAILURE;
    }

    state.start_time = time(NULL);
    state.child_pid = fork();

    if (state.child_pid < 0) {
        perror("fork");
        fclose(state.log_file);
        return EXIT_FAILURE;
    }

    if (state.child_pid == 0) {
        execve(argv[target_index], &argv[target_index], environ);
        perror("execve");
        _exit(127);
    }

    log_event(&state, "sandbox started child pid=%ld program=%s",
              (long)state.child_pid, argv[target_index]);
    log_event(&state, "policy: time_limit=%d seconds memory_limit=%ld KB",
              state.time_limit_seconds, state.memory_limit_kb);

    pthread_create(&time_thread, NULL, time_monitor_thread, &state);
    pthread_create(&memory_thread, NULL, memory_monitor_thread, &state);
    pthread_create(&cpu_thread, NULL, cpu_monitor_thread, &state);

    if (waitpid(state.child_pid, &child_status, 0) < 0) {
        perror("waitpid");
    }

    atomic_store(&state.child_finished, 1);

    pthread_join(time_thread, NULL);
    pthread_join(memory_thread, NULL);
    pthread_join(cpu_thread, NULL);

    if (WIFEXITED(child_status)) {
        log_event(&state, "child exited normally with status=%d", WEXITSTATUS(child_status));
    } else if (WIFSIGNALED(child_status)) {
        log_event(&state, "child terminated by signal=%d", WTERMSIG(child_status));
    } else {
        log_event(&state, "child ended with unknown wait status=%d", child_status);
    }

    if (atomic_load(&state.termination_requested)) {
        log_event(&state, "sandbox result: policy enforced by parent process");
    } else {
        log_event(&state, "sandbox result: program ended without policy violation");
    }

    fclose(state.log_file);
    pthread_mutex_destroy(&state.log_lock);
    return EXIT_SUCCESS;
}
