#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <signal.h>
#include <pthread.h>
#include <string.h>
#include <time.h>
#include <errno.h>

typedef struct {
    pid_t child_pid;
    int child_running;
    int child_exited;
    int timed_out;
    int exit_status;
    pthread_mutex_t lock;
} sandbox_state_t;

sandbox_state_t state;
int time_limit = 5;

void log_message(const char *msg) {
    time_t now = time(NULL);
    char *time_str = ctime(&now);
    if (time_str != NULL) {
        time_str[strcspn(time_str, "\n")] = '\0';
        printf("[%s] %s\n", time_str, msg);
    } else {
        printf("[time unavailable] %s\n", msg);
    }
}

void *timeout_monitor(void *arg) {
    sleep(time_limit);

    pthread_mutex_lock(&state.lock);
    if (state.child_running) {
        state.timed_out = 1;
        log_message("Time limit exceeded. Sending SIGTERM to child.");
        kill(state.child_pid, SIGTERM);
    }
    pthread_mutex_unlock(&state.lock);

    sleep(2);

    pthread_mutex_lock(&state.lock);
    if (state.child_running) {
        log_message("Child ignored SIGTERM. Sending SIGKILL.");
        kill(state.child_pid, SIGKILL);
    }
    pthread_mutex_unlock(&state.lock);

    return NULL;
}

void *wait_monitor(void *arg) {
    int status;
    pid_t result = waitpid(state.child_pid, &status, 0);

    pthread_mutex_lock(&state.lock);
    if (result > 0) {
        state.child_running = 0;
        state.child_exited = 1;
        state.exit_status = status;

        if (WIFEXITED(status)) {
            char buffer[128];
            snprintf(buffer, sizeof(buffer),
                     "Child exited normally with code %d.",
                     WEXITSTATUS(status));
            log_message(buffer);
        } else if (WIFSIGNALED(status)) {
            char buffer[128];
            snprintf(buffer, sizeof(buffer),
                     "Child terminated by signal %d.",
                     WTERMSIG(status));
            log_message(buffer);
        }
    } else {
        log_message("waitpid failed.");
    }
    pthread_mutex_unlock(&state.lock);

    return NULL;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <program_to_run>\n", argv[0]);
        return 1;
    }

    memset(&state, 0, sizeof(state));
    pthread_mutex_init(&state.lock, NULL);

    pid_t pid = fork();

    if (pid < 0) {
        perror("fork failed");
        return 1;
    }

    if (pid == 0) {
        char *child_argv[] = { argv[1], NULL };
        char *child_envp[] = { NULL };

        execve(argv[1], child_argv, child_envp);
        perror("execve failed");
        exit(1);
    }

    state.child_pid = pid;
    state.child_running = 1;

    log_message("Parent created child and started supervision.");

    pthread_t timeout_thread, wait_thread;

    if (pthread_create(&timeout_thread, NULL, timeout_monitor, NULL) != 0) {
        perror("pthread_create timeout_thread");
        return 1;
    }

    if (pthread_create(&wait_thread, NULL, wait_monitor, NULL) != 0) {
        perror("pthread_create wait_thread");
        return 1;
    }

    pthread_join(timeout_thread, NULL);
    pthread_join(wait_thread, NULL);

    pthread_mutex_destroy(&state.lock);

    if (state.timed_out) {
        log_message("Sandbox decision: child exceeded allowed runtime.");
    } else {
        log_message("Sandbox decision: child completed within policy.");
    }

    return 0;
}

