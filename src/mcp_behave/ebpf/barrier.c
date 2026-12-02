// SPDX-License-Identifier: MIT
/* Minimal pre-exec synchronization barrier for mcp-behave experimental eBPF audit.
 *
 * Usage: mcp-behave-ebpf-barrier <pid_fifo> <go_fifo> -- <cmd...>
 * Writes its own PID to <pid_fifo>, waits (via poll, zero sleep) for <go_fifo>
 * readiness byte, and execs <cmd...> with the exact same PID.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int sep = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            sep = i;
            break;
        }
    }
    if (sep != 3 || sep + 1 >= argc) {
        fprintf(stderr, "Usage: %s <pid_fifo> <go_fifo> -- <cmd...>\n", argv[0]);
        return 2;
    }

    const char *pid_fifo = argv[1];
    const char *go_fifo = argv[2];
    char **cmd = &argv[sep + 1];

    /* 1. Publish PID via FIFO (blocks briefly until parent opens read end) */
    int pfd = open(pid_fifo, O_WRONLY);
    if (pfd < 0) {
        fprintf(stderr, "[ebpf-barrier] open(%s) failed: %s\n", pid_fifo, strerror(errno));
        return 1;
    }
    char pid_buf[32];
    int len = snprintf(pid_buf, sizeof(pid_buf), "%ld\n", (long)getpid());
    if (len > 0) {
        ssize_t w = write(pfd, pid_buf, (size_t)len);
        (void)w;
    }
    close(pfd);

    /* 2. Wait for parent readiness byte on go_fifo (10s timeout) */
    int gfd = open(go_fifo, O_RDONLY | O_NONBLOCK);
    if (gfd < 0) {
        fprintf(stderr, "[ebpf-barrier] open(%s) failed: %s\n", go_fifo, strerror(errno));
        return 1;
    }
    struct pollfd p = { .fd = gfd, .events = POLLIN };
    int pr = poll(&p, 1, 10000);
    if (pr <= 0) {
        fprintf(stderr, "[ebpf-barrier] timed out waiting for collector readiness\n");
        close(gfd);
        return 1;
    }
    char go_byte = 0;
    ssize_t r = read(gfd, &go_byte, 1);
    close(gfd);
    if (r <= 0 || go_byte != '1') {
        fprintf(stderr, "[ebpf-barrier] aborted before target exec\n");
        return 1;
    }

    execvp(cmd[0], cmd);
    fprintf(stderr, "[ebpf-barrier] execvp(%s) failed: %s\n", cmd[0], strerror(errno));
    return 127;
}
