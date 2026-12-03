// SPDX-License-Identifier: MIT
/* Two-stage pre-exec synchronization barrier for mcp-behave experimental eBPF (Design A).
 *
 * Usage: mcp-behave-ebpf-barrier <pid_fifo> <go_fifo> <ack_fifo> -- <cmd...>
 * 1. Publishes its PID to <pid_fifo>.
 * 2. Waits on <go_fifo> for the per-session enrollment path (/mcpb_enroll_<nonce>).
 * 3. Issues openat(AT_FDCWD, enroll_path, O_RDONLY | O_CLOEXEC) to trigger
 *    authenticated one-shot kernel enrollment.
 * 4. Waits on <ack_fifo> for '1' (confirming Python received MCP_EVENT_ENROLLED)
 *    before execvp(cmd[0], cmd).
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int read_fifo_bounded(const char *fifo_path, char *buf, size_t max_len, int timeout_ms) {
    int fd = open(fifo_path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        fprintf(stderr, "[ebpf-barrier] open(%s) failed: %s\n", fifo_path, strerror(errno));
        return -1;
    }
    size_t total = 0;
    while (total + 1 < max_len) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int pr = poll(&p, 1, timeout_ms);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) {
            fprintf(stderr, "[ebpf-barrier] timed out waiting on %s\n", fifo_path);
            close(fd);
            return -1;
        }
        ssize_t r = read(fd, buf + total, max_len - 1 - total);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            close(fd);
            return -1;
        }
        if (r == 0) break;
        total += (size_t)r;
        if (memchr(buf, '\n', total) != NULL) break;
    }
    close(fd);
    buf[total] = '\0';
    while (total > 0 && (buf[total - 1] == '\n' || buf[total - 1] == '\r')) {
        buf[--total] = '\0';
    }
    return (int)total;
}

int main(int argc, char **argv) {
    int sep = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            sep = i;
            break;
        }
    }
    if (sep != 4 || sep + 1 >= argc) {
        fprintf(stderr, "Usage: %s <pid_fifo> <go_fifo> <ack_fifo> -- <cmd...>\n", argv[0]);
        return 2;
    }

    const char *pid_fifo = argv[1];
    const char *go_fifo = argv[2];
    const char *ack_fifo = argv[3];
    char **cmd = &argv[sep + 1];

    /* 1. Publish PID via FIFO */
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

    /* 2. Wait for enrollment path on go_fifo */
    char enroll_path[64];
    int n = read_fifo_bounded(go_fifo, enroll_path, sizeof(enroll_path), 10000);
    if (n <= 0 || strncmp(enroll_path, "/mcpb_enroll_", 13) != 0) {
        fprintf(stderr, "[ebpf-barrier] invalid or missing enrollment token\n");
        return 1;
    }

    /* 3. Trigger kernel one-shot enrollment via openat (VFS lookup; closed if fd >= 0) */
    int efd = openat(AT_FDCWD, enroll_path, O_RDONLY | O_CLOEXEC);
    if (efd >= 0) {
        close(efd);
    }

    /* 4. Wait for Python enrollment acknowledgment on ack_fifo */
    char ack_buf[16];
    int an = read_fifo_bounded(ack_fifo, ack_buf, sizeof(ack_buf), 10000);
    if (an <= 0 || ack_buf[0] != '1') {
        fprintf(stderr, "[ebpf-barrier] aborted before target exec (no enrollment ack)\n");
        return 1;
    }

    execvp(cmd[0], cmd);
    fprintf(stderr, "[ebpf-barrier] execvp(%s) failed: %s\n", cmd[0], strerror(errno));
    return 127;
}
