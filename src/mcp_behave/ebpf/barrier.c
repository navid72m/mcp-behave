// SPDX-License-Identifier: MIT
/* Two-stage pre-exec synchronization barrier for mcp-behave experimental eBPF (Design A).
 *
 * Usage: mcp-behave-ebpf-barrier <pid_fifo> <go_fifo> <ack_fifo> -- <cmd...>
 * 1. Publishes its PID to <pid_fifo>.
 * 2. Waits on <go_fifo> for the per-session enrollment path (/mcpb_enroll_<nonce>).
 * 3. Issues openat(AT_FDCWD, enroll_path, O_RDONLY | O_CLOEXEC) to trigger
 *    authenticated one-shot kernel enrollment.
 * 4. Waits on <ack_fifo> for '1', then confirms consumption on <pid_fifo>
 *    before execvp(cmd[0], cmd).
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int read_open_fifo_bounded(int fd, const char *fifo_path, char *buf, size_t max_len, int timeout_ms) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        close(fd);
        return -1;
    }
    long long deadline = now.tv_sec * 1000LL + now.tv_nsec / 1000000 + timeout_ms;
    size_t total = 0;
    while (total + 1 < max_len) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            close(fd);
            return -1;
        }
        long long remaining = deadline - (now.tv_sec * 1000LL + now.tv_nsec / 1000000);
        int pr = remaining > 0 ? poll(&p, 1, (int)remaining) : 0;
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

static int read_fifo_bounded(const char *fifo_path, char *buf, size_t max_len, int timeout_ms) {
    int fd = open(fifo_path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        fprintf(stderr, "[ebpf-barrier] open(%s) failed: %s\n", fifo_path, strerror(errno));
        return -1;
    }
    return read_open_fifo_bounded(fd, fifo_path, buf, max_len, timeout_ms);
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
    int pfd = open(pid_fifo, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (pfd < 0) {
        fprintf(stderr, "[ebpf-barrier] open(%s) failed: %s\n", pid_fifo, strerror(errno));
        return 1;
    }
    char pid_buf[32];
    int len = snprintf(pid_buf, sizeof(pid_buf), "%ld\n", (long)getpid());
    if (len <= 0 || write(pfd, pid_buf, (size_t)len) != len) {
        close(pfd);
        return 1;
    }

    /* Keep the same writer through receipt delivery. In particular, do not
     * expose an EOF between the PID frame and the later release frame. */

    /* 2. Wait for enrollment path on go_fifo */
    char enroll_path[64];
    int n = read_fifo_bounded(go_fifo, enroll_path, sizeof(enroll_path), 10000);
    if (n <= 0 || strncmp(enroll_path, "/mcpb_enroll_", 13) != 0) {
        fprintf(stderr, "[ebpf-barrier] invalid or missing enrollment token\n");
        return 1;
    }

    /* Open ack_fifo BEFORE enrollment openat so Python sees a live reader via O_NONBLOCK */
    int ack_fd = open(ack_fifo, O_RDONLY | O_NONBLOCK);
    if (ack_fd < 0) {
        fprintf(stderr, "[ebpf-barrier] open(%s) failed: %s\n", ack_fifo, strerror(errno));
        return 1;
    }

    /* 3. Trigger kernel one-shot enrollment via openat (VFS lookup; closed if fd >= 0) */
    int efd = openat(AT_FDCWD, enroll_path, O_RDONLY | O_CLOEXEC);
    if (efd >= 0) {
        close(efd);
    }

    /* 4. Wait for Python enrollment acknowledgment on ack_fifo */
    char ack_buf[16];
    int an = read_open_fifo_bounded(ack_fd, ack_fifo, ack_buf, sizeof(ack_buf), 10000);
    if (an != 1 || strcmp(ack_buf, "1") != 0) {
        fprintf(stderr, "[ebpf-barrier] aborted before target exec (no enrollment ack)\n");
        return 1;
    }

    len = snprintf(pid_buf, sizeof(pid_buf), "released %ld\n", (long)getpid());
    if (len <= 0 || write(pfd, pid_buf, (size_t)len) != len) {
        close(pfd);
        return 1;
    }
    close(pfd);
    execvp(cmd[0], cmd);
    fprintf(stderr, "[ebpf-barrier] execvp(%s) failed: %s\n", cmd[0], strerror(errno));
    return 127;
}
