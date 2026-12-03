// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Minimal real libbpf userspace collector for mcp-behave experimental eBPF backend.
 *
 * Loads mcp_behave.bpf.o, attaches tracepoints, registers target PID(s),
 * consumes the kernel ring buffer, and emits JSONL events + loss accounting.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/capability.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void drop_privileges_post_attach(void) {
    /* Prevent non-root ptrace / proc mem inspection */
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    /* Prevent privilege re-acquisition across any subsequent execve */
    (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    /* Drop effective & permitted capabilities now that BPF fds are open and attached */
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2] = {{0}};
    (void)syscall(SYS_capset, &hdr, data);
}

static inline unsigned long long mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

#include "bpf/mcp_behave.h"

#define MAX_LINKS 16
#define MAX_INIT_PIDS 256

static volatile sig_atomic_t g_exiting = 0;
static int g_sig_efd = -1;
static FILE *g_out = NULL;
static unsigned long long g_events_received = 0;
static unsigned long long g_invalid_records = 0;

static void handle_sig(int sig) {
    (void)sig;
    g_exiting = 1;
    if (g_sig_efd >= 0) {
        uint64_t one = 1;
        ssize_t r = write(g_sig_efd, &one, sizeof(one));
        (void)r;
    }
}

static int libbpf_print_cb(enum libbpf_print_level level, const char *format, va_list args) {
    if (level == LIBBPF_DEBUG) {
        return 0;
    }
    return vfprintf(stderr, format, args);
}

static void write_json_escaped(FILE *f, const char *s, size_t max_len) {
    fputc('"', f);
    for (size_t i = 0; i < max_len && s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':  fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\b': fputs("\\b", f); break;
        case '\f': fputs("\\f", f); break;
        case '\n': fputs("\\n", f); break;
        case '\r': fputs("\\r", f); break;
        case '\t': fputs("\\t", f); break;
        default:
            if (c < 0x20 || c == 0x7f) {
                fprintf(f, "\\u%04x", c);
            } else {
                fputc(c, f);
            }
            break;
        }
    }
    fputc('"', f);
}

static const char *event_type_str(unsigned int t) {
    switch (t) {
    case MCP_EVENT_EXEC:    return "process_exec";
    case MCP_EVENT_FORK:    return "process_fork";
    case MCP_EVENT_OPEN:    return "file_open";
    case MCP_EVENT_CONNECT: return "network_connect";
    case MCP_EVENT_UNIX:    return "unix_socket_connect";
    case MCP_EVENT_EXIT:    return "process_exit";
    default:                return "unknown";
    }
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    if (data_sz < sizeof(struct mcp_event)) {
        g_invalid_records++;
        return 0;
    }
    const struct mcp_event *e = (const struct mcp_event *)data;
    if (e->schema_version != MCP_EVENT_SCHEMA_VERSION) {
        g_invalid_records++;
        return 0;
    }

    g_events_received++;
    FILE *out = g_out ? g_out : stdout;

    char ip_buf[INET6_ADDRSTRLEN] = {0};
    if (e->type == MCP_EVENT_CONNECT) {
        if (e->af_family == AF_INET) {
            struct in_addr in4 = { .s_addr = e->daddr_ipv4 };
            inet_ntop(AF_INET, &in4, ip_buf, sizeof(ip_buf));
        } else if (e->af_family == AF_INET6) {
            inet_ntop(AF_INET6, e->daddr_ipv6, ip_buf, sizeof(ip_buf));
        }
    }

    fprintf(out, "{\"schema_version\":%u,\"event\":\"%s\",\"pid\":%u,\"tid\":%u,\"ppid\":%u,\"uid\":%u,\"timestamp_ns\":%llu,\"comm\":",
            e->schema_version, event_type_str(e->type), e->pid, e->tid, e->ppid, e->uid, e->timestamp_ns);
    write_json_escaped(out, e->comm, TASK_COMM_LEN);
    fprintf(out, ",\"path\":");
    write_json_escaped(out, e->path, MAX_PATH_LEN);
    fprintf(out, ",\"flags\":%u,\"af_family\":%u,\"port\":%u,\"ip\":",
            e->flags, e->af_family, e->port);
    write_json_escaped(out, ip_buf, sizeof(ip_buf));
    fprintf(out, ",\"return_code\":%d,\"attempt\":%u,\"truncated\":%u}\n",
            e->return_code, (unsigned int)e->attempt, (unsigned int)e->truncated);
    return 0;
}

static void read_percpu_stats(int stats_fd, unsigned long long out_stats[MCP_STAT_MAX]) {
    memset(out_stats, 0, sizeof(unsigned long long) * MCP_STAT_MAX);
    if (stats_fd < 0) return;

    int nr_cpus = libbpf_num_possible_cpus();
    if (nr_cpus <= 0) return;

    unsigned long long *vals = calloc((size_t)nr_cpus, sizeof(unsigned long long));
    if (!vals) return;

    for (unsigned int key = 0; key < MCP_STAT_MAX; key++) {
        if (bpf_map_lookup_elem(stats_fd, &key, vals) == 0) {
            unsigned long long sum = 0;
            for (int c = 0; c < nr_cpus; c++) {
                sum += vals[c];
            }
            out_stats[key] = sum;
        }
    }
    free(vals);
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s --bpf-obj <path> --pid <tgid[,tgid...]> [--out <jsonl_path>]\n", prog);
}

int main(int argc, char **argv) {
    const char *bpf_obj_path = NULL;
    const char *out_path = NULL;
    unsigned int target_pids[MAX_INIT_PIDS];
    int num_target_pids = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bpf-obj") == 0 && i + 1 < argc) {
            bpf_obj_path = argv[++i];
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];
            char *dup = strdup(arg);
            if (!dup) return 2;
            char *tok = strtok(dup, ",");
            while (tok && num_target_pids < MAX_INIT_PIDS) {
                errno = 0;
                char *endptr = NULL;
                long p = strtol(tok, &endptr, 10);
                if (errno != 0 || endptr == tok || *endptr != '\0' || p <= 0 || p > INT_MAX) {
                    fprintf(stderr, "Invalid --pid: %s\n", tok);
                    free(dup);
                    return 2;
                }
                target_pids[num_target_pids++] = (unsigned int)p;
                tok = strtok(NULL, ",");
            }
            free(dup);
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (!bpf_obj_path || num_target_pids == 0) {
        usage(argv[0]);
        return 2;
    }

    uid_t caller_uid = getuid();
    uid_t caller_euid = geteuid();
    int obj_fd = open(bpf_obj_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (obj_fd < 0) {
        fprintf(stderr, "Invalid --bpf-obj (%s): %s\n", bpf_obj_path, strerror(errno));
        return 2;
    }
    struct stat obj_st;
    if (fstat(obj_fd, &obj_st) != 0 || !S_ISREG(obj_st.st_mode)) {
        fprintf(stderr, "Invalid --bpf-obj (not a regular file): %s\n", bpf_obj_path);
        close(obj_fd);
        return 2;
    }
    if ((obj_st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        fprintf(stderr, "Untrusted --bpf-obj (group/world writable): %s\n", bpf_obj_path);
        close(obj_fd);
        return 1;
    }
    /* When invoked by a non-root user or via setuid, require root-owned BPF object */
    if ((caller_uid != 0 || caller_euid != caller_uid) && obj_st.st_uid != 0) {
        fprintf(stderr, "Untrusted --bpf-obj (must be owned by uid 0): %s\n", bpf_obj_path);
        close(obj_fd);
        return 1;
    }
    if (obj_st.st_size <= 0 || obj_st.st_size > 16 * 1024 * 1024) {
        fprintf(stderr, "Invalid --bpf-obj size: %s\n", bpf_obj_path);
        close(obj_fd);
        return 2;
    }
    size_t obj_size = (size_t)obj_st.st_size;
    void *obj_buf = malloc(obj_size);
    if (!obj_buf) {
        close(obj_fd);
        return 1;
    }
    size_t off = 0;
    while (off < obj_size) {
        ssize_t n = read(obj_fd, (char *)obj_buf + off, obj_size - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "Failed to read --bpf-obj: %s\n", strerror(errno));
            free(obj_buf);
            close(obj_fd);
            return 1;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(obj_fd);
    if (off != obj_size) {
        fprintf(stderr, "Short read on --bpf-obj: %s\n", bpf_obj_path);
        free(obj_buf);
        return 1;
    }

    /* Authorize target PIDs: non-root callers may only monitor their own UID's processes */
    if (caller_uid != 0) {
        for (int k = 0; k < num_target_pids; k++) {
            if (target_pids[k] <= 1) {
                fprintf(stderr, "Unauthorized target_pid %u\n", target_pids[k]);
                free(obj_buf);
                return 1;
            }
            char proc_path[64];
            snprintf(proc_path, sizeof(proc_path), "/proc/%u", target_pids[k]);
            struct stat pst;
            if (stat(proc_path, &pst) != 0 || !S_ISDIR(pst.st_mode) || pst.st_uid != caller_uid) {
                fprintf(stderr, "Unauthorized target_pid %u (UID mismatch or missing)\n", target_pids[k]);
                free(obj_buf);
                return 1;
            }
        }
    }

    unsigned int target_pid = target_pids[0];

    if (out_path && strcmp(out_path, "-") != 0) {
        int out_fd = open(out_path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (out_fd < 0 || !(g_out = fdopen(out_fd, "a"))) {
            if (out_fd >= 0) close(out_fd);
            fprintf(stderr, "Failed to open output file %s: %s\n", out_path, strerror(errno));
            free(obj_buf);
            return 1;
        }
    } else {
        g_out = stdout;
    }

    libbpf_set_print(libbpf_print_cb);

    struct sigaction sa = {0};
    sa.sa_handler = handle_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    unsigned long long t_main0 = mono_ns();
    struct bpf_object *obj = bpf_object__open_mem(obj_buf, obj_size, NULL);
    free(obj_buf);
    obj_buf = NULL;
    unsigned long long t_open1 = mono_ns();
    if (!obj) {
        fprintf(stderr, "ERROR: bpf_object__open_file(%s) failed: %s\n", bpf_obj_path, strerror(errno));
        if (g_out && g_out != stdout) fclose(g_out);
        return 1;
    }

    int err = bpf_object__load(obj);
    unsigned long long t_load1 = mono_ns();
    if (err) {
        fprintf(stderr, "ERROR: bpf_object__load failed: %d (%s)\n", err, strerror(-err));
        bpf_object__close(obj);
        if (g_out && g_out != stdout) fclose(g_out);
        return 1;
    }

    struct bpf_link *links[MAX_LINKS] = {0};
    int link_cnt = 0;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        if (link_cnt >= MAX_LINKS) {
            fprintf(stderr, "ERROR: too many BPF programs\n");
            err = -E2BIG;
            goto cleanup;
        }
        struct bpf_link *lnk = bpf_program__attach(prog);
        if (!lnk) {
            err = -errno;
            fprintf(stderr, "ERROR: failed to attach %s: %s\n", bpf_program__name(prog), strerror(-err));
            goto cleanup;
        }
        links[link_cnt++] = lnk;
    }
    unsigned long long t_attach1 = mono_ns();

    int pids_fd = bpf_object__find_map_fd_by_name(obj, "target_pids");
    int ns_pids_fd = bpf_object__find_map_fd_by_name(obj, "target_ns_pids");
    int pidns_cfg_fd = bpf_object__find_map_fd_by_name(obj, "pidns_cfg");
    int events_fd = bpf_object__find_map_fd_by_name(obj, "events");
    int stats_fd = bpf_object__find_map_fd_by_name(obj, "stats");
    if (pids_fd < 0 || events_fd < 0 || stats_fd < 0) {
        fprintf(stderr, "ERROR: missing expected BPF maps (target_pids/events/stats)\n");
        err = -ENOENT;
        goto cleanup;
    }

    /* Configure PID namespace awareness if /proc/<pid>/ns/pid is readable */
    if (pidns_cfg_fd >= 0 && ns_pids_fd >= 0) {
        char ns_path[64];
        snprintf(ns_path, sizeof(ns_path), "/proc/%u/ns/pid", target_pid);
        struct stat st;
        if (stat(ns_path, &st) == 0) {
            struct {
                unsigned long long dev;
                unsigned long long ino;
                unsigned char enabled;
                unsigned char _pad[7];
            } cfg = {
                .dev = (unsigned long long)st.st_dev,
                .ino = (unsigned long long)st.st_ino,
                .enabled = 1,
            };
            unsigned int zero = 0;
            bpf_map_update_elem(pidns_cfg_fd, &zero, &cfg, BPF_ANY);
            unsigned char one_ns = 1;
            for (int k = 0; k < num_target_pids; k++) {
                bpf_map_update_elem(ns_pids_fd, &target_pids[k], &one_ns, BPF_ANY);
            }
        }
    }

    unsigned char one = 1;
    for (int k = 0; k < num_target_pids; k++) {
        if (bpf_map_update_elem(pids_fd, &target_pids[k], &one, BPF_ANY) != 0) {
            err = -errno;
            fprintf(stderr, "ERROR: failed to register target_pid %u: %s\n", target_pids[k], strerror(-err));
            goto cleanup;
        }
    }

    struct ring_buffer *rb = ring_buffer__new(events_fd, handle_event, NULL, NULL);
    if (!rb) {
        err = -errno;
        fprintf(stderr, "ERROR: ring_buffer__new failed: %s\n", strerror(-err));
        goto cleanup;
    }
    g_sig_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int rb_epoll_fd = ring_buffer__epoll_fd(rb);
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (g_sig_efd < 0 || rb_epoll_fd < 0 || epfd < 0) {
        fprintf(stderr, "ERROR: failed to initialize epoll/eventfd\n");
        if (epfd >= 0) close(epfd);
        if (g_sig_efd >= 0) { close(g_sig_efd); g_sig_efd = -1; }
        ring_buffer__free(rb);
        err = -errno;
        goto cleanup;
    }
    struct epoll_event ev_rb = { .events = EPOLLIN, .data.fd = rb_epoll_fd };
    struct epoll_event ev_sig = { .events = EPOLLIN, .data.fd = g_sig_efd };
    epoll_ctl(epfd, EPOLL_CTL_ADD, rb_epoll_fd, &ev_rb);
    epoll_ctl(epfd, EPOLL_CTL_ADD, g_sig_efd, &ev_sig);

    unsigned long long t_reg1 = mono_ns();
    drop_privileges_post_attach();

    /* Emit readiness only after load, attach, PID registration, ringbuf setup, and cap drop succeed */
    fprintf(stderr, "{\"ready\":true,\"pid\":%u,\"programs\":%d}\n", target_pid, link_cnt);
    fflush(stderr);
    unsigned long long t_poll0 = mono_ns();

    struct epoll_event ep_events[2];
    while (!g_exiting) {
        int nfds = epoll_wait(epfd, ep_events, 2, -1);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "ERROR: epoll_wait failed: %s\n", strerror(errno));
            break;
        }
        bool got_rb = false;
        for (int i = 0; i < nfds; i++) {
            if (ep_events[i].data.fd == rb_epoll_fd) {
                got_rb = true;
            }
        }
        if (got_rb) {
            int n = ring_buffer__consume(rb);
            if (n > 0) {
                fflush(g_out ? g_out : stdout);
            }
        }
    }
    unsigned long long t_drain0 = mono_ns();
    close(epfd);
    close(g_sig_efd);
    g_sig_efd = -1;

    /* Final drain on shutdown */
    ring_buffer__consume(rb);
    fflush(g_out ? g_out : stdout);
    unsigned long long t_drain1 = mono_ns();

    unsigned long long final_stats[MCP_STAT_MAX];
    read_percpu_stats(stats_fd, final_stats);
    unsigned long long t_stats1 = mono_ns();

    ring_buffer__free(rb);
    for (int i = 0; i < link_cnt; i++) {
        bpf_link__destroy(links[i]);
    }
    link_cnt = 0;
    bpf_object__close(obj);
    obj = NULL;
    unsigned long long t_clean1 = mono_ns();

    fprintf(stderr,
            "{\"shutdown\":true,\"events_received\":%llu,\"ringbuf_drops\":%llu,\"map_insert_fails\":%llu,\"inflight_drops\":%llu,\"invalid_records\":%llu,"
            "\"timings_us\":{\"open_us\":%llu,\"load_us\":%llu,\"attach_us\":%llu,\"reg_rb_us\":%llu,\"poll_us\":%llu,\"drain_us\":%llu,\"stats_us\":%llu,\"cleanup_us\":%llu}}\n",
            g_events_received,
            final_stats[MCP_STAT_RINGBUF_DROPS],
            final_stats[MCP_STAT_MAP_INSERT_FAILS],
            final_stats[MCP_STAT_INFLIGHT_DROPS],
            g_invalid_records,
            (t_open1 - t_main0) / 1000ULL,
            (t_load1 - t_open1) / 1000ULL,
            (t_attach1 - t_load1) / 1000ULL,
            (t_reg1 - t_attach1) / 1000ULL,
            (t_drain0 - t_poll0) / 1000ULL,
            (t_drain1 - t_drain0) / 1000ULL,
            (t_stats1 - t_drain1) / 1000ULL,
            (t_clean1 - t_stats1) / 1000ULL);
    fflush(stderr);

cleanup:
    for (int i = 0; i < link_cnt; i++) {
        bpf_link__destroy(links[i]);
    }
    if (obj) bpf_object__close(obj);
    if (g_out && g_out != stdout) {
        fclose(g_out);
    }
    return err ? 1 : 0;
}
