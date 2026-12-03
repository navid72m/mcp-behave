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
#include <dirent.h>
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

#include "sha256_inline.h"
#include "trusted_open.h"

#ifndef MCP_TRUSTED_BPF_OBJ_PATH
#define MCP_TRUSTED_BPF_OBJ_PATH "/etc/mcp-behave/ebpf/mcp_behave.bpf.o"
#endif

#ifndef MCP_TRUSTED_BPF_SHA_PATH
#define MCP_TRUSTED_BPF_SHA_PATH "/etc/mcp-behave/ebpf/mcp_behave.bpf.sha256"
#endif

static void close_inherited_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        for (int fd = 3; fd < 1024; fd++) close(fd);
        return;
    }
    int dfd = dirfd(d);
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char *endp = NULL;
        long fd = strtol(ent->d_name, &endp, 10);
        if (endp != ent->d_name && *endp == '\0' && fd > 2 && fd != dfd && fd <= INT_MAX) {
            close((int)fd);
        }
    }
    closedir(d);
}

static int validate_bpf_object_allowlist(struct bpf_object *obj) {
    static const char *const allowed_progs[] = {
        "handle_process_fork",
        "handle_process_exit",
        "handle_process_exec",
        "handle_sys_enter_openat",
        "handle_sys_exit_openat",
        "handle_sys_enter_connect",
        "handle_sys_exit_connect",
    };
    static const char *const allowed_maps[] = {
        "target_pids",
        "pidns_cfg",
        "target_ns_pids",
        "events",
        "stats",
        "openat_scratch",
        "inflight_openat",
        "connect_scratch",
        "inflight_connect",
    };

    int prog_cnt = 0;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        const char *name = bpf_program__name(prog);
        bool ok = false;
        for (size_t i = 0; i < sizeof(allowed_progs) / sizeof(allowed_progs[0]); i++) {
            if (name && strcmp(name, allowed_progs[i]) == 0) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            fprintf(stderr, "ERROR: unexpected BPF program '%s'\n", name ? name : "(null)");
            return -1;
        }
        prog_cnt++;
    }
    if (prog_cnt != (int)(sizeof(allowed_progs) / sizeof(allowed_progs[0]))) {
        fprintf(stderr, "ERROR: unexpected BPF program count %d\n", prog_cnt);
        return -1;
    }

    struct bpf_map *map;
    bpf_object__for_each_map(map, obj) {
        const char *name = bpf_map__name(map);
        if (name && name[0] == '.') continue; /* internal libbpf .rodata/.bss */
        bool ok = false;
        for (size_t i = 0; i < sizeof(allowed_maps) / sizeof(allowed_maps[0]); i++) {
            if (name && strcmp(name, allowed_maps[i]) == 0) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            fprintf(stderr, "ERROR: unexpected BPF map '%s'\n", name ? name : "(null)");
            return -1;
        }
    }
    return 0;
}

static int drop_privileges_post_attach(void) {
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return -1;
    }
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return -1;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
        return -1;
    }
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2] = {{0}};
    if (syscall(SYS_capset, &hdr, data) != 0) {
        return -1;
    }
    return 0;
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
static unsigned long long g_events_delivered = 0;
static unsigned long long g_invalid_records = 0;
static unsigned long long g_write_errors = 0;
static unsigned long long g_generation_id = 1;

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
    if (ferror(out)) {
        g_write_errors++;
        clearerr(out);
    } else {
        g_events_delivered++;
    }
    return 0;
}

static int read_percpu_stats(int stats_fd, unsigned long long out_stats[MCP_STAT_MAX]) {
    memset(out_stats, 0, sizeof(unsigned long long) * MCP_STAT_MAX);
    if (stats_fd < 0) return -1;

    int nr_cpus = libbpf_num_possible_cpus();
    if (nr_cpus <= 0) return -1;

    unsigned long long *vals = calloc((size_t)nr_cpus, sizeof(unsigned long long));
    if (!vals) return -1;

    int rc = 0;
    for (unsigned int key = 0; key < MCP_STAT_MAX; key++) {
        if (bpf_map_lookup_elem(stats_fd, &key, vals) == 0) {
            unsigned long long sum = 0;
            for (int c = 0; c < nr_cpus; c++) {
                sum += vals[c];
            }
            out_stats[key] = sum;
        } else {
            rc = -1;
            break;
        }
    }
    free(vals);
    return rc;
}

static int read_proc_starttime_ticks(unsigned int pid, unsigned long long *out_ticks) {
    char stat_path[64];
    snprintf(stat_path, sizeof(stat_path), "/proc/%u/stat", pid);
    int fd = open(stat_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') return -1;
    char *p = rp + 2;
    /* field 3 is index 0; field 22 (starttime) is index 19 */
    int field = 0;
    while (*p && field < 19) {
        if (*p == ' ') field++;
        p++;
    }
    if (field != 19 || !*p) return -1;
    errno = 0;
    char *endp = NULL;
    unsigned long long ticks = strtoull(p, &endp, 10);
    if (errno != 0 || endp == p) return -1;
    *out_ticks = ticks;
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s --bpf-obj <path> --pid <tgid[,tgid...]> [--target-starttime <t[,t...]>] [--out <jsonl_path>] [--generation-id <id>]\n", prog);
}

int main(int argc, char **argv) {
    close_inherited_fds();
    clearenv();

    uid_t caller_uid = getuid();
    uid_t caller_euid = geteuid();
    gid_t caller_gid = getgid();
    gid_t caller_egid = getegid();
    if (caller_euid != caller_uid || caller_egid != caller_gid) {
        fprintf(stderr, "ERROR: setuid/setgid execution is not supported\n");
        return 1;
    }

    const char *bpf_obj_path = NULL;
    const char *out_path = NULL;
    unsigned int target_pids[MAX_INIT_PIDS];
    int num_target_pids = 0;
    unsigned long long expected_starttimes[MAX_INIT_PIDS] = {0};
    int num_expected_starttimes = 0;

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
        } else if (strcmp(argv[i], "--target-starttime") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];
            char *dup = strdup(arg);
            if (!dup) return 2;
            char *tok = strtok(dup, ",");
            while (tok && num_expected_starttimes < MAX_INIT_PIDS) {
                errno = 0;
                char *endptr = NULL;
                unsigned long long st = strtoull(tok, &endptr, 10);
                if (errno != 0 || endptr == tok || *endptr != '\0' || st == 0) {
                    fprintf(stderr, "Invalid --target-starttime: %s\n", tok);
                    free(dup);
                    return 2;
                }
                expected_starttimes[num_expected_starttimes++] = st;
                tok = strtok(NULL, ",");
            }
            free(dup);
        } else if (strcmp(argv[i], "--generation-id") == 0 && i + 1 < argc) {
            errno = 0;
            char *endp = NULL;
            unsigned long long gid = strtoull(argv[++i], &endp, 10);
            if (errno != 0 || endp == argv[i] || *endp != '\0' || gid == 0) {
                fprintf(stderr, "Invalid --generation-id\n");
                return 2;
            }
            g_generation_id = gid;
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (num_target_pids == 0) {
        usage(argv[0]);
        return 2;
    }
    if (num_expected_starttimes > 0 && num_expected_starttimes != num_target_pids) {
        fprintf(stderr, "ERROR: --target-starttime count (%d) must match --pid count (%d)\n",
                num_expected_starttimes, num_target_pids);
        return 2;
    }

    if (caller_uid != 0) {
        /* Unprivileged capability-bearing mode: never allow caller-chosen BPF object or file output */
        if (bpf_obj_path && strcmp(bpf_obj_path, MCP_TRUSTED_BPF_OBJ_PATH) != 0) {
            fprintf(stderr, "Unauthorized --bpf-obj override in privileged mode\n");
            return 2;
        }
        bpf_obj_path = MCP_TRUSTED_BPF_OBJ_PATH;
        if (out_path && strcmp(out_path, "-") != 0) {
            fprintf(stderr, "Unauthorized --out destination in privileged mode (stdout '-' only)\n");
            return 2;
        }
    } else if (!bpf_obj_path) {
        usage(argv[0]);
        return 2;
    }

    int obj_fd = open_trusted_no_symlinks(bpf_obj_path, true);
    if (obj_fd < 0) {
        fprintf(stderr, "Invalid or untrusted --bpf-obj (%s): %s\n", bpf_obj_path, strerror(errno));
        return (errno == EACCES) ? 1 : 2;
    }
    struct stat obj_st;
    if (fstat(obj_fd, &obj_st) != 0 || !S_ISREG(obj_st.st_mode)) {
        fprintf(stderr, "Invalid --bpf-obj (not a regular file): %s\n", bpf_obj_path);
        close(obj_fd);
        return 2;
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

    char actual_sha[65];
    mcp_sha256_hex((const uint8_t *)obj_buf, obj_size, actual_sha);
    const char *expected_sha = NULL;
    char sha_file_buf[65] = {0};
    if (caller_uid != 0) {
        int sfd = open_trusted_no_symlinks(MCP_TRUSTED_BPF_SHA_PATH, true);
        if (sfd >= 0) {
            ssize_t sn = read(sfd, sha_file_buf, 64);
            close(sfd);
            if (sn == 64) {
                sha_file_buf[64] = '\0';
                expected_sha = sha_file_buf;
            }
        }
    }
#ifdef MCP_TRUSTED_BPF_SHA256
    if (!expected_sha) {
        expected_sha = MCP_TRUSTED_BPF_SHA256;
    }
#endif
    if (expected_sha) {
        unsigned int diff = 0;
        for (int i = 0; i < 64; i++) {
            diff |= (unsigned int)((unsigned char)actual_sha[i] ^ (unsigned char)expected_sha[i]);
        }
        if (diff != 0) {
            fprintf(stderr, "ERROR: BPF object SHA-256 integrity verification failed\n");
            free(obj_buf);
            return 1;
        }
    } else if (caller_uid != 0) {
        fprintf(stderr, "ERROR: missing trusted BPF SHA-256 reference\n");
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
        fprintf(stderr, "ERROR: bpf_object__open_mem(%s) failed: %s\n", bpf_obj_path, strerror(errno));
        if (g_out && g_out != stdout) fclose(g_out);
        return 1;
    }
    if (validate_bpf_object_allowlist(obj) != 0) {
        bpf_object__close(obj);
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

    /* Authoritative PID namespace registration:
     * Verify all target PIDs share the collector's PID namespace (reject nested/foreign namespaces).
     * Only seed target_pids directly when in init_pid_ns (inode 0xEFFFFFFC); in non-init PID
     * namespaces, seed target_ns_pids + pidns_cfg so container-local PIDs never collide with host TGIDs. */
    struct stat self_ns;
    if (stat("/proc/self/ns/pid", &self_ns) != 0) {
        err = -errno;
        fprintf(stderr, "ERROR: failed to stat /proc/self/ns/pid: %s\n", strerror(-err));
        goto cleanup;
    }
    for (int k = 0; k < num_target_pids; k++) {
        char ns_path[64];
        snprintf(ns_path, sizeof(ns_path), "/proc/%u/ns/pid", target_pids[k]);
        struct stat tgt_ns;
        if (stat(ns_path, &tgt_ns) != 0) {
            err = -errno;
            fprintf(stderr, "ERROR: failed to stat %s: %s\n", ns_path, strerror(-err));
            goto cleanup;
        }
        if (tgt_ns.st_dev != self_ns.st_dev || tgt_ns.st_ino != self_ns.st_ino) {
            fprintf(stderr, "ERROR: unsupported nested/foreign PID namespace for target_pid %u\n", target_pids[k]);
            err = -EINVAL;
            goto cleanup;
        }
    }

    const unsigned long long PROC_PID_INIT_INO = 0xEFFFFFFCULL;
    long clk_tck = sysconf(_SC_CLK_TCK);
    if (clk_tck <= 0) clk_tck = 100;
    unsigned long long tick_ns = 1000000000ULL / (unsigned long long)clk_tck;

    unsigned long long target_start_ticks[MAX_INIT_PIDS] = {0};
    for (int k = 0; k < num_target_pids; k++) {
        if (read_proc_starttime_ticks(target_pids[k], &target_start_ticks[k]) != 0) {
            fprintf(stderr, "ERROR: failed to read starttime for target_pid %u\n", target_pids[k]);
            err = -ESRCH;
            goto cleanup;
        }
        if (num_expected_starttimes > 0 && target_start_ticks[k] != expected_starttimes[k]) {
            fprintf(stderr, "ERROR: target_pid %u starttime mismatch (expected %llu, got %llu; PID reuse)\n",
                    target_pids[k], expected_starttimes[k], target_start_ticks[k]);
            err = -ESRCH;
            goto cleanup;
        }
    }

    bool in_init_pidns = ((unsigned long long)self_ns.st_ino == PROC_PID_INIT_INO);
    if (pidns_cfg_fd >= 0) {
        struct {
            unsigned long long dev;
            unsigned long long ino;
            unsigned long long tick_ns;
            unsigned char enabled;
            unsigned char _pad[7];
        } cfg = {
            .dev = (unsigned long long)self_ns.st_dev,
            .ino = (unsigned long long)self_ns.st_ino,
            .tick_ns = tick_ns,
            .enabled = in_init_pidns ? 0 : 1,
        };
        unsigned int zero = 0;
        if (bpf_map_update_elem(pidns_cfg_fd, &zero, &cfg, BPF_ANY) != 0) {
            err = -errno;
            fprintf(stderr, "ERROR: failed to configure pidns_cfg: %s\n", strerror(-err));
            goto cleanup;
        }
    }

    if (in_init_pidns) {
        for (int k = 0; k < num_target_pids; k++) {
            unsigned long long val = target_start_ticks[k];
            if (bpf_map_update_elem(pids_fd, &target_pids[k], &val, BPF_ANY) != 0) {
                err = -errno;
                fprintf(stderr, "ERROR: failed to register target_pid %u: %s\n", target_pids[k], strerror(-err));
                goto cleanup;
            }
        }
    } else {
        if (pidns_cfg_fd < 0 || ns_pids_fd < 0) {
            fprintf(stderr, "ERROR: pidns maps unavailable in non-init PID namespace\n");
            err = -ENOENT;
            goto cleanup;
        }
        for (int k = 0; k < num_target_pids; k++) {
            unsigned long long val = target_start_ticks[k];
            if (bpf_map_update_elem(ns_pids_fd, &target_pids[k], &val, BPF_ANY) != 0) {
                err = -errno;
                fprintf(stderr, "ERROR: failed to register target_ns_pid %u: %s\n", target_pids[k], strerror(-err));
                goto cleanup;
            }
        }
    }

    /* Post-registration lifetime re-verification: detect PID exit or reuse during map update */
    for (int k = 0; k < num_target_pids; k++) {
        unsigned long long post_ticks = 0;
        char proc_path[64];
        snprintf(proc_path, sizeof(proc_path), "/proc/%u", target_pids[k]);
        struct stat pst;
        if (stat(proc_path, &pst) != 0 || !S_ISDIR(pst.st_mode) ||
            (caller_uid != 0 && pst.st_uid != caller_uid) ||
            read_proc_starttime_ticks(target_pids[k], &post_ticks) != 0 ||
            post_ticks != target_start_ticks[k]) {
            if (in_init_pidns) {
                bpf_map_delete_elem(pids_fd, &target_pids[k]);
            } else {
                bpf_map_delete_elem(ns_pids_fd, &target_pids[k]);
            }
            fprintf(stderr, "ERROR: target_pid %u identity changed or exited during registration\n", target_pids[k]);
            err = -ESRCH;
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
    if (drop_privileges_post_attach() != 0) {
        fprintf(stderr, "ERROR: failed to drop privileges post-attach: %s\n", strerror(errno));
        close(epfd);
        close(g_sig_efd);
        g_sig_efd = -1;
        ring_buffer__free(rb);
        err = -EPERM;
        goto cleanup;
    }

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
            if (n < 0) {
                fprintf(stderr, "ERROR: ring_buffer__consume failed: %d\n", n);
                break;
            }
            if (n > 0) {
                if (fflush(g_out ? g_out : stdout) != 0) {
                    g_write_errors++;
                }
            }
        }
    }
    unsigned long long t_drain0 = mono_ns();
    close(epfd);
    close(g_sig_efd);
    g_sig_efd = -1;

    /* Quiesce tracepoint producers BEFORE final drain and stats reconciliation */
    for (int i = 0; i < link_cnt; i++) {
        bpf_link__destroy(links[i]);
    }
    link_cnt = 0;

    /* Final drain on shutdown */
    int drain_rc = ring_buffer__consume(rb);
    bool drain_ok = (drain_rc >= 0);
    if (fflush(g_out ? g_out : stdout) != 0) {
        g_write_errors++;
        drain_ok = false;
    }
    unsigned long long t_drain1 = mono_ns();

    unsigned long long final_stats[MCP_STAT_MAX];
    bool stats_ok = (read_percpu_stats(stats_fd, final_stats) == 0);
    unsigned long long t_stats1 = mono_ns();

    ring_buffer__free(rb);
    bpf_object__close(obj);
    obj = NULL;
    unsigned long long t_clean1 = mono_ns();

    fprintf(stderr,
            "{\"shutdown\":true,\"generation_id\":%llu,\"events_received\":%llu,\"events_delivered\":%llu,"
            "\"ringbuf_drops\":%llu,\"map_insert_fails\":%llu,\"inflight_drops\":%llu,"
            "\"invalid_records\":%llu,\"write_errors\":%llu,\"stats_ok\":%s,\"drain_ok\":%s,"
            "\"timings_us\":{\"open_us\":%llu,\"load_us\":%llu,\"attach_us\":%llu,\"reg_rb_us\":%llu,\"poll_us\":%llu,\"drain_us\":%llu,\"stats_us\":%llu,\"cleanup_us\":%llu}}\n",
            g_generation_id,
            g_events_received,
            g_events_delivered,
            final_stats[MCP_STAT_RINGBUF_DROPS],
            final_stats[MCP_STAT_MAP_INSERT_FAILS],
            final_stats[MCP_STAT_INFLIGHT_DROPS],
            g_invalid_records,
            g_write_errors,
            stats_ok ? "true" : "false",
            drain_ok ? "true" : "false",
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
