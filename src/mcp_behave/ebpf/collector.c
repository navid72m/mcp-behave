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
#include <poll.h>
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
        "enroll_cfg",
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
static unsigned long long g_control_events_delivered = 0;
static unsigned long long g_target_start_ns = 0;
static unsigned int g_registered_tgid = 0;
static unsigned int g_target_pid = 0;
static int g_target_pidfd = -1;
static unsigned long long g_invalid_records = 0;
static unsigned long long g_write_errors = 0;
static unsigned long long g_generation_id = 1;
static char g_session_id[128] = "unknown";

static bool target_alive(void) {
    struct pollfd p = { .fd = g_target_pidfd, .events = POLLIN };
    return g_target_pidfd >= 0 && poll(&p, 1, 0) == 0;
}

static bool authorized_barrier(unsigned int pid, uid_t uid) {
    if (pid <= 1) return false;
    g_target_pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (!target_alive()) return false;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%u", pid);
    int proc_fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (proc_fd < 0) return false;
    struct stat owner, actual;
    bool ok = false;
    if (fstat(proc_fd, &owner) != 0 || owner.st_uid != uid ||
        fstatat(proc_fd, "exe", &actual, 0) != 0) goto done;

    /* Require the actual leader to be a sibling launched by the same proxy. */
    int status_fd = openat(proc_fd, "status", O_RDONLY | O_CLOEXEC);
    if (status_fd < 0) goto done;
    FILE *status = fdopen(status_fd, "r");
    if (!status) {
        close(status_fd);
        goto done;
    }
    unsigned int tgid = 0, parent = 0;
    char line[256];
    while (fgets(line, sizeof(line), status)) {
        if (strncmp(line, "Tgid:", 5) == 0) (void)sscanf(line + 5, "%u", &tgid);
        if (strncmp(line, "PPid:", 5) == 0) (void)sscanf(line + 5, "%u", &parent);
    }
    fclose(status);
    if (tgid != pid || parent <= 1 || parent != (unsigned int)getppid()) goto done;

    static const char *const installed[] = {
        "/usr/local/libexec/mcp-behave/mcp-behave-ebpf-barrier",
        "/usr/libexec/mcp-behave/mcp-behave-ebpf-barrier",
    };
    for (size_t i = 0; i < sizeof(installed) / sizeof(installed[0]); i++) {
        int fd = open_trusted_no_symlinks(installed[i], true);
        if (fd < 0) continue;
        struct stat expected;
        ok = fstat(fd, &expected) == 0 && expected.st_dev == actual.st_dev &&
             expected.st_ino == actual.st_ino;
        close(fd);
        if (ok) break;
    }
    if (!ok && uid == 0) {
        /* Root development runs may use a protected build directory. */
        char exe[PATH_MAX];
        ssize_t n = readlinkat(proc_fd, "exe", exe, sizeof(exe) - 1);
        if (n > 0) {
            exe[n] = '\0';
            const char *base = strrchr(exe, '/');
            if (base && strcmp(base + 1, "mcp-behave-ebpf-barrier") == 0) {
                int fd = open_trusted_no_symlinks(exe, true);
                if (fd >= 0) {
                    struct stat expected;
                    ok = fstat(fd, &expected) == 0 && expected.st_dev == actual.st_dev &&
                         expected.st_ino == actual.st_ino;
                    close(fd);
                }
            }
        }
    }
done:
    close(proc_fd);
    return ok && target_alive();
}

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
    case MCP_EVENT_EXEC:     return "process_exec";
    case MCP_EVENT_FORK:     return "process_fork";
    case MCP_EVENT_OPEN:     return "file_open";
    case MCP_EVENT_CONNECT:  return "network_connect";
    case MCP_EVENT_UNIX:     return "unix_socket_connect";
    case MCP_EVENT_EXIT:     return "process_exit";
    case MCP_EVENT_ENROLLED: return "enrolled";
    default:                 return "unknown";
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

    bool is_control = (e->type == MCP_EVENT_ENROLLED);
    if (is_control) g_registered_tgid = e->ppid;
    if (is_control && (!target_alive() || e->pid != g_target_pid ||
                       e->tid != g_target_pid || e->timestamp_ns == 0 ||
                       g_control_events_delivered != 0)) {
        return -EPROTO;
    }
    if (!is_control) {
        g_events_received++;
    }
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
    fprintf(out, ",\"return_code\":%d,\"attempt\":%u,\"truncated\":%u",
            e->return_code, (unsigned int)e->attempt, (unsigned int)e->truncated);
    if (is_control) {
        fprintf(out, ",\"session_id\":");
        write_json_escaped(out, g_session_id, sizeof(g_session_id));
        fprintf(out, ",\"generation_id\":%llu,\"phase\":\"registered\",\"enrolled\":true,\"target_start_ns\":%llu",
                g_generation_id, e->timestamp_ns);
    }
    fprintf(out, "}\n");
    if (ferror(out)) {
        if (is_control) return -EIO;
        g_write_errors++;
        clearerr(out);
    } else if (is_control) {
        if (fflush(out) != 0) return -EIO;
        g_control_events_delivered++;
        g_target_start_ns = e->timestamp_ns;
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

static int read_enroll_nonce_from_stdin(char out_path[ENROLL_PATH_LEN]) {
    memset(out_path, 0, ENROLL_PATH_LEN);
    size_t pos = 0;
    unsigned long long deadline = mono_ns() + 2000000000ULL;
    while (pos + 1 < ENROLL_PATH_LEN) {
        unsigned long long now = mono_ns();
        if (now >= deadline) return -1;
        struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
        int ready = poll(&input, 1, (int)((deadline - now + 999999) / 1000000));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return -1;
        char ch = 0;
        ssize_t r = read(STDIN_FILENO, &ch, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0 || ch == '\n') break;
        if (ch != '\r') out_path[pos++] = ch;
    }
    close(STDIN_FILENO);
    out_path[pos] = '\0';
    if (pos != 45 || strncmp(out_path, "/mcpb_enroll_", 13) != 0) {
        memset(out_path, 0, ENROLL_PATH_LEN);
        return -1;
    }
    for (size_t i = 13; i < 45; i++) {
        char c = out_path[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            memset(out_path, 0, ENROLL_PATH_LEN);
            return -1;
        }
    }
    return 0;
}

static int check_matching_ns(unsigned int pid, const char *ns_name, struct stat *self_st_out) {
    char self_p[64], tgt_p[64];
    snprintf(self_p, sizeof(self_p), "/proc/self/ns/%s", ns_name);
    snprintf(tgt_p, sizeof(tgt_p), "/proc/%u/ns/%s", pid, ns_name);
    struct stat s_st, t_st;
    if (stat(self_p, &s_st) != 0 || stat(tgt_p, &t_st) != 0) {
        return -1;
    }
    if (s_st.st_dev != t_st.st_dev || s_st.st_ino != t_st.st_ino) {
        return -1;
    }
    if (self_st_out) *self_st_out = s_st;
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s --bpf-obj <path> --pid <tgid> [--out -] [--generation-id <id>] [--session-id <sid>]\n", prog);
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
        } else if (strcmp(argv[i], "--generation-id") == 0 && i + 1 < argc) {
            errno = 0;
            char *endp = NULL;
            unsigned long long gid = strtoull(argv[++i], &endp, 10);
            if (errno != 0 || endp == argv[i] || *endp != '\0' || gid == 0) {
                fprintf(stderr, "Invalid --generation-id\n");
                return 2;
            }
            g_generation_id = gid;
        } else if (strcmp(argv[i], "--session-id") == 0 && i + 1 < argc) {
            snprintf(g_session_id, sizeof(g_session_id), "%s", argv[++i]);
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (num_target_pids != 1) {
        fprintf(stderr, "ERROR: exactly one --pid target is required for barrier enrollment\n");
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

    char enroll_nonce_path[ENROLL_PATH_LEN];
    if (read_enroll_nonce_from_stdin(enroll_nonce_path) != 0) {
        fprintf(stderr, "ERROR: invalid or missing enrollment nonce on stdin\n");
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

    unsigned int target_pid = target_pids[0];
    g_target_pid = target_pid;
    if (!authorized_barrier(target_pid, caller_uid)) {
        fprintf(stderr, "Unauthorized target_pid %u (expected live same-parent native barrier)\n", target_pid);
        free(obj_buf);
        return 1;
    }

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
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);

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
    int enroll_cfg_fd = bpf_object__find_map_fd_by_name(obj, "enroll_cfg");
    int events_fd = bpf_object__find_map_fd_by_name(obj, "events");
    int stats_fd = bpf_object__find_map_fd_by_name(obj, "stats");
    if (pids_fd < 0 || enroll_cfg_fd < 0 || events_fd < 0 || stats_fd < 0) {
        fprintf(stderr, "ERROR: missing expected BPF maps (target_pids/enroll_cfg/events/stats)\n");
        err = -ENOENT;
        goto cleanup;
    }

    /* Verify target shares collector's PID, time, and user namespaces (reject unsupported namespaces) */
    struct stat self_pid_ns;
    if (check_matching_ns(target_pid, "pid", &self_pid_ns) != 0) {
        fprintf(stderr, "ERROR: unsupported nested/foreign PID namespace for target_pid %u\n", target_pid);
        err = -EINVAL;
        goto cleanup;
    }
    if (check_matching_ns(target_pid, "time", NULL) != 0) {
        fprintf(stderr, "ERROR: unsupported foreign time namespace for target_pid %u\n", target_pid);
        err = -EINVAL;
        goto cleanup;
    }
    if (check_matching_ns(target_pid, "user", NULL) != 0) {
        fprintf(stderr, "ERROR: unsupported foreign user namespace for target_pid %u\n", target_pid);
        err = -EINVAL;
        goto cleanup;
    }
    if (!target_alive()) {
        err = -ESRCH;
        goto cleanup;
    }

    const unsigned long long PROC_PID_INIT_INO = 0xEFFFFFFCULL;
    bool in_init_pidns = ((unsigned long long)self_pid_ns.st_ino == PROC_PID_INIT_INO);
    struct enroll_config ecfg = {0};
    ecfg.pidns_dev = (unsigned long long)self_pid_ns.st_dev;
    ecfg.pidns_ino = (unsigned long long)self_pid_ns.st_ino;
    ecfg.expected_tgid = target_pid;
    ecfg.expected_uid = (unsigned int)caller_uid;
    ecfg.pidns_enabled = in_init_pidns ? 0 : 1;
    ecfg.enrolled = 0;
    ecfg.nonce_len = (unsigned char)strlen(enroll_nonce_path);
    memcpy(ecfg.nonce_path, enroll_nonce_path, ecfg.nonce_len + 1);
    memset(enroll_nonce_path, 0, sizeof(enroll_nonce_path));

    unsigned int zero_key = 0;
    if (bpf_map_update_elem(enroll_cfg_fd, &zero_key, &ecfg, BPF_ANY) != 0) {
        err = -errno;
        memset(&ecfg, 0, sizeof(ecfg));
        fprintf(stderr, "ERROR: failed to configure enroll_cfg: %s\n", strerror(-err));
        goto cleanup;
    }
    memset(&ecfg, 0, sizeof(ecfg));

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
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, rb_epoll_fd, &ev_rb) != 0 ||
        epoll_ctl(epfd, EPOLL_CTL_ADD, g_sig_efd, &ev_sig) != 0) {
        err = -errno;
        fprintf(stderr, "ERROR: failed to register collector epoll sources\n");
        close(epfd);
        close(g_sig_efd);
        g_sig_efd = -1;
        ring_buffer__free(rb);
        goto cleanup;
    }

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

    char collector_err_buf[128] = {0};
    struct epoll_event ep_events[2];
    while (!g_exiting) {
        int nfds = epoll_wait(epfd, ep_events, 2, g_control_events_delivered ? -1 : 100);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            err = -errno;
            snprintf(collector_err_buf, sizeof(collector_err_buf), "epoll_wait_failed:%d", -err);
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
                if (!g_control_events_delivered && g_registered_tgid != 0 &&
                    bpf_map_delete_elem(pids_fd, &g_registered_tgid) != 0) {
                    fprintf(stderr, "ERROR: membership rollback failed; detaching collector\n");
                }
                snprintf(collector_err_buf, sizeof(collector_err_buf), "ring_buffer_consume_failed:%d", n);
                fprintf(stderr, "ERROR: ring_buffer__consume failed: %d\n", n);
                err = n;
                break;
            }
            if (n > 0) {
                if (fflush(g_out ? g_out : stdout) != 0) {
                    snprintf(collector_err_buf, sizeof(collector_err_buf), "stdout_flush_failed");
                    err = -EIO;
                    break;
                }
            }
        }
        if (!g_control_events_delivered) {
            struct enroll_config observed = {0};
            if (!target_alive() || bpf_map_lookup_elem(enroll_cfg_fd, &zero_key, &observed) != 0 ||
                observed.enrolled == ENROLL_STATE_FAILED) {
                snprintf(collector_err_buf, sizeof(collector_err_buf), "enrollment_transaction_failed");
                err = -EIO;
                break;
            }
        }
    }
    unsigned long long t_drain0 = mono_ns();
    close(epfd);
    close(g_sig_efd);
    g_sig_efd = -1;

    /* Quiesce tracepoint producers BEFORE final drain and stats reconciliation */
    bool producer_quiesced = true;
    for (int i = 0; i < link_cnt; i++) {
        int detach_rc = bpf_link__destroy(links[i]);
        if (detach_rc != 0) {
            producer_quiesced = false;
            if (!collector_err_buf[0]) {
                snprintf(collector_err_buf, sizeof(collector_err_buf), "producer_detach_failed:%d", detach_rc);
                err = detach_rc;
            }
        }
    }
    link_cnt = 0;

    /* Final drain on shutdown */
    /* A failed startup must not publish a queued enrollment during teardown. */
    int drain_rc = err && !g_control_events_delivered ? -ECANCELED : ring_buffer__consume(rb);
    bool drain_ok = (drain_rc >= 0);
    if (!drain_ok && !collector_err_buf[0]) {
        snprintf(collector_err_buf, sizeof(collector_err_buf), "final_drain_failed:%d", drain_rc);
        err = drain_rc;
    }
    if (fflush(g_out ? g_out : stdout) != 0) {
        drain_ok = false;
        if (!collector_err_buf[0]) {
            snprintf(collector_err_buf, sizeof(collector_err_buf), "stdout_flush_failed");
            err = -EIO;
        }
    }
    unsigned long long t_drain1 = mono_ns();

    unsigned long long final_stats[MCP_STAT_MAX];
    bool stats_ok = (read_percpu_stats(stats_fd, final_stats) == 0);
    if (!stats_ok && !collector_err_buf[0]) {
        snprintf(collector_err_buf, sizeof(collector_err_buf), "stats_read_failed");
        err = -EIO;
    }
    struct enroll_config final_ecfg = {0};
    unsigned int zero_q = 0;
    bool ecfg_ok = (bpf_map_lookup_elem(enroll_cfg_fd, &zero_q, &final_ecfg) == 0);
    bool enrolled_final = ecfg_ok && final_ecfg.enrolled == ENROLL_STATE_COMPLETE &&
                          g_control_events_delivered == 1;
    if (!enrolled_final && !collector_err_buf[0]) {
        snprintf(collector_err_buf, sizeof(collector_err_buf), "enrollment_incomplete");
        err = -EIO;
    }
    memset(&final_ecfg, 0, sizeof(final_ecfg));
    unsigned long long t_stats1 = mono_ns();

    ring_buffer__free(rb);
    bpf_object__close(obj);
    obj = NULL;
    unsigned long long t_clean1 = mono_ns();

    fprintf(stderr,
            "{\"record_type\":\"collector_closure\",\"schema_version\":1,\"session_id\":");
    write_json_escaped(stderr, g_session_id, sizeof(g_session_id));
    fprintf(stderr,
            ",\"generation_id\":%llu,\"phase\":\"closed\",\"enrolled\":%s,\"producer_quiesced\":%s,"
            "\"target_pid\":%u,\"target_start_ns\":%llu,"
            "\"drain_ok\":%s,\"stats_ok\":%s,\"native_events_received\":%llu,\"native_events_delivered\":%llu,"
            "\"native_control_events_delivered\":%llu,\"native_ringbuf_drops\":%llu,"
            "\"native_map_insert_fails\":%llu,\"native_inflight_drops\":%llu,"
            "\"native_invalid_records\":%llu,\"native_write_errors\":%llu,\"collector_error\":",
            g_generation_id,
            enrolled_final ? "true" : "false",
            producer_quiesced ? "true" : "false",
            g_target_pid,
            g_target_start_ns,
            drain_ok ? "true" : "false",
            stats_ok ? "true" : "false",
            g_events_received,
            g_events_delivered,
            g_control_events_delivered,
            final_stats[MCP_STAT_RINGBUF_DROPS],
            final_stats[MCP_STAT_MAP_INSERT_FAILS],
            final_stats[MCP_STAT_INFLIGHT_DROPS],
            g_invalid_records,
            g_write_errors);
    if (collector_err_buf[0]) {
        write_json_escaped(stderr, collector_err_buf, sizeof(collector_err_buf));
    } else {
        fprintf(stderr, "null");
    }
    fprintf(stderr,
            ",\"timings_us\":{\"open_us\":%llu,\"load_us\":%llu,\"attach_us\":%llu,\"reg_rb_us\":%llu,\"poll_us\":%llu,\"drain_us\":%llu,\"stats_us\":%llu,\"cleanup_us\":%llu}}\n",
            (t_open1 - t_main0) / 1000ULL,
            (t_load1 - t_open1) / 1000ULL,
            (t_attach1 - t_load1) / 1000ULL,
            (t_reg1 - t_attach1) / 1000ULL,
            (t_drain0 - t_poll0) / 1000ULL,
            (t_drain1 - t_drain0) / 1000ULL,
            (t_stats1 - t_drain1) / 1000ULL,
            (t_clean1 - t_stats1) / 1000ULL);
    if (fflush(stderr) != 0) err = -EIO;

cleanup:
    if (g_target_pidfd >= 0) close(g_target_pidfd);
    for (int i = 0; i < link_cnt; i++) {
        bpf_link__destroy(links[i]);
    }
    if (obj) bpf_object__close(obj);
    if (g_out && g_out != stdout) {
        fclose(g_out);
    }
    return err ? 1 : 0;
}
