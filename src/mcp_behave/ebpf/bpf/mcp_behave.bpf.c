// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 mcp-behave contributors
 *
 * mcp_behave.bpf.c - Linux eBPF kernel program for auditing MCP servers (Design A).
 *
 * Implements:
 * - One-shot cryptographic barrier enrollment with kernel UID + PID-ns + TGID checks
 * - Exact 64-bit group_leader->start_boottime lifetime binding (zero wildcard, no coarse ticks)
 * - Direct child lifetime binding in tp_btf/sched_process_fork
 * - Group-leader-safe worker matching & signal->live idempotent exit retirement
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "mcp_behave.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#ifndef AF_UNIX
#define AF_UNIX  1
#endif
#ifndef AF_INET
#define AF_INET  2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

/* Hash map tracking enrolled init_pid_ns TGID -> exact 64-bit group_leader->start_boottime */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u64);
} target_pids SEC(".maps");

/* Single-entry enrollment configuration populated by collector before readiness */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct enroll_config);
} enroll_cfg SEC(".maps");

/* Ring buffer for streaming normalized events to userspace */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024); /* 512 KB ring buffer */
} events SEC(".maps");

/* Per-CPU accounting counters for explicit loss detection */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MCP_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

/* Scratch state for correlating sys_enter_openat -> sys_exit_openat */
struct openat_ctx {
    char path[MAX_PATH_LEN];
    __u32 flags;
    __u8 truncated;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct openat_ctx);
} openat_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64); /* pid_tgid */
    __type(value, struct openat_ctx);
} inflight_openat SEC(".maps");

/* Scratch state for correlating sys_enter_connect -> sys_exit_connect */
struct connect_ctx {
    __u16 af_family;
    __u16 port;
    __u32 daddr_ipv4;
    __u8  daddr_ipv6[16];
    char  path[MAX_PATH_LEN];
    __u8  truncated;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct connect_ctx);
} connect_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64); /* pid_tgid */
    __type(value, struct connect_ctx);
} inflight_connect SEC(".maps");

static __always_inline void inc_stat(__u32 idx) {
    __u64 *val = bpf_map_lookup_elem(&stats, &idx);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

static __always_inline __u64 task_leader_boot_ns(struct task_struct *task) {
    return BPF_CORE_READ(task, group_leader, start_boottime);
}

static __always_inline bool is_task_enrolled(struct task_struct *task, __u32 tgid) {
    __u32 zero = 0;
    struct enroll_config *cfg = bpf_map_lookup_elem(&enroll_cfg, &zero);
    /* Pair the state read with the atomic publication after map insertion. */
    if (!cfg || __sync_val_compare_and_swap(&cfg->enrolled, ENROLL_STATE_COMPLETE,
                                           ENROLL_STATE_COMPLETE) != ENROLL_STATE_COMPLETE) {
        return false;
    }
    __u64 *expected_boot = bpf_map_lookup_elem(&target_pids, &tgid);
    if (!expected_boot || *expected_boot == 0) {
        return false;
    }
    __u64 actual_boot = task_leader_boot_ns(task);
    return actual_boot != 0 && actual_boot == *expected_boot;
}

static __always_inline bool is_current_enrolled(__u32 tgid) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    return is_task_enrolled(task, tgid);
}

static __always_inline void init_event_common(struct mcp_event *evt, __u32 type, __u64 pid_tgid) {
    evt->schema_version = MCP_EVENT_SCHEMA_VERSION;
    evt->type = type;
    evt->pid = (__u32)(pid_tgid >> 32);
    evt->tid = (__u32)pid_tgid;
    evt->uid = (__u32)bpf_get_current_uid_gid();
    evt->timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
}

static __always_inline bool match_enroll_nonce(const char *path, const struct enroll_config *cfg) {
    if (cfg->nonce_len == 0 || cfg->nonce_len >= ENROLL_PATH_LEN) {
        return false;
    }
    #pragma unroll
    for (int i = 0; i < ENROLL_PATH_LEN; i++) {
        if ((__u32)i == cfg->nonce_len) {
            return path[i] == '\0';
        }
        if (path[i] != cfg->nonce_path[i]) {
            return false;
        }
    }
    return false;
}

/* 1. Direct child lifetime enrollment in BTF raw fork tracepoint */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_process_fork, struct task_struct *parent, struct task_struct *child) {
    __u32 parent_tgid = BPF_CORE_READ(parent, tgid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);

    if (!is_task_enrolled(parent, parent_tgid)) {
        return 0;
    }

    /* CLONE_THREAD worker threads share parent->group_leader->start_boottime */
    if (child_tgid == parent_tgid) {
        return 0;
    }

    __u64 child_boot_ns = task_leader_boot_ns(child);
    if (child_boot_ns == 0) {
        inc_stat(MCP_STAT_MAP_INSERT_FAILS);
        return 0;
    }

    if (bpf_map_update_elem(&target_pids, &child_tgid, &child_boot_ns, BPF_ANY) != 0) {
        inc_stat(MCP_STAT_MAP_INSERT_FAILS);
        return 0;
    }

    struct mcp_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        inc_stat(MCP_STAT_RINGBUF_DROPS);
        return 0;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    init_event_common(evt, MCP_EVENT_FORK, pid_tgid);
    evt->pid = child_tgid;
    evt->tid = BPF_CORE_READ(child, pid);
    evt->ppid = parent_tgid;
    evt->attempt = 0;

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/* 2. Idempotent final process retirement using signal->live */
SEC("tracepoint/sched/sched_process_exit")
int handle_process_exit(struct trace_event_raw_sched_process_template *ctx) {
    (void)ctx;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);

    if (!is_current_enrolled(tgid)) {
        return 0;
    }

    /* Clean up any abandoned inflight syscall state for this thread */
    bpf_map_delete_elem(&inflight_openat, &pid_tgid);
    bpf_map_delete_elem(&inflight_connect, &pid_tgid);

    /* signal->live is decremented in do_exit() BEFORE sched_process_exit fires:
     * live > 0 means other live threads remain in the thread group. */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    int live_threads = BPF_CORE_READ(task, signal, live.counter);
    if (live_threads > 0) {
        return 0;
    }

    if (bpf_map_delete_elem(&target_pids, &tgid) != 0) {
        return 0;
    }

    struct mcp_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        inc_stat(MCP_STAT_RINGBUF_DROPS);
        return 0;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    init_event_common(evt, MCP_EVENT_EXIT, pid_tgid);
    evt->attempt = 0;

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/* 3. Track executable launches (including nonleader exec) */
SEC("tracepoint/sched/sched_process_exec")
int handle_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);

    if (!is_current_enrolled(tgid)) {
        return 0;
    }

    struct mcp_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        inc_stat(MCP_STAT_RINGBUF_DROPS);
        return 0;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    init_event_common(evt, MCP_EVENT_EXEC, pid_tgid);

    unsigned int fname_off = ctx->__data_loc_filename & 0xFFFF;
    const char *filename = (const char *)ctx + fname_off;
    long n = bpf_probe_read_kernel_str(&evt->path, sizeof(evt->path), filename);
    if (n == sizeof(evt->path)) {
        evt->truncated = 1;
    }
    evt->attempt = 0;

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/* 4. Barrier enrollment + filesystem openat entry/exit */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u32 zero = 0;

    struct enroll_config *cfg = bpf_map_lookup_elem(&enroll_cfg, &zero);
    if (!cfg) {
        return 0;
    }

    if (cfg->enrolled == ENROLL_STATE_UNENROLLED) {
        /* One-shot transactional authenticated barrier enrollment */
        __u32 uid = (__u32)bpf_get_current_uid_gid();
        if (uid != cfg->expected_uid) {
            return 0;
        }
        if (cfg->pidns_enabled) {
            struct bpf_pidns_info nsdata = {};
            if (bpf_get_ns_current_pid_tgid(cfg->pidns_dev, cfg->pidns_ino, &nsdata, sizeof(nsdata)) != 0) {
                return 0;
            }
            if (nsdata.tgid != cfg->expected_tgid) {
                return 0;
            }
        } else {
            if (tgid != cfg->expected_tgid) {
                return 0;
            }
        }

        struct openat_ctx *sc = bpf_map_lookup_elem(&openat_scratch, &zero);
        if (!sc) {
            return 0;
        }
        __builtin_memset(sc, 0, sizeof(*sc));
        const char *pathname = (const char *)ctx->args[1];
        long n = bpf_probe_read_user_str(&sc->path, ENROLL_PATH_LEN, pathname);
        if (n <= 0 || n >= ENROLL_PATH_LEN) {
            return 0;
        }
        if (!match_enroll_nonce(sc->path, cfg)) {
            return 0;
        }

        /* Phase 1: Claim enrollment slot (unenrolled -> claiming) */
        if (!__sync_bool_compare_and_swap(&cfg->enrolled, ENROLL_STATE_UNENROLLED, ENROLL_STATE_CLAIMING)) {
            return 0;
        }

        /* Phase 2: Register exact group_leader->start_boottime */
        struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
        __u64 boot_ns = task_leader_boot_ns(task);
        if (boot_ns == 0 || bpf_map_update_elem(&target_pids, &tgid, &boot_ns, BPF_NOEXIST) != 0) {
            inc_stat(MCP_STAT_MAP_INSERT_FAILS);
            bpf_map_delete_elem(&target_pids, &tgid);
            __sync_lock_test_and_set(&cfg->enrolled, ENROLL_STATE_FAILED);
            return 0;
        }

        /* Phase 3: Reserve control event BEFORE committing ENROLL_STATE_COMPLETE */
        struct mcp_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
        if (!evt) {
            inc_stat(MCP_STAT_RINGBUF_DROPS);
            bpf_map_delete_elem(&target_pids, &tgid);
            __sync_lock_test_and_set(&cfg->enrolled, ENROLL_STATE_FAILED);
            return 0;
        }
        __builtin_memset(evt, 0, sizeof(*evt));
        init_event_common(evt, MCP_EVENT_ENROLLED, pid_tgid);
        evt->pid = cfg->expected_tgid;
        evt->tid = cfg->expected_tgid;
        evt->ppid = tgid; /* Initial namespace membership key for native rollback. */
        /* Control records carry the enrolled leader's exact boot time in this slot. */
        evt->timestamp_ns = boot_ns;
        evt->attempt = 0;

        /* Commit enrollment only after both map insert and ringbuf reservation succeed */
        __sync_lock_test_and_set(&cfg->enrolled, ENROLL_STATE_COMPLETE);
        bpf_ringbuf_submit(evt, 0);
        return 0;
    }

    if (!is_current_enrolled(tgid)) {
        return 0;
    }

    struct openat_ctx *sc = bpf_map_lookup_elem(&openat_scratch, &zero);
    if (!sc) {
        return 0;
    }
    __builtin_memset(sc, 0, sizeof(*sc));

    const char *pathname = (const char *)ctx->args[1];
    sc->flags = (__u32)ctx->args[2];
    long n = bpf_probe_read_user_str(&sc->path, sizeof(sc->path), pathname);
    if (n <= 0) {
        return 0;
    }
    if (n == sizeof(sc->path)) {
        sc->truncated = 1;
    }

    if (bpf_map_update_elem(&inflight_openat, &pid_tgid, sc, BPF_ANY) != 0) {
        inc_stat(MCP_STAT_INFLIGHT_DROPS);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int handle_sys_exit_openat(struct trace_event_raw_sys_exit *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);

    if (!is_current_enrolled(tgid)) {
        return 0;
    }

    struct openat_ctx *sc = bpf_map_lookup_elem(&inflight_openat, &pid_tgid);
    if (!sc) {
        return 0;
    }

    struct mcp_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        bpf_map_delete_elem(&inflight_openat, &pid_tgid);
        inc_stat(MCP_STAT_RINGBUF_DROPS);
        return 0;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    init_event_common(evt, MCP_EVENT_OPEN, pid_tgid);
    __builtin_memcpy(evt->path, sc->path, sizeof(evt->path));
    evt->flags = sc->flags;
    evt->truncated = sc->truncated;
    evt->return_code = (int)ctx->ret;
    evt->attempt = 0;

    bpf_map_delete_elem(&inflight_openat, &pid_tgid);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/* 5. Network socket connections entry + exit (IPv4, IPv6, UNIX) */
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);

    if (!is_current_enrolled(tgid)) {
        return 0;
    }

    struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
    if (!addr) {
        return 0;
    }

    unsigned short family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), &addr->sa_family) < 0) {
        return 0;
    }
    if (family != AF_INET && family != AF_INET6 && family != AF_UNIX) {
        return 0;
    }

    __u32 zero = 0;
    struct connect_ctx *sc = bpf_map_lookup_elem(&connect_scratch, &zero);
    if (!sc) {
        return 0;
    }
    __builtin_memset(sc, 0, sizeof(*sc));
    sc->af_family = family;

    if (family == AF_INET) {
        struct sockaddr_in in4 = {};
        if (bpf_probe_read_user(&in4, sizeof(in4), addr) < 0) {
            return 0;
        }
        sc->port = __builtin_bswap16(in4.sin_port);
        sc->daddr_ipv4 = in4.sin_addr.s_addr;
    } else if (family == AF_INET6) {
        struct sockaddr_in6 in6 = {};
        if (bpf_probe_read_user(&in6, sizeof(in6), addr) < 0) {
            return 0;
        }
        sc->port = __builtin_bswap16(in6.sin6_port);
        __builtin_memcpy(sc->daddr_ipv6, &in6.sin6_addr, 16);
    } else if (family == AF_UNIX) {
        const struct sockaddr_un *un_user = (const struct sockaddr_un *)addr;
        long n = bpf_probe_read_user_str(&sc->path, sizeof(sc->path), un_user->sun_path);
        if (n == sizeof(sc->path)) {
            sc->truncated = 1;
        } else if (n == 1) {
            char first = 0;
            bpf_probe_read_user(&first, 1, un_user->sun_path);
            if (first == '\0') {
                sc->path[0] = '@';
                bpf_probe_read_user_str(&sc->path[1], sizeof(sc->path) - 1, un_user->sun_path + 1);
            }
        }
    }

    if (bpf_map_update_elem(&inflight_connect, &pid_tgid, sc, BPF_ANY) != 0) {
        inc_stat(MCP_STAT_INFLIGHT_DROPS);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int handle_sys_exit_connect(struct trace_event_raw_sys_exit *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);

    if (!is_current_enrolled(tgid)) {
        return 0;
    }

    struct connect_ctx *sc = bpf_map_lookup_elem(&inflight_connect, &pid_tgid);
    if (!sc) {
        return 0;
    }

    struct mcp_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        bpf_map_delete_elem(&inflight_connect, &pid_tgid);
        inc_stat(MCP_STAT_RINGBUF_DROPS);
        return 0;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    init_event_common(evt, sc->af_family == AF_UNIX ? MCP_EVENT_UNIX : MCP_EVENT_CONNECT, pid_tgid);
    evt->af_family = sc->af_family;
    evt->port = sc->port;
    evt->daddr_ipv4 = sc->daddr_ipv4;
    __builtin_memcpy(evt->daddr_ipv6, sc->daddr_ipv6, 16);
    __builtin_memcpy(evt->path, sc->path, sizeof(evt->path));
    evt->truncated = sc->truncated;
    evt->return_code = (int)ctx->ret;
    evt->attempt = 0;

    bpf_map_delete_elem(&inflight_connect, &pid_tgid);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}
