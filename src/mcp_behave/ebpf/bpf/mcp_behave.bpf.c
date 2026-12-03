// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 mcp-behave contributors
 *
 * mcp_behave.bpf.c - Linux eBPF kernel program for auditing MCP servers.
 *
 * Captures process lifecycle, network connections (IPv4/IPv6/UNIX), and
 * filesystem openat (entry + exit return code) at the Linux kernel boundary
 * using CO-RE tracepoints and a bounded ring buffer.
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

/* Hash map tracking the target MCP server TGID (init_pid_ns) and its child processes.
 * Value is expected start_boottime tick (0 for kernel-forked descendants). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u64);
} target_pids SEC(".maps");

/* Namespace-scoped initial PID registration (handles Docker/container PID namespaces) */
struct pidns_config {
    __u64 dev;
    __u64 ino;
    __u64 tick_ns;
    __u8  enabled;
    __u8  _pad[7];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct pidns_config);
} pidns_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u64);
} target_ns_pids SEC(".maps");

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

static __always_inline bool start_tick_matches(__u64 expected_tick, struct pidns_config *cfg) {
    if (expected_tick == 0 || !cfg || cfg->tick_ns == 0) {
        return true;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    __u64 boot_ns = BPF_CORE_READ(task, start_boottime);
    __u64 actual_tick = boot_ns / cfg->tick_ns;
    /* Allow +/-1 tick tolerance for integer rounding between /proc/stat and start_boottime */
    return (actual_tick >= expected_tick - 1) && (actual_tick <= expected_tick + 1);
}

static __always_inline bool is_target_process(__u32 tgid) {
    __u32 zero = 0;
    struct pidns_config *cfg = bpf_map_lookup_elem(&pidns_cfg, &zero);

    __u64 *tracked = bpf_map_lookup_elem(&target_pids, &tgid);
    if (tracked != NULL) {
        return start_tick_matches(*tracked, cfg);
    }

    if (!cfg || !cfg->enabled) {
        return false;
    }

    struct bpf_pidns_info nsdata = {};
    if (bpf_get_ns_current_pid_tgid(cfg->dev, cfg->ino, &nsdata, sizeof(nsdata)) == 0) {
        __u32 ns_tgid = nsdata.tgid;
        __u64 *ns_expected = bpf_map_lookup_elem(&target_ns_pids, &ns_tgid);
        if (ns_expected != NULL) {
            if (!start_tick_matches(*ns_expected, cfg)) {
                return false;
            }
            /* Promote init-ns TGID into target_pids with bound start_boottime tick */
            __u64 exp = *ns_expected;
            bpf_map_update_elem(&target_pids, &tgid, &exp, BPF_ANY);
            return true;
        }
    }
    return false;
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

/* 1. Track process tree propagation across forks */
SEC("tracepoint/sched/sched_process_fork")
int handle_process_fork(struct trace_event_raw_sched_process_fork *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 parent_tgid = (__u32)(pid_tgid >> 32);
    __u32 parent_tid = ctx->parent_pid;
    __u32 child_pid = ctx->child_pid;

    if (!is_target_process(parent_tgid) && !is_target_process(parent_tid)) {
        return 0;
    }

    __u64 zero_tick = 0;
    if (bpf_map_update_elem(&target_pids, &child_pid, &zero_tick, BPF_ANY) != 0) {
        inc_stat(MCP_STAT_MAP_INSERT_FAILS);
    }

    struct mcp_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        inc_stat(MCP_STAT_RINGBUF_DROPS);
        return 0;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    init_event_common(evt, MCP_EVENT_FORK, pid_tgid);
    evt->pid = child_pid;
    evt->ppid = parent_tgid;
    evt->attempt = 0;

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/* 2. Track process exits and clean up target_pids + inflight correlation maps */
SEC("tracepoint/sched/sched_process_exit")
int handle_process_exit(struct trace_event_raw_sched_process_template *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u32 tid = (__u32)pid_tgid;

    if (!is_target_process(tgid) && !is_target_process(tid)) {
        return 0;
    }

    /* Clean up any abandoned inflight syscall state for this thread */
    bpf_map_delete_elem(&inflight_openat, &pid_tgid);
    bpf_map_delete_elem(&inflight_connect, &pid_tgid);

    /* signal->live is decremented in do_exit() BEFORE trace_sched_process_exit fires:
     * live_threads > 0 means other live threads remain; <= 0 means last live thread exited. */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    int live_threads = BPF_CORE_READ(task, signal, live.counter);
    if (live_threads > 0) {
        if (tid != tgid) {
            bpf_map_delete_elem(&target_pids, &tid);
        }
        return 0;
    }
    if (tid != tgid) {
        bpf_map_delete_elem(&target_pids, &tid);
    }
    bpf_map_delete_elem(&target_pids, &tgid);
    __u32 zero = 0;
    struct pidns_config *cfg = bpf_map_lookup_elem(&pidns_cfg, &zero);
    if (cfg && cfg->enabled) {
        struct bpf_pidns_info nsdata = {};
        if (bpf_get_ns_current_pid_tgid(cfg->dev, cfg->ino, &nsdata, sizeof(nsdata)) == 0) {
            __u32 ns_tgid = nsdata.tgid;
            bpf_map_delete_elem(&target_ns_pids, &ns_tgid);
        }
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

/* 3. Track executable launches (sched_process_exec) */
SEC("tracepoint/sched/sched_process_exec")
int handle_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);

    if (!is_target_process(tgid)) {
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

/* 4. Track filesystem openat entry + exit (to capture return_code) */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);

    if (!is_target_process(tgid)) {
        return 0;
    }

    __u32 zero = 0;
    struct openat_ctx *sc = bpf_map_lookup_elem(&openat_scratch, &zero);
    if (!sc) {
        return 0;
    }
    __builtin_memset(sc, 0, sizeof(*sc));

    const char *pathname = (const char *)ctx->args[1];
    sc->flags = (__u32)ctx->args[2];
    long n = bpf_probe_read_user_str(&sc->path, sizeof(sc->path), pathname);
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

    if (!is_target_process(tgid)) {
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

/* 5. Track network socket connections entry + exit (IPv4, IPv6, UNIX) */
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);

    if (!is_target_process(tgid)) {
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
            /* Possible abstract Unix domain socket (leading NUL byte) */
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

    if (!is_target_process(tgid)) {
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
