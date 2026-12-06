/* SPDX-License-Identifier: MIT
 * Header definitions for mcp-behave Linux eBPF runtime tracer.
 */
#ifndef __MCP_BEHAVE_BPF_H__
#define __MCP_BEHAVE_BPF_H__

#define MCP_EVENT_SCHEMA_VERSION 1
#define TASK_COMM_LEN 16
#define MAX_PATH_LEN  256
#define ENROLL_PATH_LEN 64

/* Transactional enrollment states for enroll_config.enrolled */
#define ENROLL_STATE_UNENROLLED 0ULL
#define ENROLL_STATE_CLAIMING   1ULL
#define ENROLL_STATE_COMPLETE   2ULL
#define ENROLL_STATE_FAILED     3ULL

/* Event types */
enum mcp_event_type {
    MCP_EVENT_EXEC     = 1,
    MCP_EVENT_FORK     = 2,
    MCP_EVENT_OPEN     = 3,
    MCP_EVENT_CONNECT  = 4,
    MCP_EVENT_UNIX     = 5,
    MCP_EVENT_EXIT     = 6,
    MCP_EVENT_ENROLLED = 7,
};

struct enroll_config {
    unsigned long long pidns_dev;
    unsigned long long pidns_ino;
    unsigned long long enrolled;
    unsigned int       expected_tgid;
    unsigned int       expected_uid;
    unsigned char      pidns_enabled;
    unsigned char      nonce_len;
    unsigned char      _pad[6];
    char               nonce_path[ENROLL_PATH_LEN];
};

/* Kernel-side accounting indices in stats map */
enum mcp_stat_idx {
    MCP_STAT_RINGBUF_DROPS    = 0,
    MCP_STAT_MAP_INSERT_FAILS = 1,
    MCP_STAT_INFLIGHT_DROPS   = 2,
    MCP_STAT_MAX              = 4,
};

/* Unified event record emitted through BPF ring buffer (v1, 8-byte aligned, 344 bytes) */
struct mcp_event {
    unsigned int       schema_version;      /* offset 0:  MCP_EVENT_SCHEMA_VERSION (1) */
    unsigned int       type;                /* offset 4:  enum mcp_event_type */
    unsigned int       pid;                 /* offset 8:  Process ID (TGID) */
    unsigned int       tid;                 /* offset 12: Kernel Thread ID */
    unsigned int       ppid;                /* offset 16: Parent Process ID (TGID) */
    unsigned int       uid;                 /* offset 20: User ID */
    unsigned long long timestamp_ns;        /* offset 24: Kernel monotonic time (ktime_get_ns) */
    char               comm[TASK_COMM_LEN]; /* offset 32: Process command name */
    char               path[MAX_PATH_LEN];  /* offset 48: Path or binary name */
    unsigned int       flags;               /* offset 304: Open flags or status */
    unsigned short     af_family;           /* offset 308: AF_INET, AF_INET6, AF_UNIX */
    unsigned short     port;                /* offset 310: Destination port (host byte order) */
    unsigned int       daddr_ipv4;          /* offset 312: Destination IPv4 address (net order) */
    unsigned char      daddr_ipv6[16];      /* offset 316: Destination IPv6 address (net order) */
    int                return_code;         /* offset 332: Syscall return value (0 if attempt=1) */
    unsigned char      attempt;             /* offset 336: 1 = entry/attempt, 0 = exit/outcome */
    unsigned char      truncated;           /* offset 337: 1 if path/sun_path hit MAX_PATH_LEN */
    unsigned char      _pad[6];             /* offset 338..344: explicit alignment padding */
};

#ifndef __VMLINUX_H__
#include <stddef.h>
_Static_assert(sizeof(struct mcp_event) == 344, "struct mcp_event must be 344 bytes");
_Static_assert(offsetof(struct mcp_event, schema_version) == 0, "schema_version offset");
_Static_assert(offsetof(struct mcp_event, type) == 4, "type offset");
_Static_assert(offsetof(struct mcp_event, pid) == 8, "pid offset");
_Static_assert(offsetof(struct mcp_event, tid) == 12, "tid offset");
_Static_assert(offsetof(struct mcp_event, ppid) == 16, "ppid offset");
_Static_assert(offsetof(struct mcp_event, uid) == 20, "uid offset");
_Static_assert(offsetof(struct mcp_event, timestamp_ns) == 24, "timestamp_ns offset");
_Static_assert(offsetof(struct mcp_event, comm) == 32, "comm offset");
_Static_assert(offsetof(struct mcp_event, path) == 48, "path offset");
_Static_assert(offsetof(struct mcp_event, flags) == 304, "flags offset");
_Static_assert(offsetof(struct mcp_event, af_family) == 308, "af_family offset");
_Static_assert(offsetof(struct mcp_event, port) == 310, "port offset");
_Static_assert(offsetof(struct mcp_event, daddr_ipv4) == 312, "daddr_ipv4 offset");
_Static_assert(offsetof(struct mcp_event, daddr_ipv6) == 316, "daddr_ipv6 offset");
_Static_assert(offsetof(struct mcp_event, return_code) == 332, "return_code offset");
_Static_assert(offsetof(struct mcp_event, attempt) == 336, "attempt offset");
_Static_assert(offsetof(struct mcp_event, truncated) == 337, "truncated offset");
#endif

#endif /* __MCP_BEHAVE_BPF_H__ */
