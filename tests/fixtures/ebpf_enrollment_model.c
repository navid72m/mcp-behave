/* State and synthetic kernel helpers for the extracted production enrollment hook. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "mcp_behave.h"

#define __u32 uint32_t
#define __u64 uint64_t
#ifndef __always_inline
#define __always_inline inline
#endif
#define BPF_NOEXIST 1

struct trace_event_raw_sys_enter { unsigned long args[6]; };
struct task_struct { uint64_t leader_start; };
struct bpf_pidns_info { uint32_t tgid; };
struct openat_ctx { char path[MAX_PATH_LEN]; };
static struct enroll_config cfg;
static struct mcp_event evt;
static struct openat_ctx scratch;
static struct task_struct task = { 123456789 };
static uint32_t uid, tgid, ns_tgid, map_key;
static int enroll_cfg, openat_scratch, target_pids, events;
static int cfg_missing, fail_map, fail_ring, ns_error;
static int writes, submitted, drops, insert_fails;
static uint64_t map_value;
static bool is_task_enrolled(struct task_struct *task, __u32 tgid);

static uint64_t bpf_get_current_uid_gid(void) { return uid; }
static uint64_t bpf_get_current_pid_tgid(void) { return (uint64_t)tgid << 32 | tgid; }
static struct task_struct *bpf_get_current_task_btf(void) { return &task; }
static uint64_t task_leader_boot_ns(struct task_struct *member) { return member->leader_start; }

static void *bpf_map_lookup_elem(int *map, void *key) {
    if (map == &enroll_cfg) return cfg_missing ? NULL : &cfg;
    if (map == &openat_scratch) return &scratch;
    if (map == &target_pids && map_value && *(uint32_t *)key == map_key) return &map_value;
    return NULL;
}

static int bpf_map_update_elem(int *map, uint32_t *key, uint64_t *value, int option) {
    assert(map == &target_pids);
    assert(option == BPF_NOEXIST);
    if (fail_map || map_value) return -1;
    writes++;
    map_key = *key;
    map_value = *value;
    return 0;
}

static int bpf_map_delete_elem(int *map, uint32_t *key) {
    if (map != &target_pids || !map_value || map_key != *key) return -1;
    map_value = 0;
    return 0;
}

static int bpf_get_ns_current_pid_tgid(uint64_t dev, uint64_t ino, struct bpf_pidns_info *info, size_t size) {
    (void)dev;
    (void)ino;
    assert(size == sizeof(*info));
    info->tgid = ns_tgid;
    return ns_error;
}

static long bpf_probe_read_user_str(void *dest, int size, const char *src) {
    snprintf(dest, size, "%s", src);
    return strlen(dest) + 1;
}

static void *bpf_ringbuf_reserve(int *map, size_t size, int flags) {
    assert(map == &events && size == sizeof(evt) && flags == 0);
    assert(!is_task_enrolled(&task, tgid));
    return fail_ring ? NULL : &evt;
}

static void bpf_ringbuf_submit(struct mcp_event *event, int flags) {
    assert(flags == 0 && event->timestamp_ns == task.leader_start);
    assert(is_task_enrolled(&task, tgid));
    submitted++;
}

static void init_event_common(struct mcp_event *event, int type, uint64_t identity) {
    (void)identity;
    event->type = type;
}

static void inc_stat(int key) {
    if (key == MCP_STAT_RINGBUF_DROPS) drops++;
    if (key == MCP_STAT_MAP_INSERT_FAILS) insert_fails++;
}
