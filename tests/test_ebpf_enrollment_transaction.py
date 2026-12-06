"""Execute the current enrollment hook with isolated kernel-helper failures."""
from pathlib import Path
import shutil
import subprocess

import pytest


CASES = r"""
enum test_case { SUCCESS, WRONG_UID, WRONG_TGID, NO_CONFIG, MAP_FAILURE,
                 RING_FAILURE, WRONG_NS_TGID, WRONG_NONCE, NO_NS_MATCH };
static void run(enum test_case kind) {
    memset(&cfg, 0, sizeof(cfg));
    cfg.expected_uid = 1000;
    cfg.expected_tgid = 42;
    strcpy(cfg.nonce_path, "/mcpb_enroll_0123456789abcdef0123456789abcdef");
    cfg.nonce_len = strlen(cfg.nonce_path);
    uid = kind == WRONG_UID ? 1001 : 1000;
    tgid = kind == WRONG_TGID ? 43 : 42;
    cfg_missing = kind == NO_CONFIG;
    fail_map = kind == MAP_FAILURE;
    fail_ring = kind == RING_FAILURE;
    cfg.pidns_enabled = kind == WRONG_NS_TGID || kind == NO_NS_MATCH;
    ns_tgid = kind == WRONG_NS_TGID ? 43 : 42;
    ns_error = kind == NO_NS_MATCH ? -1 : 0;
    writes = submitted = drops = insert_fails = 0;
    map_value = 0;
    struct trace_event_raw_sys_enter ctx = {0};
    ctx.args[1] = (unsigned long)(kind == WRONG_NONCE ?
        "/mcpb_enroll_ffffffffffffffffffffffffffffffff" : cfg.nonce_path);

    handle_sys_enter_openat(&ctx);
    handle_sys_enter_openat(&ctx); /* Replay same nonce and same authenticated identity. */
    if (kind == SUCCESS) {
        assert(cfg.enrolled == ENROLL_STATE_COMPLETE);
        assert(writes == 1 && submitted == 1 && is_task_enrolled(&task, tgid));
        struct task_struct different_lifetime = { task.leader_start + 1 };
        assert(!is_task_enrolled(&different_lifetime, tgid));
        assert(bpf_map_delete_elem(&target_pids, &tgid) == 0);
        assert(!is_task_enrolled(&task, tgid));
    } else {
        assert(submitted == 0 && !map_value && !is_task_enrolled(&task, tgid));
        if (kind == MAP_FAILURE) {
            assert(cfg.enrolled == ENROLL_STATE_FAILED && insert_fails == 1 && writes == 0);
        } else if (kind == RING_FAILURE) {
            assert(cfg.enrolled == ENROLL_STATE_FAILED && drops == 1 && writes == 1);
        } else {
            assert(cfg.enrolled == ENROLL_STATE_UNENROLLED && writes == 0);
        }
    }
}
int main(void) {
    for (int i = SUCCESS; i <= NO_NS_MATCH; ++i) run(i);
}
"""


def test_enrollment_predicates_transaction_and_exact_lifetime(tmp_path):
    cc = shutil.which("cc")
    if cc is None:
        pytest.skip("BPF helper failure injection requires a C compiler")
    here = Path(__file__).resolve().parent
    bpf = here.parent / "src/mcp_behave/ebpf/bpf"
    source = (bpf / "mcp_behave.bpf.c").read_text()
    membership = source[source.index("static __always_inline bool is_task_enrolled"):
                        source.index("static __always_inline bool is_current_enrolled")]
    nonce = source[source.index("static __always_inline bool match_enroll_nonce"):
                   source.index("/* 1. Direct child")]
    start = source.index("int handle_sys_enter_openat(")
    enrollment = source[start:source.index("    if (!is_current_enrolled(tgid))", start)]
    fixture = (here / "fixtures/ebpf_enrollment_model.c").read_text()
    combined = tmp_path / "enrollment.c"
    combined.write_text(fixture + membership + nonce + enrollment + "return 0;\n}\n" + CASES)
    executable = tmp_path / "enrollment"
    subprocess.run([cc, "-O2", "-I", str(bpf), str(combined), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True, timeout=5)
