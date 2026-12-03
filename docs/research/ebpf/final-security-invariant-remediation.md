# Final Security Invariant Remediation Report — Experimental eBPF Backend

- **Branch:** `dev/ebpf-experimental`
- **Previous Rejected Candidate:** `f1a38a42af9c3d24420ff0a31ff726559f74e4bb` (tree `d62702e9bb3725f863c756da3f365d398dd7f0cb`)
- **Protected `main`:** `761289a3847fde9929049b3e6d556604eeaad151`

---

## 1. Verdict
**`READY FOR INDEPENDENT REMEDIATION REVIEW`**

## 2. Invariant-Based Remediation Matrix

| Invariant | Source References | Defect Reproduced | Design Decision & Fix | Regression Test | Real-Kernel Evidence | Remaining Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **B — Process identity & authorization lifetime** | `mcp_behave.bpf.c`, `collector.c`, `wrap_monitor.py` | Bare PID + `signal->nr_threads` counted unreaped zombies; no kernel `start_boottime` binding or post-insert re-check | Bound `target_pids`/`target_ns_pids` (`__u64`) to `task->start_boottime / tick_ns` (`pidns_cfg.tick_ns`); added `--target-starttime` + post-insert re-verification in `collector.c`; switched `handle_process_exit` to `signal->live.counter > 0` | `tests/ebpf_m7_identity_validation.py`, `tests/test_ebpf_release_qual.py` | `starttime_mismatch_rc=1` (`PID reuse`), `identity OK` (`pthread_exit`, `rapid_churn`, `nonleader_exec`, `multithreaded_fork`) | Same-UID diagnostic scope only; nested PID namespaces rejected explicitly |
| **C — Collector lifecycle ownership** | `wrap_monitor.py` (`_spawn_collector`, `_reap_proc`) | Cancelling `_spawn_collector()` during readiness orphaned the collector subprocess (`PID 86125` alive + `BaseSubprocessTransport` warning) | Assigned `self._proc = proc` immediately after `create_subprocess_exec`, wrapped readiness in `try...except BaseException`, and reaped/closed streams via bounded `_reap_proc()` | `tests/test_ebpf_invariant_repro.py::test_repro_c_spawn_collector_cancellation_orphans_subprocess` | Verified clean reap + 0 warnings | — |
| **D — Final telemetry reconciliation** | `wrap_monitor.py`, `wrap.py`, `benchmarks/soak_ebpf_m7_2h_mixed.py` | (1) `stderr` shutdown stats arriving before `stdout` final event caused `loss_status="unknown"`; (2) `wrap.py` omitted final `os_tracing` health on `known_zero`; (3) soak harness treated `shutdown_reconciled` as optional | Deferred `_reconcile_generation_shutdown()` until after both `_reader_task` and `_stderr_task` complete; `wrap.py` always emits final `os_tracing` health; soak harness requires `loss_status=="known_zero"`, `total_loss_known=True`, `known_min_loss==0`, `shutdown_reconciled=True`, `stats_ok=True`, `drain_ok=True`, `events_delivered==events_received>0` | `tests/test_ebpf_invariant_repro.py::test_repro_d_*`, `tests/test_harness_closure.py` (14/14) | `soak_ebpf_m7_2h_mixed.py --duration 15` (`qualification_passed=True`, `4263==4263`, `known_zero`) | Full 7,200s soak & native `x86_64` privileged run remain external gates |
| **E — Audit integration (`--out -`)** | `src/mcp_behave/ebpf/loader.py` (`EbpfCollector`) | Non-root `EbpfCollector.start()` passed `--out <tmpfile>`, rejected by protected `collector` | Always pass `--out -` (`stdout=PIPE`) and drain via background thread; pass `--target-starttime` when readable; close streams/temp files on failure | `tests/test_ebpf_invariant_repro.py::test_repro_e_audit_collector_passes_out_file_as_nonroot` | Verified `--out -` transport contract | — |
| **F — Protected deployment** | `src/mcp_behave/ebpf/loader.py` (`find_ebpf_artifacts`), `docs/research/ebpf/protected-deployment.md` | `find_ebpf_artifacts()` only checked package `build/` | `find_ebpf_artifacts()` prefers `/usr/local/libexec/mcp-behave/mcp-behave-ebpf-collector` + `/etc/mcp-behave/ebpf/mcp_behave.bpf.o` | `docs/research/ebpf/protected-deployment.md` | — | Requires admin `install` + `setcap` on target host |

## 3. Full Validation Summary

- **macOS (`.venv/bin/pytest -q`):** **`660 passed, 3 skipped`** in `68.78s`.
- **Linux `aarch64` non-root (`nobody`, `/opt/venv/bin/pytest -q`):** **`655 passed, 8 skipped, 1 warning`** in `58.96s` (`test_harness_closure.py` 14/14 passed).
- **Real-kernel Linux `aarch64` (`mcp-behave-ebpf-dev`):** `ebpf_m7_identity_validation.py` passed, `ebpf_m7_adversarial.py` passed, `soak_ebpf_m7_2h_mixed.py --duration 15` passed (`qualification_passed=True`, `2,163` calls, `0` errors, `4,263` events reconciled).
