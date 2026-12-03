# Experimental eBPF Backend — Release Qualification Matrix

- **Branch:** `dev/ebpf-experimental`
- **Starting Baseline:** `dd99dc2f61687a16d62412896e70fe937f89d960` (tree `67cdae9ed6af77e1fb383cbc694060e8251e58f4`)
- **Protected `main`:** `761289a3847fde9929049b3e6d556604eeaad151`

| ID | Requirement | Evidence | Relevant Source | Relevant Tests | Status | Blocks Experimental Release? |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| **A1** | Branch, commit, tree, clean tree, `main` unchanged | Verified `git rev-parse`, `git status` | `git` | — | **PASS** | Yes |
| **A2** | Clean reproducible CO-RE build from source | `make -C src/mcp_behave/ebpf clean all` | `src/mcp_behave/ebpf/Makefile` | `tests/test_ebpf.py` | **PASS** | Yes |
| **B1** | Target PID authorization (`getuid() != 0` owns `/proc/<pid>`, `pid > 1`) | Rejected `--pid 1` as `nobody` (`pid1_rc=1`) | `src/mcp_behave/ebpf/collector.c` | Real-kernel `nobody` test | **PASS** | Yes |
| **B2** | Trusted BPF object boundary (`O_NOFOLLOW`, `fstat`, non-writable, `st_uid == 0` non-root, `bpf_object__open_mem`) | Rejected symlink (`rc=2`), `0666` (`rc=1`), non-root obj (`rc=1`) | `src/mcp_behave/ebpf/collector.c` | `tests/test_ebpf_release_qual.py` | **PASS** | Yes |
| **B3** | Post-attach privilege drop (`PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, `capset=0`) | Verified `/proc/<pid>/status` (`CapEff=0`, `NoNewPrivs=1`) | `src/mcp_behave/ebpf/collector.c` | M7 Phase B Linux check | **PASS** | Yes |
| **B4** | Recovery PID-reuse guard (`_target_identity is not None`) | Fixed `wrap_monitor.py:472` | `src/mcp_behave/ebpf/wrap_monitor.py` | `tests/test_ebpf_release_qual.py` | **PASS** | Yes |
| **B5** | `is_ebpf_supported()` supports `CAP_BPF+CAP_PERFMON` without root Python proxy | Updated `loader.py`; tested `CapEff` + `nobody` fail-closed | `src/mcp_behave/ebpf/loader.py` | `tests/test_ebpf_release_qual.py` | **PASS** | Yes |
| **C1** | Pre-exec barrier, readiness gate, fail-closed startup, bounded timeouts | Reviewed `barrier.c`, `wrap_monitor.py`, `probe.py` | `barrier.c`, `wrap_monitor.py`, `probe.py` | `tests/test_ebpf.py` | **PASS** | Yes |
| **C2** | Kernel tracepoints, thread/process lifecycle, bounded maps, loss counters | M7 Phase C (`pthread_exit`, `rapid_churn`, `nonleader_exec`, `multithreaded_fork`) | `src/mcp_behave/ebpf/bpf/mcp_behave.bpf.c` | `tests/ebpf_m7_identity_validation.py` | **PASS** | Yes |
| **C3** | Collector epoll/eventfd, NDJSON framing, `O_NOFOLLOW \| O_CLOEXEC` `--out`, final stats | Hardened `--out` open in `collector.c` | `src/mcp_behave/ebpf/collector.c` | `tests/ebpf_m7_adversarial.py` | **PASS** | Yes |
| **C4** | Monotonic attribution, ambiguity, evicted-overlap invariant | `attribution.py` + `test_ebpf_m7_attribution.py` | `src/mcp_behave/attribution.py` | `tests/test_ebpf_m7_attribution.py` | **PASS** | Yes |
| **C5** | Runtime crash, recovery budget, malformed telemetry, gap permanence | `test_ebpf_release_qual.py` + `ebpf_m7_adversarial.py` | `wrap_monitor.py`, `wrap.py` | `tests/test_ebpf_release_qual.py`, `tests/ebpf_m7_adversarial.py` | **PASS** | Yes |
| **D1** | 10-rep paired benchmark on hardened candidate | `linux_release_qual_10rep.json` (`11,837.4` conc RPS, `2.750 ms` P95, `3.524 ms` P99) | `benchmarks/bench_ebpf_m6.py` | — | **PASS** | Yes |
| **E1** | Native `x86_64` Linux validation | Apple Silicon host only; no native `x86_64` host available | `src/mcp_behave/ebpf/Makefile` | — | **BLOCKED** | Scope-restrict (`aarch64` only) or defer |
| **F1** | 2-hour (`7,200s`) mixed-workload soak | 30m (`1,800s`) soak passed (`73,945` calls); 2h harness smoke-tested (`15s`); 7,200s not run due to session time limit | `benchmarks/soak_ebpf_m7_2h_mixed.py` | — | **NOT TESTED** (7,200s) | Yes for full 2h gate |
| **G1** | Clean wheel packaging (no host ELF/BPF in `py3-none-any`) & clean-venv install | Excluded `ebpf/build/**` in `pyproject.toml`; 5/5 clean-venv smoke tests passed | `pyproject.toml`, `loader.py` | Clean-venv install test | **PASS** | Yes |
| **G2** | Full macOS & Linux regression suites on final candidate | Executed in Phase I | `tests/` | `pytest -q` | **PASS** | Yes |
| **H1** | User-facing experimental eBPF docs & disclaimers | Created `docs/experimental-ebpf.md` | `docs/experimental-ebpf.md` | — | **PASS** | Yes |
| **I1** | Frozen candidate, checksums, independent review handoff | Created `release-qualification-report.md` & `independent-review-handoff.md` | `docs/research/ebpf/` | — | **PASS** | Yes |
