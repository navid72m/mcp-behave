# Independent Review Handoff — Experimental eBPF Backend

- **Development Branch:** `dev/ebpf-experimental`
- **Starting Milestone 7 Baseline:** `dd99dc2f61687a16d62412896e70fe937f89d960` (tree `67cdae9ed6af77e1fb383cbc694060e8251e58f4`)
- **Protected `main` Baseline:** `761289a3847fde9929049b3e6d556604eeaad151`

## 1. Security-Sensitive Changes Since `dd99dc2`

- `src/mcp_behave/ebpf/collector.c`: `O_NOFOLLOW | O_CLOEXEC` + `fstat` + `S_IWGRP|S_IWOTH` + `st_uid == 0` (non-root/setuid) + `bpf_object__open_mem()` eliminating symlink/TOCTOU BPF object substitution; non-root `--pid` `/proc/<pid>` UID ownership check; `O_NOFOLLOW | O_CLOEXEC` `--out` open.
- `src/mcp_behave/ebpf/wrap_monitor.py`: Require `self._target_identity is not None` before recovery reattach.
- `src/mcp_behave/ebpf/loader.py`: `CapEff` + `security.capability` xattr recognition in `is_ebpf_supported()`.
- `pyproject.toml`: Exclude `src/mcp_behave/ebpf/build/**` from wheel and sdist packages.
- `docs/adr/ADR-F-privileged-launcher.md`: Updated privilege boundary, implemented controls, assumptions, and same-UID limitations.
- `docs/experimental-ebpf.md`: User-facing experimental eBPF documentation and disclaimers.
- `tests/test_ebpf_release_qual.py`: Regression tests for recovery identity guard, `CapEff` detection, symlink/world-writable `--bpf-obj` rejection, malformed NDJSON `loss_status`, and recovery-budget exhaustion.

## 2. Candidate Wheel Artifact

- `mcp_behave-0.7.0-py3-none-any.whl`: `246,412` bytes, SHA-256 `37117fa697a818807cab9dfde0177435e987354699c14a1bc7bdf7fe5b45610f` (verified clean of `ebpf/build/` ELF/BPF artifacts).

## 3. Reproduction Commands for Independent Reviewer

```bash
# 1. Build CO-RE eBPF artifacts on Linux (>=5.8, BTF, clang, gcc, libbpf-dev)
make -C src/mcp_behave/ebpf clean all

# 2. Run full regression suite
PYTHONPATH=src pytest -q

# 3. Run 10-rep paired benchmark
PYTHONPATH=src python3 benchmarks/bench_ebpf_m6.py

# 4. Run 2-hour (7,200s) mixed-workload operational soak
PYTHONPATH=src python3 benchmarks/soak_ebpf_m7_2h_mixed.py --duration 7200 --sample-interval 60
```

## 4. Open Questions & Remaining Blockers for Reviewer / Owner

1. **Native `x86_64` qualification:** Must be executed on a native `x86_64` Linux host before claiming `x86_64` support (currently `NOT TESTED`).
2. **2-hour (`7,200s`) soak:** Must be executed standalone (only `1,800s` soak + `15s` mixed-harness smoke test completed in-session).
3. **Distribution scope:** Confirm whether the first public experimental release should be documented as `aarch64`-qualified only, or held until `x86_64` + `7,200s` soak complete.
