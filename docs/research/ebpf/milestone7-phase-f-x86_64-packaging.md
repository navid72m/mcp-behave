# Milestone 7 Phase F — Native `x86_64` Validation Status & Experimental Packaging Guide

- **Branch:** `dev/ebpf-experimental`
- **Start Commit:** `2d50c65846d337cb01d33833483fe651c25ef532`

## 1. Native `x86_64` Validation Status

- **Status:** **`NOT TESTED`**
- **Reason:** All development and container validation in Milestone 7 ran on Apple Silicon (`arm64` macOS host + `aarch64` Linux VM via OrbStack, `Linux 7.0.14-orbstack-00380-ga7e0a2dc9535`). No native `x86_64` Linux host or KVM instance was available in this environment.
- **Portability Note:** `src/mcp_behave/ebpf/Makefile` maps `uname -m` `x86_64` -> `__TARGET_ARCH_x86` and compiles with CO-RE (`vmlinux.h` generated from `/sys/kernel/btf/vmlinux`), but syscall register/tracepoint behavior and throughput on native `x86_64` hardware remain unverified until executed on `x86_64`.

## 2. Standalone `x86_64` Release Qualification Procedure

Run the following on a native `x86_64` Linux host (kernel >= 5.15, `/sys/kernel/btf/vmlinux` present, `tracefs` mounted at `/sys/kernel/tracing`, `clang`, `gcc`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, Python 3.12):

```bash
# 1. Build CO-RE eBPF object, collector, and pre-exec barrier
make -C src/mcp_behave/ebpf clean all

# 2. Run full Linux regression suite (requires CAP_BPF+CAP_PERFMON or privileged test env)
PYTHONPATH=src pytest -q

# 3. Run M7 Phase C thread/process identity & capacity validation
PYTHONPATH=src python3 tests/ebpf_m7_identity_validation.py

# 4. Run M7 Phase E adversarial burst & fault-injection recovery test
PYTHONPATH=src python3 tests/ebpf_m7_adversarial.py

# 5. Run 10-repetition paired wrap benchmark
PYTHONPATH=src python3 benchmarks/bench_ebpf_m6.py

# 6. Run 30-minute (or 2-hour) integrated soak
PYTHONPATH=src python3 benchmarks/soak_ebpf_m7_30m.py --duration 1800 --sample-interval 60
```

## 3. Experimental Packaging & Installation Architecture

- **Default Stable Behavior:** `mcp-behave` continues to default to `--tracer auto` (interposition `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`). The experimental eBPF backend is opt-in via `--tracer ebpf` on Linux only.
- **Native Build Artifacts (`src/mcp_behave/ebpf/build/`):**
  - `mcp_behave.bpf.o`: CO-RE eBPF bytecode (`-target bpf -D__TARGET_ARCH_<arch>`).
  - `mcp-behave-ebpf-collector`: C `libbpf` ring-buffer collector (`-O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -lbpf -lelf -lz`).
  - `mcp-behave-ebpf-barrier`: Pre-`exec` synchronization helper holding target execution until `{"ready":true}` and `tracked_pids` registration complete.
  - `asan` target (`make -C src/mcp_behave/ebpf asan`): AddressSanitizer/UBSan build for CI/QA.
- **Privilege Deployment (`ADR-F`):**
  - Recommended production packaging: install `mcp-behave-ebpf-collector` with `CAP_BPF + CAP_PERFMON` (Linux >= 5.8) and read access to `/sys/kernel/tracing`, keeping the MCP server under a separate unprivileged UID.
  - Unprivileged hosts without BPF capabilities fail closed (`startup_failed`) and never silently downgrade `--tracer ebpf`.
