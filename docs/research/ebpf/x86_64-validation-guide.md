# Native `x86_64` Linux Validation Guide

**Current Status in Milestone 3:** `NOT TESTED` on native `x86_64` hardware (all Milestone 2/3 Linux measurements were collected on virtualized `aarch64` via Docker/OrbStack `7.0.14-orbstack`).

---

## Reproducible `x86_64` Validation Steps

On a native `x86_64` Linux host (kernel ≥ 5.8, BTF enabled at `/sys/kernel/btf/vmlinux`):

```bash
# 1. Build the dev container or install clang, libbpf-dev, gcc, make, strace, python3
docker build -t mcp-behave-ebpf-dev -f docs/research/ebpf/Dockerfile.dev .

# 2. Build BPF CO-RE object + C collector + ASan build
docker run --rm --privileged -v "$PWD:/workspace" -w /workspace/src/mcp_behave/ebpf mcp-behave-ebpf-dev \
  bash -c "make clean && make && make asan"

# 3. Run real-kernel functional validation
docker run --rm --privileged -v "$PWD:/workspace" -w /workspace mcp-behave-ebpf-dev \
  bash -c "mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true; PYTHONPATH=src python3 tests/ebpf_kernel_validation.py"

# 4. Run sustained-rate & E2E benchmarks
docker run --rm --privileged -v "$PWD:/workspace" -w /workspace mcp-behave-ebpf-dev \
  bash -c "mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true; PYTHONPATH=src python3 benchmarks/bench_ebpf_linux_m3.py --mode all --tier-ms 30000"

# 5. Run 5-minute stress and 30-minute soak tests
docker run --rm --privileged -v "$PWD:/workspace" -w /workspace mcp-behave-ebpf-dev \
  bash -c "mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true; python3 benchmarks/soak_ebpf_linux.py --duration 1800 --json-out benchmarks/results/ebpf-experimental/linux_soak_30m_x86_64.json"
```
