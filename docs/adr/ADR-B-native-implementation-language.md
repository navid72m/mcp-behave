# ADR-B: Native Implementation Language for eBPF Collector

- **Status:** Accepted (Experimental Scope Only — Milestone 3)
- **Date:** 2026-12-02
- **Branch:** `dev/ebpf-experimental`

---

## Context

To load `mcp_behave.bpf.o`, attach tracepoints, manage `target_pids` and namespace configuration, and consume `BPF_MAP_TYPE_RINGBUF` events, `mcp-behave` needs a native userspace collector. **C is retained as the experimental implementation language; this ADR is NOT an irreversible production decision.**

---

## Alternatives Evaluated

*Note: Unmeasured Rust (`libbpf-rs`, `Aya`) metrics below are engineering hypotheses, not benchmarked measurements.*

| Criterion | Option A: C eBPF + C Userspace (`libbpf`) | Option B: C eBPF + Rust Userspace (`libbpf-rs`) | Option C: Rust eBPF + Rust Userspace (`Aya`) |
|---|---|---|---|
| **Kernel-side instruction complexity** | Standard `clang -target bpf -O2` (CO-RE) *(observed)* | Identical to Option A (reuses `mcp_behave.bpf.c`) *(hypothesis)* | Rust `aya-bpf` LLVM BPF backend *(hypothesis: different verifier patterns, smaller CO-RE corpus)* |
| **Userspace event throughput** | Direct C `ring_buffer__poll()` *(to be isolated and measured in Milestone 3 bottleneck profiling; not inferred from short target execution)* | Thin Rust FFI over `libbpf` `ring_buffer__poll()` *(hypothesis)* | Pure-Rust ringbuf consumer *(hypothesis)* |
| **Memory safety** | Manual C memory management; mitigated in experimental builds via `-Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong` and ASan/UBSan testing | Safe Rust userspace around `libbpf` FFI *(hypothesis)* | Safe Rust userspace; `unsafe` confined to eBPF probe pointer reads *(hypothesis)* |
| **Concurrency safety** | Single-threaded `ring_buffer__poll()` loop in collector; avoids multi-thread C races | `Send`/`Sync` enforced by Rust compiler *(hypothesis)* | `Send`/`Sync` + `tokio`/async *(hypothesis)* |
| **Deployment binary size** | Measured dynamically linked `mcp-behave-ebpf-collector` on aarch64 Ubuntu 24.04; static `libbpf.a` size is unmeasured *(hypothesis)* | Unmeasured *(hypothesis)* | Unmeasured *(hypothesis)* |
| **Build reproducibility** | `clang` + `gcc` + `libbpf-dev` (standard distro packages) *(verified in Ubuntu 24.04)* | Requires `clang` + `libbpf-dev` + `rustc`/`cargo` *(hypothesis)* | Requires nightly Rust + `bpf-linker` *(hypothesis: higher toolchain friction)* |
| **Runtime dependencies** | `libbpf`, `libelf`, `zlib` + `libc` *(verified)* | `libelf`, `zlib` + `libc` *(hypothesis)* | `libc` only *(hypothesis)* |
| **Kernel compatibility** | Reference `libbpf` CO-RE implementation *(verified on Linux 7.0.14 aarch64)* | Same `libbpf` CO-RE *(hypothesis)* | `aya` CO-RE *(hypothesis)* |
| **Developer maintenance cost** | Matches existing `linux_tracer.c` / `macos_tracer.c` C toolchain *(observed)* | Dual-language C + Rust build *(hypothesis)* | Rust-only, but `bpf-linker` + nightly toolchain *(hypothesis)* |

---

## Decision (Experimental Scope Only)

1. **Retain Option A (C eBPF + C `libbpf` userspace collector) for the experimental milestone** because it reuses `mcp_behave.bpf.c` directly, requires no Rust/Cargo toolchain, and aligns with `linux_tracer.c`/`macos_tracer.c`.
2. **Keep production language selection open:** Re-evaluate Option B (`libbpf-rs`) before any production commitment if privilege-separated IPC/parsing complexity in C warrants Rust's memory-safety guarantees.
3. **Defer Option C (`Aya`)** due to nightly Rust + `bpf-linker` build complexity.
