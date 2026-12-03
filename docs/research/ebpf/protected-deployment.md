# Protected Experimental eBPF Deployment Design

This procedure defines the **only** supported non-root deployment model for `--tracer ebpf` on Linux `aarch64` (kernel >= 5.11 with BTF).

## 1. Path & Ownership Architecture (No Capability-Bearing Binaries in User-Writable Dirs)

`find_ebpf_artifacts()` in `src/mcp_behave/ebpf/loader.py` resolves administrator-managed paths **before** any package-local `build/` directory:

- **Collector binary:** `/usr/local/libexec/mcp-behave/mcp-behave-ebpf-collector` (`root:<qual-group>`, mode `0750`, `cap_bpf,cap_perfmon=ep`)
- **Native pre-exec barrier:** `/usr/local/libexec/mcp-behave/mcp-behave-ebpf-barrier` (`root:root`, mode `0755`, **no capabilities**)
- **Trusted BPF object:** `/etc/mcp-behave/ebpf/mcp_behave.bpf.o` (`root:root`, mode `0644`, parent dirs `root:root` `0755`, no symlinks)
- **Trusted SHA-256 digest:** `/etc/mcp-behave/ebpf/mcp_behave.bpf.sha256` (`root:root`, mode `0644`, 64-char hex digest)

## 2. Administrator Installation Procedure

```bash
# 1. Build from verified source as an unprivileged user (no root needed for build)
make -C src/mcp_behave/ebpf clean all

# 2. Install into root-owned administrator-managed paths
sudo groupadd -f mcp-behave-qual
sudo install -d -o root -g root -m 0755 /usr/local/libexec/mcp-behave /etc/mcp-behave/ebpf
sudo install -o root -g mcp-behave-qual -m 0750 src/mcp_behave/ebpf/build/mcp-behave-ebpf-collector /usr/local/libexec/mcp-behave/
sudo install -o root -g root -m 0755 src/mcp_behave/ebpf/build/mcp-behave-ebpf-barrier /usr/local/libexec/mcp-behave/
sudo install -o root -g root -m 0644 src/mcp_behave/ebpf/build/mcp_behave.bpf.o /etc/mcp-behave/ebpf/
sha256sum /etc/mcp-behave/ebpf/mcp_behave.bpf.o | awk '{print $1}' | sudo tee /etc/mcp-behave/ebpf/mcp_behave.bpf.sha256 >/dev/null
sudo chown root:root /etc/mcp-behave/ebpf/mcp_behave.bpf.sha256
sudo chmod 0644 /etc/mcp-behave/ebpf/mcp_behave.bpf.sha256

# 3. Grant minimal capabilities ONLY to the group-restricted collector
sudo setcap cap_bpf,cap_perfmon=ep /usr/local/libexec/mcp-behave/mcp-behave-ebpf-collector

# 4. Add only the intended qualification account to mcp-behave-qual
sudo usermod -aG mcp-behave-qual <qual-user>
```

## 3. Threat Model & Remaining Scope Restrictions

- **Unprivileged Proxy, Barrier & Target:** `mcp-behave`, `mcp-behave-ebpf-barrier`, and the target MCP server all run unprivileged under `<qual-user>`.
- **Trusted Same-UID Fixture Scope:** Same-UID execution is supported **only** as wrap-only monitoring of trusted newly spawned MCP servers. Do **not** claim adversarial target isolation against a malicious same-UID server (same-UID `SIGKILL`/pre-launch tampering remains possible; adversarial isolation requires UID/container separation).
- **Non-root `--out` & `--bpf-obj` lockdown:** Non-root collector invocations reject `--bpf-obj` overrides and reject `--out` anything other than `-` (stdout pipe).
- **Private `stdin` Nonce & Namespace Checks:** `EbpfWrapMonitor` passes the 128-bit enrollment nonce path to `collector` over `stdin` (zero CLI/environment exposure) and stores FIFOs in a `0700` temporary directory. `collector.c` rejects foreign PID, time, or user namespaces, and `mcp_behave.bpf.c` binds enrollment to `expected_uid`, `expected_tgid` (matching PID namespace interpretation), `nonce_path`, and one-shot atomic `BPF_CMPXCHG` before recording exact `group_leader->start_boottime`.
- **No Automatic Recovery (`max_recoveries = 0`):** If `collector` exits unexpectedly at runtime, `EbpfWrapMonitor` records permanent historical coverage degradation (`loss_status = "unknown"`) without attempting re-attachment.
