# Protected experimental eBPF deployment

The administrator-managed deployment supports Linux wrap monitoring of newly spawned, trusted workloads. The kernel feature floor is 5.11 with BTF, tracefs and the required attach points. The floor is a prerequisite. Consult the review handoff for tested kernels and qualification status.

## Trust boundary

- Use a dedicated, unprivileged qualification account (`mcptest`, `uid=1000`) and a restricted `mcp-behave-qual` group. The approved root-owned collector is mode `0750` and receives only temporary `CAP_BPF` and `CAP_PERFMON` (`cap_bpf,cap_perfmon=ep`) for the active session window, stripped immediately on cleanup (`setcap -r`). The proxy, barrier and target run with ordinary account privileges. Running the MCP server or proxy as root is unsupported, and setuid/setgid launch is unsupported.
- The collector validates the protected barrier executable's inode, the live process identity via pidfd, the UID, and the common non-init parent. Both processes must see the same PID, time and user namespaces. Do not start a fixture that changes those namespaces. The protected barrier waits for a one-time challenge before executing the fixture.
- This is a trusted same-UID diagnostics boundary. Another process under the account can interfere with the proxy, FIFOs or workload. Restrict group membership to authorized operators and execute fixtures that the administrator has approved.
- The collector uses a fixed BPF object path for non-root runs and verifies the object against a trusted digest. It scrubs its environment, closes inherited descriptors other than standard I/O, drops effective, permitted and inheritable capabilities after attaching, and retains only the descriptors it needs for the monitoring session. Use stdout transport.
- The loader searches installed locations before package-local builds. Non-root wrap requires a protected installed collector and barrier from the same directory and the fixed protected BPF path. Selecting a checkout or incomplete installation fails closed.

## Administrator installation and preflight

Use these commands only after the owner has approved the environment and frozen candidate for controlled runtime qualification. Build on the target architecture. Record the approved executable, object and barrier hashes from a clean build for that platform. Before running privileged installation commands, verify the approved hashes against the source build and use an administrator-controlled staging directory or freshly verified copies. Verify all destination ancestors and replace artifacts only while sessions are stopped.

```bash
git rev-parse HEAD HEAD^{tree}
git status --porcelain
make -C src/mcp_behave/ebpf clean all
build=src/mcp_behave/ebpf/build
sha256sum "$build/mcp-behave-ebpf-collector" "$build/mcp_behave.bpf.o" "$build/mcp-behave-ebpf-barrier"
sha256sum -c /path/to/owner-approved-build.sha256

sudo groupadd -f mcp-behave-qual
sudo install -d -o root -g root -m 0755 /usr/local/libexec/mcp-behave /etc/mcp-behave/ebpf
namei -l /usr/local/libexec/mcp-behave /etc/mcp-behave/ebpf
libexec=/usr/local/libexec/mcp-behave
bpf=/etc/mcp-behave/ebpf
sudo install -o root -g mcp-behave-qual -m 0750 "$build/mcp-behave-ebpf-collector" "$libexec/"
sudo install -o root -g root -m 0755 "$build/mcp-behave-ebpf-barrier" "$libexec/"
sudo install -o root -g root -m 0644 "$build/mcp_behave.bpf.o" "$bpf/"
# Owner-approved manifest uses the three absolute installed paths.
sudo sha256sum -c /root/owner-approved-installed.sha256 || exit 1
sha256sum "$bpf/mcp_behave.bpf.o" | awk '{print $1}' | sudo tee "$bpf/mcp_behave.bpf.sha256" >/dev/null
sudo chown root:root "$bpf/mcp_behave.bpf.sha256"
sudo chmod 0644 "$bpf/mcp_behave.bpf.sha256"
sudo sha256sum "$libexec/mcp-behave-ebpf-collector" "$libexec/mcp-behave-ebpf-barrier" "$bpf/mcp_behave.bpf.o"
sudo usermod -aG mcp-behave-qual mcptest

# Verify installed paths, absence of persistent capabilities, and private tracefs metadata view.
namei -l "$libexec/mcp-behave-ebpf-collector" "$libexec/mcp-behave-ebpf-barrier" "$bpf/mcp_behave.bpf.o" "$bpf/mcp_behave.bpf.sha256"
test -z "$(sudo getcap "$libexec/mcp-behave-ebpf-collector" "$libexec/mcp-behave-ebpf-barrier")"
getent group mcp-behave-qual
sudo -u mcptest id
sudo -u mcptest test -x "$libexec/mcp-behave-ebpf-collector"
sudo -u mcptest test -r "$bpf/mcp_behave.bpf.o"
sudo -u mcptest test -r /sys/kernel/btf/vmlinux
# In the qualified deployment, an administrator-managed private mount namespace provides a
# read-only tmpfs view at /sys/kernel/tracing containing only the 6 required events/*/id files,
# leaving host tracefs permissions, kernel lockdown, and perf_event_paranoid unchanged.
# Grant transient capabilities only for the active session window, then strip on exit:
#   sudo setcap cap_bpf,cap_perfmon=ep "$libexec/mcp-behave-ebpf-collector"
#   ... run unprivileged session inside private mount namespace ...
#   sudo setcap -r "$libexec/mcp-behave-ebpf-collector"
sudo -u mcptest /path/to/qualification-venv/bin/python -c 'from mcp_behave.ebpf import find_ebpf_artifacts, is_ebpf_supported; print(find_ebpf_artifacts()); print(is_ebpf_supported())'
```

> **Unqualified alternatives:** Granting persistent `setcap` on the collector outside a controlled session window, exposing host tracefs directly to unprivileged users, or running from a local source checkout are **unqualified** and not equivalent to the tested protected deployment.

All ancestors must be root-owned directories with no group or world write permission, and the executable and object paths must contain no symlinks. Compare the three installed hashes against the approved build manifest. Check that the barrier has no file capabilities and that only the qualification group can execute the collector as non-root. A capability xattr is a preflight observation. The runtime qualification gate requires successful attachment, readiness, enrollment, verified fixture observations and reconciled termination under the unprivileged account.

A tracepoint ID read failure blocks the protected runtime gate. Keep this check separate from file capabilities and BTF availability. The execution account needs tracefs access in its approved qualification environment.

## Startup and terminal evidence

The proxy receives a strictly typed enrollment control with the session, generation, barrier PID and exact group-leader lifetime. It checks both process lifetimes before sending the ACK. A native barrier receipt confirms that the ACK was read before the proxy declares monitoring active. Known failure before the ACK aborts startup. Collector failure concurrent with or after the ACK can allow execution after the barrier consumes authorization, and permanently degrades session coverage. The liveness check and the write are distinct cross-process operations.

The native collector stops its producers and drains the ring before emitting its closure and terminating. The proxy also requires both pipe EOFs, one control record on each side, matching target identity, successful exit, and behavioral counter conservation. `known_zero` describes measured loss in this collection pipeline within its documented observations. The runtime's supported operation set remains limited. The experimental backend does not attach to arbitrary running processes and provides no audit, enforcement or automatic recovery.
