# ADR-F: Administrator-managed experimental eBPF collector

Status: accepted for the Design A experimental scope. Runtime qualification and public release require separate review.

## Decision

Keep the proxy, native barrier and newly spawned trusted workload unprivileged on Linux. An administrator installs a protected group-executable collector with `CAP_BPF` and `CAP_PERFMON`, a protected barrier, and an approved BPF object. The installation and exact provenance checks are in [protected deployment](../research/ebpf/protected-deployment.md).

The collector validates the actual barrier executable, same UID, shared non-init parent, supported namespaces and live pidfd. The kernel uses a one-shot private nonce challenge and the exact group-leader start timestamp. The proxy verifies the session, generation and identity in the enrollment control, then requires a receipt from the barrier. A failed enrollment aborts startup. Collector failure after authorization degrades coverage permanently. The independent shutdown evidence binds the same identity and includes the native closure, separate control and behavioral counts, process exit and both stream EOFs.

## Consequences

- Keep the collector, barrier, BPF object and ancestor directories under administrator control. Restrict collector execution to the qualification group. Setuid and setgid execution are unsupported.
- The collector clears inherited state and relinquishes its capabilities after attaching the approved programs. Session-owned maps, links and ring-buffer descriptors remain available until teardown.
- A shared UID permits interference. The experimental threat model covers trusted fixtures. Audit, enforcement, arbitrary attachment, foreign PID/time/user namespaces and automatic recovery are outside scope.
- Kernel requirements describe expected features. Successful attachment and closure for a specific kernel, architecture and deployment require runtime evidence.
