# Design A remediation review handoff

The implementation starts from rejected commit `8d5f04412b910c5ba4d6e25963b9e71a42683add`. Review the diff against that commit. Protected main is `761289a3847fde9929049b3e6d556604eeaad151`. Use the source and artifact hashes in the external evidence directory to identify the exact tested candidate.

| Finding | Root cause in the rejected candidate | Remediation and evidence to inspect |
| --- | --- | --- |
| A. Enrollment acknowledgment | PID-only enrollment evidence and a proxy-held ACK reader could permit release after collector or barrier failure | `wrap_monitor.py` validates the complete session, generation and lifetime control, supervises both children, and requires the actual native barrier receipt from `barrier.c`. The real subprocess suite checks the marker, reaping, stream closure and FIFO removal. |
| B. Transactional kernel enrollment | The one-shot marker was published before membership and notification were established | `mcp_behave.bpf.c` separates claim from registration and commit. Reserved control delivery precedes Python authorization. A failed operation retires partial state, and userspace delivery failure aborts and tears down collection. The C helper fixture isolates UID, TGID, namespace, nonce and failure classes. Real-kernel tests are a separate layer. |
| B. Collector authorization | A caller-selected PID and nonce did not establish the target as the native barrier | `collector.c` verifies the executable inode, UID, common parent and live pidfd before allowing enrollment, then checks namespace identity. The kernel control supplies the exact group-leader lifetime. |
| C. Control, transport and closure | The native and Python closure records could appear consistent without a validated enrollment, cookie agreement, both EOFs or preserved errors | `collector.c` preserves producer shutdown, drain, poll and statistics errors. `wrap_monitor.py` reconciles control and behavior separately and treats unknown historical coverage as sticky. |
| D. Harness false passes | Early closure and loosely typed conflicting counters could qualify a run | The harness validates the single final closure against workload completion and session ordering, reuses the clean-closure contract, and checks exact fixture observations. The subprocess tests include valid controls and both rejected cases. |
| E1. Concurrent exit | Concurrent thread exits could each emit retirement telemetry | An exit record follows successful membership deletion only. Native fixture checks expected worker file events and exactly one process exit. The C model checks stale lifetimes and retirement separately. |
| E2. Ownership | Cancelled startup and forced shutdown could lose a process or wait indefinitely | The monitor tracks the collector creation task, owns the barrier through release, and shields bounded cleanup. Unknown cleanup results invalidate closure. |
| E3. Audit dispatch | Unsupported explicit selection could reach sandbox or remote dispatch | Refused before dispatch. Tests intercept stdio, sandbox, SSE and streamable HTTP paths. |
| E4–E5. Deployment and documentation | Checkout paths could be used for installed provenance, and documentation described unsupported modes | Final health records the resolved collector, BPF object and barrier paths and hashes. The harness compares these to preflight. The administrator procedure and experimental documentation describe the restricted model. |

## Counter contract

A native behavioral record enters `events_received` after native schema and length validation. It contributes to exactly one of `events_delivered` or `write_errors`. A successful closure requires the final flush. Python accounts for each delivered behavioral line through the accepted, malformed or unknown buckets. A discrepancy invalidates reconciliation. Control records have a separate delivered and accepted count, each of which must equal one for reconciled closure. The native and Python target PID and start timestamp must match.

Ring-buffer reserve failures measure ring records lost before native delivery. Failed membership insertion, invalid native records and syscall correlation failures can affect an unknown number of behavioral observations and are not added as exact finite loss. A known runtime gap stays sticky. `known_zero` describes measured pipeline loss for the allowlisted tracepoints on the authorized workload. It carries no guarantee about other syscalls, causality or target safety.

## Review focus

Review the ACK boundary as two separate process operations. Known pre-ACK failure aborts release. Failure that races with the ACK can degrade coverage after authorization. The trust boundary allows only controlled workloads under the qualification UID, and assumes the protected administrator paths and approved hashes remain immutable during the session.

Check ARM64 evidence against the exact manifest before carrying results forward. Verify any protected non-root run as a separate deployment gate. Native privileged x86_64 attachment and the complete 7,200-second endurance test remain external. Audit, enforcement, arbitrary attach, automatic recovery and adversarial same-UID isolation remain outside scope. An independent reviewer must decide whether to proceed with privileged x86_64 qualification.
