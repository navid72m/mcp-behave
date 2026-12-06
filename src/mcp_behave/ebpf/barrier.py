"""Pre-exec synchronization barrier for experimental eBPF audit mode.

Writes its own PID to <pid_file>, waits for <go_file> to be created,
and then execs the target MCP server command with the same PID.
"""
from __future__ import annotations

import os
import sys
import time


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--" not in args or len(args) < 4:
        print("Usage: python -m mcp_behave.ebpf.barrier <pid_file> <go_file> -- <cmd...>", file=sys.stderr)
        return 2

    sep = args.index("--")
    pid_file, go_file = args[0], args[1]
    cmd = args[sep + 1:]
    if not cmd:
        return 2

    # Atomically publish our PID so the parent can register it in the eBPF collector
    tmp_pid = f"{pid_file}.tmp"
    with open(tmp_pid, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))
    os.replace(tmp_pid, pid_file)

    # Wait up to 10s for collector readiness signal
    deadline = time.monotonic() + 10.0
    while not os.path.exists(go_file):
        if time.monotonic() >= deadline:
            print("[ebpf-barrier] timed out waiting for eBPF collector readiness", file=sys.stderr)
            return 1
        time.sleep(0.01)

    os.execvp(cmd[0], cmd)
    return 127


if __name__ == "__main__":
    raise SystemExit(main())
