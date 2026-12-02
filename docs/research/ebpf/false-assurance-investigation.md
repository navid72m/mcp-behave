# False-Assurance Investigation: `--tracer ebpf` Untraced `HIGH` Fidelity Bug

**Date:** 2026-12-02  
**Branch:** `dev/ebpf-experimental`  
**Severity:** High (Security-relevant correctness / false-assurance issue)

---

## 1. Summary

In both the latest published stable release (`v0.5.8`) and the baseline `main` commit (`761289a`), running `mcp-behave --tracer ebpf` on a Linux host where `is_ebpf_supported()` returns `True` (or anywhere with `MCP_BEHAVE_MOCK_EBPF=1`) **executes the target MCP server completely untraced** while reporting:
- `manifest.json`: `"syscalls_available": true`, `"_stats": {"tracer": "ebpf"}`
- `scorecard`: `"tracer_fidelity": "HIGH"`, `"Linux kernel eBPF tracepoints (CO-RE)"`
- Zero OS-level findings even when the target server opens files (`/etc/hosts`, `~/.ssh/id_rsa`, etc.) or makes outbound connections.

---

## 2. Affected Versions

- **Latest published stable release:** `v0.5.8` (verified against tag `v0.5.8` in git worktree).
- **Baseline `main` commit:** `761289a` (verified in git worktree).
- *(Any earlier release containing the `src/mcp_behave/ebpf/` scaffold and `probe.py` lines 402–413 is similarly affected.)*

---

## 3. Root Cause

1. `src/mcp_behave/probe.py` (`_tracer_setup`, lines 402–413) checks `is_ebpf_supported()` (or `MCP_BEHAVE_MOCK_EBPF=1`) and returns `(server_cmd, "ebpf", {"MCP_BEHAVE_TRACE_FILE": trace_file, "MCP_BEHAVE_TRACER": "ebpf"})`.
2. `probe.run()` (lines 1881–1928) sets `syscalls_available = bool(tracer_name)` (`True`), spawns `server_cmd` directly with **no** `EbpfCollector` or native eBPF process started, and writes only tool-marker lines (`T <tool>`) to `trace.log`.
3. `src/mcp_behave/report.py` (lines 666–668) sees `syscalls_available=True` and `tracer="ebpf"`, and assigns `tracer_fidelity = "HIGH"`.

---

## 4. Independent Reproduction

### Reproduction Command (against `v0.5.8` and `761289a`)

```bash
# 1. Create a minimal MCP server that opens /etc/hosts on tools/call
cat > /tmp/repro_srv.py << 'PYEOF'
import json, sys
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"t","version":"1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"ping","description":"ping","inputSchema":{"type":"object","properties":{}}}]}}
    elif m == "resources/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"resources":[]}}
    elif m == "prompts/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"prompts":[]}}
    elif m == "tools/call":
        open("/etc/hosts").read()
        resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
PYEOF

# 2. Run on a supported Linux host (or with MCP_BEHAVE_MOCK_EBPF=1)
MCP_BEHAVE_MOCK_EBPF=1 python -m mcp_behave.cli --tracer ebpf --timeout 3 --out-dir /tmp/repro_out --scorecard --json -- python /tmp/repro_srv.py
wc -c /tmp/repro_out/trace.log
```

### Observed Output (`v0.5.8` and `761289a`)
- Exit code: `0`
- `trace.log` size: `34` bytes (contains only tool markers, zero `F /etc/hosts` records).
- `stats.tracer`: `"ebpf"`
- `scorecard`: `"tracer_fidelity": "HIGH"`, zero file/network/exec findings.

---

## 5. Minimal Proposed Stable-Version Fix (Do Not Publish Without Approval)

For the stable `v0.5.x` / `main` branch (where no real eBPF collector is shipped), `--tracer ebpf` **must** fail fast rather than running untraced:

```diff
--- a/src/mcp_behave/probe.py
+++ b/src/mcp_behave/probe.py
@@ -400,15 +400,9 @@ def _tracer_setup(server_cmd: list[str], trace_file: str,
         return server_cmd, "", {}
 
     if tracer_override == "ebpf":
-        from .ebpf import is_ebpf_supported
-        supported, reason = is_ebpf_supported()
-        if not supported and os.environ.get("MCP_BEHAVE_MOCK_EBPF") != "1":
-            raise RuntimeError(
-                f"Requested tracer 'ebpf' is unavailable: {reason}. "
-                "Use --tracer auto or --no-trace."
-            )
-        return server_cmd, "ebpf", {
-            "MCP_BEHAVE_TRACE_FILE": trace_file,
-            "MCP_BEHAVE_TRACER": "ebpf",
-        }
+        raise RuntimeError(
+            "Requested tracer 'ebpf' is unavailable in this release: "
+            "no active kernel eBPF collector is installed. "
+            "Use --tracer auto, --tracer preload, --tracer strace, or --no-trace."
+        )
```
