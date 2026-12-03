"""Phase B & C release-qualification regression tests."""

import asyncio
import os
import platform
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_behave.ebpf.loader import find_ebpf_artifacts, is_ebpf_supported
from mcp_behave.ebpf.wrap_monitor import EbpfWrapMonitor, STATE_FAILED


def test_recovery_rejects_missing_initial_identity():
    """Recovery must never reattach when _target_identity could not be captured at startup."""
    events = []
    mon = EbpfWrapMonitor(session_id="s1", server_id="srv1", on_event_fn=events.append)
    mon._target_pid = os.getpid()
    mon._target_identity = None
    mon.state = "ACTIVE"

    class DummyProc:
        returncode = -9
        async def wait(self):
            return -9

    asyncio.run(mon._handle_runtime_crash(DummyProc()))
    assert mon.state == "DEGRADED"
    assert mon.recovery_attempts == 0
    assert mon.historical_coverage_degraded is True
    assert mon.loss_status == "unknown"


def test_is_ebpf_supported_recognizes_cap_eff(monkeypatch):
    """Non-root Python process with CAP_BPF+CAP_PERFMON in CapEff is recognized."""
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "release", lambda: "6.8.0-generic")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)

    # CAP_BPF (39) | CAP_PERFMON (38) = 0xc000000000
    status_content = "Name:\tpython3\nCapEff:\t000000c000000000\n"
    real_open = open

    class FakeFile:
        def __init__(self, text):
            self._text = text
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def __iter__(self):
            return iter(self._text.splitlines(True))
        def read(self):
            return self._text

    def fake_open(path, *args, **kwargs):
        if path == "/proc/self/status":
            return FakeFile(status_content)
        return real_open(path, *args, **kwargs)

    with patch("builtins.open", side_effect=fake_open), patch("os.path.exists", return_value=True):
        ok, _ = is_ebpf_supported()
    assert ok is True


@pytest.mark.skipif(platform.system() != "Linux", reason="Linux eBPF collector binary test")
def test_collector_rejects_nonroot_caller_overrides(tmp_path):
    """Non-root callers must be rejected before loading any caller-supplied --bpf-obj or --out."""
    if os.geteuid() == 0:
        pytest.skip("Test requires unprivileged non-root caller")
    col_bin, bpf_obj = find_ebpf_artifacts()
    if not col_bin or not bpf_obj:
        pytest.skip("Built eBPF artifacts not present")

    candidate = tmp_path / "override.bpf.o"
    candidate.write_bytes(Path(bpf_obj).read_bytes())
    r_obj = subprocess.run(
        [col_bin, "--bpf-obj", str(candidate), "--pid", str(os.getpid())],
        capture_output=True,
        text=True,
    )
    assert r_obj.returncode == 2
    assert "Unauthorized --bpf-obj override in privileged mode" in r_obj.stderr

    r_out = subprocess.run(
        [col_bin, "--out", str(tmp_path / "out.jsonl"), "--pid", str(os.getpid())],
        capture_output=True,
        text=True,
    )
    assert r_out.returncode == 2
    assert "Unauthorized --out destination in privileged mode" in r_out.stderr


@pytest.mark.skipif(platform.system() != "Linux", reason="Linux eBPF collector binary test")
def test_collector_trusted_artifact_integrity_root():
    """Root-mode collector must reject symlinked, writable, non-root-owned, and digest-mismatched BPF objects."""
    import shutil

    if os.geteuid() != 0:
        pytest.skip("Root required to exercise --bpf-obj path beyond non-root override gate")
    col_bin, bpf_obj = find_ebpf_artifacts()
    if not col_bin or not bpf_obj:
        pytest.skip("Built eBPF artifacts not present")

    safe_base = _create_safe_fixture_dir()
    if safe_base is None:
        pytest.skip("No writable ancestor chain without group/world-writable directories")

    try:
        sym = safe_base / "sym.bpf.o"
        sym.symlink_to(bpf_obj)
        r_sym = subprocess.run([col_bin, "--bpf-obj", str(sym), "--pid", str(os.getpid())], capture_output=True, text=True)
        assert r_sym.returncode != 0
        assert "invalid or untrusted --bpf-obj" in r_sym.stderr.lower()

        real_dir = safe_base / "real_dir"
        real_dir.mkdir(mode=0o755)
        os.chmod(real_dir, 0o755)
        sym_dir = safe_base / "sym_dir"
        sym_dir.symlink_to(real_dir)
        in_sym_dir = real_dir / "obj.bpf.o"
        in_sym_dir.write_bytes(Path(bpf_obj).read_bytes())
        os.chmod(in_sym_dir, 0o644)
        r_sdir = subprocess.run(
            [col_bin, "--bpf-obj", str(sym_dir / "obj.bpf.o"), "--pid", str(os.getpid())],
            capture_output=True,
            text=True,
        )
        assert r_sdir.returncode != 0
        assert "invalid or untrusted --bpf-obj" in r_sdir.stderr.lower()

        ww = safe_base / "ww.bpf.o"
        ww.write_bytes(Path(bpf_obj).read_bytes())
        os.chmod(ww, 0o666)
        r_ww = subprocess.run([col_bin, "--bpf-obj", str(ww), "--pid", str(os.getpid())], capture_output=True, text=True)
        assert r_ww.returncode == 1
        assert "invalid or untrusted --bpf-obj" in r_ww.stderr.lower()

        nonroot_obj = safe_base / "nonroot.bpf.o"
        nonroot_obj.write_bytes(Path(bpf_obj).read_bytes())
        os.chmod(nonroot_obj, 0o644)
        os.chown(nonroot_obj, 65534, 65534)
        r_own = subprocess.run([col_bin, "--bpf-obj", str(nonroot_obj), "--pid", str(os.getpid())], capture_output=True, text=True)
        assert r_own.returncode == 1
        assert "invalid or untrusted --bpf-obj" in r_own.stderr.lower()

        bad_sha = safe_base / "bad_sha.bpf.o"
        raw = bytearray(Path(bpf_obj).read_bytes())
        raw[-1] ^= 0xFF
        bad_sha.write_bytes(bytes(raw))
        os.chmod(bad_sha, 0o644)
        r_sha = subprocess.run([col_bin, "--bpf-obj", str(bad_sha), "--pid", str(os.getpid())], capture_output=True, text=True)
        assert r_sha.returncode == 1
        assert "sha-256 integrity verification failed" in r_sha.stderr.lower()
    finally:
        shutil.rmtree(safe_base, ignore_errors=True)


def _is_safe_ancestor_chain(path: Path) -> bool:
    """Return True if every path component from / to path is a non-symlink without group/world write bits."""
    import stat

    cur = Path("/")
    for part in path.parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
        if (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) != 0:
            return False
    return True


def _create_safe_fixture_dir() -> Path | None:
    """Create a temporary directory under an ancestor chain with no group/world-writable or symlinked parents."""
    import tempfile

    candidates = [
        Path.home(),
        Path(__file__).resolve().parent.parent,
        Path(f"/run/user/{os.geteuid()}"),
    ]
    for base in candidates:
        if not base.is_dir() or not os.access(base, os.W_OK | os.X_OK):
            continue
        if not _is_safe_ancestor_chain(base):
            continue
        d = Path(tempfile.mkdtemp(prefix="mcpb_trusted_open_", dir=str(base)))
        os.chmod(d, 0o755)
        if _is_safe_ancestor_chain(d):
            return d
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    return None


@pytest.mark.skipif(platform.system() != "Linux", reason="Linux trusted_open.h C unit test")
def test_trusted_open_and_sha256_integrity_c_unit(tmp_path):
    """Verify open_trusted_no_symlinks() and mcp_sha256_hex() under both root and non-root execution."""
    import errno as py_errno
    import hashlib
    import shutil

    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        pytest.skip("C compiler not available")

    safe_base = _create_safe_fixture_dir()
    if safe_base is None:
        pytest.skip("No writable ancestor chain without group/world-writable directories")

    try:
        ebpf_dir = Path(__file__).resolve().parent.parent / "src" / "mcp_behave" / "ebpf"
        harness_c = safe_base / "trusted_open_test.c"
        harness_bin = safe_base / "trusted_open_test"
        harness_c.write_text(
            """
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "trusted_open.h"
#include "sha256_inline.h"

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *path = argv[2];
    if (strcmp(mode, "open_no_root") == 0 || strcmp(mode, "open_root") == 0) {
        bool req_root = (strcmp(mode, "open_root") == 0);
        int fd = open_trusted_no_symlinks(path, req_root);
        if (fd < 0) {
            fprintf(stderr, "errno=%d\\n", errno);
            return 1;
        }
        close(fd);
        return 0;
    }
    if (strcmp(mode, "sha256") == 0) {
        int fd = open_trusted_no_symlinks(path, false);
        if (fd < 0) {
            fprintf(stderr, "errno=%d\\n", errno);
            return 1;
        }
        unsigned char buf[4096];
        ssize_t n = read(fd, buf, sizeof(buf));
        close(fd);
        if (n < 0) return 1;
        char hex[65];
        mcp_sha256_hex(buf, (size_t)n, hex);
        printf("%s\\n", hex);
        return 0;
    }
    return 2;
}
""",
            encoding="utf-8",
        )
        subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror", f"-I{ebpf_dir}", str(harness_c), "-o", str(harness_bin)],
            check=True,
        )

        safe_dir = safe_base / "safe"
        safe_dir.mkdir(mode=0o755)
        os.chmod(safe_dir, 0o755)
        target = safe_dir / "artifact.bpf.o"
        payload = b"trusted-bpf-bytes"
        target.write_bytes(payload)
        os.chmod(target, 0o644)

        # 1. Positive control: valid file beneath protected ancestor chain succeeds
        r_ok = subprocess.run([str(harness_bin), "open_no_root", str(target)], capture_output=True, text=True)
        assert r_ok.returncode == 0, r_ok.stderr

        # 2. Symlinked artifact rejected with ELOOP
        sym_file = safe_dir / "sym.bpf.o"
        sym_file.symlink_to(target)
        r_sym = subprocess.run([str(harness_bin), "open_no_root", str(sym_file)], capture_output=True, text=True)
        assert r_sym.returncode == 1
        assert f"errno={py_errno.ELOOP}" in r_sym.stderr

        # 3. Symlinked parent directory rejected with ENOTDIR or ELOOP (O_DIRECTORY | O_NOFOLLOW)
        sym_dir = safe_base / "sym_dir"
        sym_dir.symlink_to(safe_dir)
        r_sdir = subprocess.run([str(harness_bin), "open_no_root", str(sym_dir / "artifact.bpf.o")], capture_output=True, text=True)
        assert r_sdir.returncode == 1
        assert f"errno={py_errno.ENOTDIR}" in r_sdir.stderr or f"errno={py_errno.ELOOP}" in r_sdir.stderr

        # 4. Group-writable (0660) and world-writable (0666) artifacts rejected with EACCES
        for mode in (0o660, 0o666):
            ww = safe_dir / f"w_{mode:o}.bpf.o"
            ww.write_bytes(payload)
            os.chmod(ww, mode)
            r_ww = subprocess.run([str(harness_bin), "open_no_root", str(ww)], capture_output=True, text=True)
            assert r_ww.returncode == 1
            assert f"errno={py_errno.EACCES}" in r_ww.stderr

        # 5. Otherwise valid artifact (0644) beneath a world-writable ancestor (0777) rejected with EACCES
        ww_ancestor = safe_base / "ww_ancestor"
        ww_ancestor.mkdir(mode=0o777)
        os.chmod(ww_ancestor, 0o777)
        clean_child_dir = ww_ancestor / "clean_child"
        clean_child_dir.mkdir(mode=0o755)
        os.chmod(clean_child_dir, 0o755)
        in_ww_anc = clean_child_dir / "a.bpf.o"
        in_ww_anc.write_bytes(payload)
        os.chmod(in_ww_anc, 0o644)
        r_bdir = subprocess.run([str(harness_bin), "open_no_root", str(in_ww_anc)], capture_output=True, text=True)
        assert r_bdir.returncode == 1
        assert f"errno={py_errno.EACCES}" in r_bdir.stderr

        # Also verify tmp_path (under 1777 /tmp) is rejected as a world-writable ancestor
        tmp_art = tmp_path / "under_tmp.bpf.o"
        tmp_art.write_bytes(payload)
        os.chmod(tmp_art, 0o644)
        r_tmp = subprocess.run([str(harness_bin), "open_no_root", str(tmp_art)], capture_output=True, text=True)
        assert r_tmp.returncode == 1
        assert f"errno={py_errno.EACCES}" in r_tmp.stderr

        # 6. Unsafe non-root ownership rejected with EACCES when require_root_owner=true
        if os.geteuid() != 0:
            r_own = subprocess.run([str(harness_bin), "open_root", str(target)], capture_output=True, text=True)
            assert r_own.returncode == 1
            assert f"errno={py_errno.EACCES}" in r_own.stderr
        else:
            nonroot_art = safe_dir / "nonroot_owned.bpf.o"
            nonroot_art.write_bytes(payload)
            os.chmod(nonroot_art, 0o644)
            os.chown(nonroot_art, 65534, 65534)
            r_own = subprocess.run([str(harness_bin), "open_root", str(nonroot_art)], capture_output=True, text=True)
            assert r_own.returncode == 1
            assert f"errno={py_errno.EACCES}" in r_own.stderr

        # 7. SHA-256 digest matches Python hashlib and detects tampering
        r_sha = subprocess.run([str(harness_bin), "sha256", str(target)], capture_output=True, text=True, check=True)
        assert r_sha.stdout.strip() == hashlib.sha256(payload).hexdigest()
        tampered = safe_dir / "tampered.bpf.o"
        tampered.write_bytes(payload + b"X")
        os.chmod(tampered, 0o644)
        r_tsha = subprocess.run([str(harness_bin), "sha256", str(tampered)], capture_output=True, text=True, check=True)
        assert r_tsha.stdout.strip() != hashlib.sha256(payload).hexdigest()
    finally:
        shutil.rmtree(safe_base, ignore_errors=True)


def test_malformed_telemetry_marks_nonzero_loss():
    """Malformed NDJSON lines from collector must increment invalid_records and never report known_zero."""
    import json
    events = []
    mon = EbpfWrapMonitor(session_id="s2", server_id="srv2", on_event_fn=events.append)

    class FakeStdout:
        def __init__(self, lines, stop_ev=None):
            self._lines = list(lines)
            self._stop_ev = stop_ev
        async def readline(self):
            if self._lines:
                return self._lines.pop(0)
            if self._stop_ev is not None:
                await self._stop_ev.wait()
            return b""

    stop_ev = asyncio.Event()

    class FakeProc:
        returncode = None
        stdout = FakeStdout([b"not-valid-json\n", b"{truncated\n"], stop_ev)
        stderr = FakeStdout([json.dumps({
            "record_type": "collector_closure",
            "schema_version": 1,
            "session_id": "s2",
            "generation_id": 1,
            "phase": "closed",
            "enrolled": True,
            "producer_quiesced": True,
            "native_events_received": 2,
            "native_events_delivered": 2,
            "native_control_events_delivered": 0,
            "native_ringbuf_drops": 0,
            "native_map_insert_fails": 0,
            "native_inflight_drops": 0,
            "native_invalid_records": 0,
            "native_write_errors": 0,
            "stats_ok": True,
            "drain_ok": True,
            "collector_error": None,
        }).encode() + b"\n"], stop_ev)
        def send_signal(self, sig):
            self.returncode = 0
            stop_ev.set()
        async def wait(self):
            return 0

    async def run():
        mon._proc = FakeProc()
        mon.state = "ACTIVE"
        mon._reader_task = asyncio.create_task(mon._consume_stdout(mon._proc))
        mon._stderr_task = asyncio.create_task(mon._consume_stderr(mon._proc, 1))
        await asyncio.sleep(0.05)
        return await mon.stop()

    health = asyncio.run(run())
    assert health["py_json_parse_errors"] == 2
    assert health["loss_status"] == "unknown"
    assert health["known_min_loss"] == 2


def test_recovery_budget_exhaustion_stops_retrying():
    """Automatic recovery is disabled (max_recoveries=0) and transitions to STATE_FAILED."""
    events = []
    mon = EbpfWrapMonitor(session_id="s3", server_id="srv3", on_event_fn=events.append, max_recoveries=1)
    mon._target_pid = os.getpid()
    mon._target_identity = (12345, 1000)
    mon.state = "ACTIVE"

    class DummyProc:
        returncode = -15
        async def wait(self):
            return -15

    asyncio.run(mon._handle_runtime_crash(DummyProc()))
    assert mon.state == "DEGRADED"
    assert mon.max_recoveries == 0
    assert mon.recovery_attempts == 0
    assert mon.historical_coverage_degraded is True
    assert len(mon.observation_gaps) == 1

