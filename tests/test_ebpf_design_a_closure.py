"""Design A startup and shutdown regressions using real subprocess pipes and FIFOs."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from mcp_behave.ebpf.wrap_monitor import EbpfWrapMonitor


COLLECTOR = """import argparse, json, os, signal, sys, time
from pathlib import Path

p = argparse.ArgumentParser()
for key in ('pid', 'out', 'generation-id', 'session-id', 'bpf-obj'):
    p.add_argument('--' + key)
a = p.parse_args()
pid = int(a.pid)
base = Path(__file__).parent
mode = (base / 'mode').read_text()
sys.stdin.readline()

stopping = False
def stop(*args):
    global stopping
    (base / 'term').touch()
    if mode != 'cancel_cleanup':
        stopping = True
signal.signal(signal.SIGTERM, stop)
(base / 'collector_pid').write_text(str(os.getpid()))
def until(predicate):
    deadline = time.monotonic() + 15
    while not predicate() and not stopping and time.monotonic() < deadline:
        time.sleep(0.005)

if mode == 'cancel_readiness' or mode == 'cancel_cleanup':
    until(lambda: False)
    sys.exit(3)
print(json.dumps(dict(ready=True, pid=pid, programs=7)), file=sys.stderr, flush=True)
until(lambda: (base / 'go_sent').exists())
if mode in ('cancel_enrollment', 'barrier_death', 'missing_control'):
    until(lambda: (base / 'permit_notice').exists())
if stopping:
    sys.exit(3)
control = dict(event='enrolled', schema_version=1, session_id=a.session_id,
               phase='registered', generation_id=int(a.generation_id), pid=pid, tid=pid,
               uid=os.getuid(), timestamp_ns=42, target_start_ns=42, enrolled=True)
if mode == 'incomplete':
    control = dict(event='enrolled', pid=pid)
if mode == 'wrong_pid':
    control['pid'] += 1
if mode == 'bool_schema':
    control['schema_version'] = True
if mode == 'bool_generation':
    control['generation_id'] = True
if mode == 'wrong_session':
    control['session_id'] = 'another'
print(json.dumps(control), flush=True)
if mode == 'collector_death':
    sys.exit(7)
until(lambda: stopping)
if mode == 'duplicate_control':
    print(json.dumps(control), flush=True)

event = dict(event='file_open', schema_version=1, pid=pid, tid=pid, uid=os.getuid(),
             timestamp_ns=42, path='/fixture', flags=0, return_code=3)
closure = dict(record_type='collector_closure', schema_version=1, generation_id=1,
               phase='closed', session_id=a.session_id, target_pid=pid, target_start_ns=42,
               enrolled=True, producer_quiesced=True, stats_ok=True, drain_ok=True,
               collector_error=None, native_events_received=1, native_events_delivered=1,
               native_control_events_delivered=1, native_ringbuf_drops=0,
               native_map_insert_fails=0, native_inflight_drops=0, native_invalid_records=0,
               native_write_errors=0)
changes = {
    'wrong_final_session': ('session_id', 'wrong'),
    'stale_generation': ('generation_id', 2),
    'bool_final_schema': ('schema_version', True),
    'bool_final_generation': ('generation_id', True),
    'wrong_lifetime': ('target_start_ns', 43),
    'failed_stats': ('stats_ok', False),
    'failed_drain': ('drain_ok', False),
    'failed_detach': ('producer_quiesced', False),
    'poll_error': ('collector_error', 'ring_poll_failed'),
    'bad_conservation': ('native_events_delivered', 2),
    'bad_control_count': ('native_control_events_delivered', 0),
    'map_failure': ('native_map_insert_fails', 1),
}
if mode in changes:
    key, value = changes[mode]
    closure[key] = value

if mode == 'stderr_first':
    print(json.dumps(closure), file=sys.stderr, flush=True)
    time.sleep(.04)
print(json.dumps(event), flush=True)
if mode == 'stdout_first':
    time.sleep(.04)
if mode not in ('stderr_first', 'missing_closure'):
    print(json.dumps(closure), file=sys.stderr, flush=True)
if mode == 'duplicate_closure':
    print(json.dumps(closure), file=sys.stderr, flush=True)
if mode == 'hold_stdout':
    # A descendant holds only stdout until the fixture releases it.
    if os.fork() == 0:
        os.close(2)
        deadline = time.monotonic() + 15
        while not (base / 'release_stdout').exists() and time.monotonic() < deadline:
            time.sleep(.005)
        os._exit(0)
if mode == 'cancel_shutdown':
    time.sleep(.15)
sys.exit(1 if mode == 'nonzero_exit' else 0)
"""


@pytest.fixture(scope="module")
def native_barrier(tmp_path_factory):
    cc = shutil.which("cc")
    if cc is None:
        pytest.skip("native barrier regression requires a C compiler")
    output = tmp_path_factory.mktemp("design-a") / "mcp-behave-ebpf-barrier"
    source = Path(__file__).resolve().parents[1] / "src/mcp_behave/ebpf/barrier.c"
    subprocess.run([cc, "-O2", str(source), "-o", str(output)], check=True)
    return output


async def wait_for(predicate):
    deadline = asyncio.get_running_loop().time() + 6
    while not predicate():
        if asyncio.get_running_loop().time() >= deadline:
            raise TimeoutError("fixture did not reach its synchronization point")
        await asyncio.sleep(.005)


STARTUP_FAILURES = (
    "incomplete", "wrong_pid", "bool_schema", "bool_generation", "wrong_session",
    "missing_control", "barrier_death", "collector_death",
)
CANCELLATIONS = (
    "cancel_pid", "cancel_spawn", "cancel_nonce", "cancel_readiness", "cancel_enrollment",
    "cancel_receipt", "cancel_cleanup",
)
BAD_CLOSURES = (
    "missing_closure", "duplicate_closure", "wrong_final_session", "stale_generation",
    "bool_final_schema", "bool_final_generation", "wrong_lifetime", "failed_stats",
    "failed_drain", "failed_detach", "poll_error", "bad_conservation", "bad_control_count",
    "nonzero_exit", "duplicate_control", "map_failure", "hold_stdout", "cancel_shutdown",
)


@pytest.mark.parametrize("mode", [*STARTUP_FAILURES, *CANCELLATIONS, *BAD_CLOSURES, "stdout_first", "stderr_first"])
def test_design_a_real_subprocess_protocol(mode, native_barrier, tmp_path, monkeypatch):
    barrier = tmp_path / native_barrier.name
    shutil.copy2(native_barrier, barrier)
    collector = tmp_path / "mcp-behave-ebpf-collector"
    collector.write_text(f"#!{sys.executable}\n" + COLLECTOR)
    collector.chmod(0o700)
    obj = tmp_path / "object"
    obj.touch()
    (tmp_path / "mode").write_text(mode)
    marker = tmp_path / "marker"
    mon = EbpfWrapMonitor("test", "fixture", lambda event: None)

    def select_fixture():
        mon._collector_bin = str(collector)
        mon._bpf_obj = str(obj)

    monkeypatch.setattr(mon, "validate_prerequisites", select_fixture)
    # Only the protected artifact lookup is bypassed. The native barrier,
    # pipes, processes, control validators, and cleanup are the real ones.
    with monkeypatch.context() as artifact:
        artifact.setattr(os, "geteuid", lambda: 0)
        cmd = mon.prepare_barrier_command(
            [sys.executable, "-c", f"from pathlib import Path; Path({str(marker)!r}).touch()"]
        )
    fifo_dir = Path(mon._sync_dir)

    async def exercise():
        if mode == "cancel_pid":
            cmd_to_run = [sys.executable, "-c", "import time; time.sleep(60)"]
        else:
            cmd_to_run = cmd
        child = await asyncio.create_subprocess_exec(*cmd_to_run, stdout=asyncio.subprocess.PIPE)
        collector_procs = []
        original_spawn = mon._create_collector
        original_write = mon._write_fifo
        original_read = mon._read_barrier_line
        original_check = mon._validate_enrolled_control

        async def spawn(*args):
            proc = await original_spawn(*args)
            collector_procs.append(proc)
            if mode == "cancel_nonce":
                await asyncio.sleep(.15)
            return proc

        if mode == "cancel_spawn":
            original_create = asyncio.create_subprocess_exec

            async def delay_return(*args, **kwargs):
                proc = await original_create(*args, **kwargs)
                collector_procs.append(proc)
                await asyncio.sleep(.15)
                return proc

            monkeypatch.setattr(asyncio, "create_subprocess_exec", delay_return)
        else:
            monkeypatch.setattr(mon, "_create_collector", spawn)

        def write(path, data):
            if mode == "cancel_receipt" and path == mon._ack_fifo:
                return
            original_write(path, data)
            if path == mon._go_fifo:
                (tmp_path / "go_sent").touch()

        async def read(timeout, *, reading_receipt=False):
            if mode == "cancel_receipt" and reading_receipt:
                (tmp_path / "receipt").touch()
            return await original_read(timeout, reading_receipt=reading_receipt)

        def check(record):
            accepted = original_check(record)
            if accepted and mode == "collector_death":
                # Hold the startup coroutine until an actual process exit is
                # observable, after its valid control was read from the pipe.
                event = mon._enrolled_event
                async def after_exit():
                    await mon._proc.wait()
                    event.set()
                class AfterExit:
                    def set(self):
                        asyncio.create_task(after_exit())
                    def is_set(self):
                        return event.is_set()
                mon._enrolled_event = AfterExit()
            return accepted

        monkeypatch.setattr(mon, "_write_fifo", write)
        monkeypatch.setattr(mon, "_read_barrier_line", read)
        monkeypatch.setattr(mon, "_validate_enrolled_control", check)
        start = asyncio.create_task(mon.start_and_release(1.0, barrier_proc=child))

        async def wait_for_startup_point(predicate):
            try:
                await wait_for(predicate)
            except TimeoutError as sync_error:
                if start.done() and not start.cancelled():
                    startup_error = start.exception()
                    if startup_error is not None:
                        raise TimeoutError(
                            f"{sync_error} ({mode}); startup failed: {startup_error}"
                        ) from startup_error
                raise

        try:
            if mode in ("barrier_death", "cancel_enrollment"):
                await wait_for_startup_point(lambda: (tmp_path / "go_sent").exists())
            if mode == "barrier_death":
                child.kill()
                await child.wait()
                (tmp_path / "permit_notice").touch()
            if mode in CANCELLATIONS:
                if mode in ("cancel_readiness", "cancel_cleanup"):
                    await wait_for_startup_point(lambda: (tmp_path / "collector_pid").exists())
                elif mode in ("cancel_spawn", "cancel_nonce"):
                    await wait_for_startup_point(lambda: bool(collector_procs))
                elif mode == "cancel_receipt":
                    await wait_for_startup_point(lambda: (tmp_path / "receipt").exists())
                elif mode == "cancel_pid":
                    await wait_for_startup_point(lambda: mon._startup_phase == "WAIT_BARRIER_PID")
                start.cancel()
                if mode == "cancel_cleanup":
                    await wait_for(lambda: (tmp_path / "term").exists())
                    start.cancel()
                    await asyncio.sleep(.01)
                    start.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await start
            elif mode in STARTUP_FAILURES:
                with pytest.raises(RuntimeError):
                    await start
            else:
                assert await start == child.pid
            assert await asyncio.wait_for(child.wait(), 5) is not None
            if mode == "cancel_shutdown":
                shutdown = asyncio.create_task(mon.stop())
                await wait_for(lambda: (tmp_path / "term").exists())
                shutdown.cancel()
                await asyncio.sleep(.01)
                shutdown.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await shutdown
            health = await mon.stop()
            if mode == "hold_stdout":
                assert health["stdout_eof"] is False
                assert health["stderr_eof"] is True
            assert marker.exists() == (mode not in (*STARTUP_FAILURES, *CANCELLATIONS))
            assert health["cleanup_complete"]
            assert not fifo_dir.exists()
            assert child._transport.is_closing()
            for proc in [child, *collector_procs]:
                with pytest.raises(ProcessLookupError):
                    os.kill(proc.pid, 0)
                assert proc._transport.is_closing()
            if mode in ("stdout_first", "stderr_first"):
                assert health["verdict"] == "known_zero"
                assert health["control_reconciled"]
                assert health["py_events_accepted"] == 1
            else:
                assert health["verdict"] == "unknown"
            if mode == "map_failure":
                assert health["known_min_loss"] == 0
                assert health["historical_coverage_degraded"]
            if mode == "poll_error":
                assert health["collector_error"] == "ring_poll_failed"
        finally:
            if mode == "hold_stdout":
                (tmp_path / "release_stdout").touch()
            if not start.done():
                start.cancel()
            await asyncio.gather(start, return_exceptions=True)
            await mon.stop()
            for proc in [child, *collector_procs]:
                if proc.returncode is None:
                    proc.kill()
                    await asyncio.wait_for(proc.wait(), 2)

    asyncio.run(exercise())


@pytest.mark.parametrize("options", [[], ["--sandbox", "auto"], ["--transport", "sse"], ["--transport", "streamable-http"]])
def test_explicit_audit_rejected_before_dispatch(monkeypatch, options):
    from mcp_behave import cli, probe, sandbox

    def unexpected(*args, **kwargs):
        pytest.fail("explicit experimental audit reached transport or sandbox dispatch")

    monkeypatch.setattr(probe, "run", unexpected)
    monkeypatch.setattr(probe, "run_remote", unexpected)
    monkeypatch.setattr(sandbox, "detect_container_runtime", unexpected)
    assert cli.main(["--tracer", "ebpf", *options, "https://example.invalid"]) == 2
