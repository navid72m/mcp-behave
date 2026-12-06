"""Unit tests for Linux eBPF runtime tracer package and event normalization."""
import os
import struct
from mcp_behave.ebpf import (
    EbpfCollector,
    MockEbpfCollector,
    decode_mcp_event,
    is_ebpf_supported,
)
from mcp_behave.events import (
    EVENT_FILE_OPEN,
    EVENT_FILE_WRITE,
    EVENT_NETWORK_CONNECT,
    EVENT_PROCESS_EXEC,
    EVENT_UNIX_CONNECT,
    events_to_profile,
)


def test_ebpf_support_check():
    supported, reason = is_ebpf_supported()
    assert isinstance(supported, bool)
    assert isinstance(reason, str)


def test_decode_mcp_event_exec():
    # Pack struct mcp_event for MCP_EVENT_EXEC (type 1)
    # unsigned int type, pid, tgid, ppid, uid (5 * I = 20 bytes)
    # unsigned long long timestamp_ns (Q = 8 bytes)
    # char comm[16] (16s)
    # char path[256] (256s)
    # unsigned int flags (I = 4 bytes)
    # unsigned short af_family, port (2 * H = 4 bytes)
    # unsigned int daddr_ipv4 (I = 4 bytes)
    # unsigned char daddr_ipv6[16] (16s)
    raw = struct.pack(
        "<IIIIIQ16s256sIHHI16s",
        1,  # type = MCP_EVENT_EXEC
        1234,  # pid
        1234,  # tgid
        100,  # ppid
        1000,  # uid
        1_000_000_000,  # 1 sec timestamp
        b"python\x00" + b"\x00" * 9,
        b"/bin/curl\x00" + b"\x00" * 246,
        0,  # flags
        0,  # af_family
        0,  # port
        0,  # daddr_ipv4
        b"\x00" * 16,
    )

    evt = decode_mcp_event(raw)
    assert evt is not None
    assert evt.event == EVENT_PROCESS_EXEC
    assert evt.pid == 1234
    assert evt.ppid == 100
    assert evt.process == "python"
    assert evt.target == "/bin/curl"
    assert evt.source == "ebpf"


def test_decode_mcp_event_connect():
    # IPv4 address 1.2.3.4 = 0x04030201
    ipv4_int = struct.unpack("<I", struct.pack("<BBBB", 1, 2, 3, 4))[0]
    raw = struct.pack(
        "<IIIIIQ16s256sIHHI16s",
        4,  # type = MCP_EVENT_CONNECT
        5678,  # pid
        5678,  # tgid
        1234,  # ppid
        1000,  # uid
        2_000_000_000,  # timestamp
        b"node\x00" + b"\x00" * 11,
        b"\x00" * 256,
        0,  # flags
        2,  # af_family = AF_INET
        443,  # port
        ipv4_int,  # 1.2.3.4
        b"\x00" * 16,
    )

    evt = decode_mcp_event(raw)
    assert evt is not None
    assert evt.event == EVENT_NETWORK_CONNECT
    assert evt.destination_ip == "1.2.3.4"
    assert evt.destination_port == 443
    assert evt.source == "ebpf"


def test_mock_ebpf_collector(tmp_path):
    trace_file = str(tmp_path / "ebpf_trace.jsonl")
    collector = MockEbpfCollector(trace_file=trace_file)
    collector.start(target_pid=42)

    collector.emit_synthetic_event(EVENT_FILE_OPEN, target="/etc/shadow")
    collector.emit_synthetic_event(EVENT_NETWORK_CONNECT, destination_ip="192.0.2.1", destination_port=8080)
    collector.emit_synthetic_event(EVENT_PROCESS_EXEC, target="/bin/sh")

    events = collector.stop()
    assert len(events) == 3

    # Verify JSON lines trace file was generated
    assert os.path.exists(trace_file)
    with open(trace_file) as f:
        lines = [line.strip() for line in f if line.strip()]
    assert len(lines) == 3

    # Verify feeding through normalized profile produces expected findings
    profile = events_to_profile(events)
    assert "/etc/shadow" in profile["files_opened"]
    assert "192.0.2.1:8080" in profile["network_connects"]
    assert "/bin/sh" in profile["subprocesses"]


def test_static_binary_bypass_contrast():
    """Contrast demonstration:
    A statically linked binary (e.g. Go/musl Rust) bypasses LD_PRELOAD interposition,
    yielding an empty event list from userspace hooks.
    The eBPF tracepoint collector intercepts kernel events regardless of binary linkage.
    """
    # 1. Userspace LD_PRELOAD observation of a static binary: empty
    userspace_events = []
    userspace_profile = events_to_profile(userspace_events)
    assert len(userspace_profile["files_opened"]) == 0
    assert len(userspace_profile["network_connects"]) == 0

    # 2. Kernel eBPF tracepoint observation: captures kernel sys_enter_connect & openat
    collector = MockEbpfCollector()
    collector.start(target_pid=999)
    collector.emit_synthetic_event(EVENT_FILE_OPEN, target="/etc/passwd")
    collector.emit_synthetic_event(EVENT_NETWORK_CONNECT, destination_ip="198.51.100.2", destination_port=443)
    ebpf_events = collector.stop()

    ebpf_profile = events_to_profile(ebpf_events)
    assert "/etc/passwd" in ebpf_profile["files_opened"]
    assert "198.51.100.2:443" in ebpf_profile["network_connects"]


def test_explicit_unavailable_tracer_fails_before_launching_target(tmp_path, capsys):
    """Verify --tracer ebpf fails with exit code 2 without launching the server when unsupported."""
    import platform
    import pytest
    from mcp_behave import cli, probe

    if platform.system() == "Linux":
        supported, _ = is_ebpf_supported()
        if supported:
            pytest.skip("eBPF is supported on this host")

    marker = tmp_path / "should_not_exist"
    rc = cli.main([
        "--tracer", "ebpf",
        "python3", "-c", f"import pathlib; pathlib.Path({str(marker)!r}).touch()",
    ])
    assert rc == 2
    assert not marker.exists()
    err = capsys.readouterr().err
    assert "wrap-only monitoring" in err.lower()
    assert "--tracer auto" in err

    rc_wrap = cli.main([
        "wrap", "--tracer", "ebpf", "--",
        "python3", "-c", f"import pathlib; pathlib.Path({str(marker)!r}).touch()",
    ])
    assert rc_wrap == 2
    assert not marker.exists()
    err_wrap = capsys.readouterr().err
    assert "unavailable" in err_wrap.lower()

    rc_enforce = cli.main([
        "wrap", "--enforce", "--tracer", "ebpf", "--",
        "python3", "-c", f"import pathlib; pathlib.Path({str(marker)!r}).touch()",
    ])
    assert rc_enforce == 2
    assert not marker.exists()

    with pytest.raises(RuntimeError, match="wrap-only monitoring"):
        probe.detect_tracer("ebpf")


def test_v1_struct_abi_layout_and_decode():
    """Verify v1 aligned 344-byte struct mcp_event ABI matches collector.c / mcp_behave.h."""
    fmt = "<IIIIIIQ16s256sIHHI16siBB6s"
    assert struct.calcsize(fmt) == 344

    # 1. Failed openat (ENOENT = -2) with truncated=1
    raw_open = struct.pack(
        fmt,
        1,          # schema_version
        3,          # MCP_EVENT_OPEN
        4242,       # pid (tgid)
        4243,       # tid
        4200,       # ppid
        65534,      # uid
        5_000_000_000,
        b"static_bin\x00" + b"\x00" * 5,
        b"/tmp/missing\x00" + b"\x00" * 243,
        0,          # O_RDONLY
        0, 0, 0,
        b"\x00" * 16,
        -2,         # -ENOENT
        0,          # attempt=0 (outcome)
        1,          # truncated=1
        b"\x00" * 6,
    )
    evt = decode_mcp_event(raw_open)
    assert evt is not None
    assert evt.event == EVENT_FILE_OPEN
    assert evt.pid == 4242
    assert evt.return_code == -2
    assert evt.extra.get("tid") == 4243
    assert evt.extra.get("attempt") is False
    assert evt.extra.get("truncated") is True

    # 2. IPv6 connect (::1:8443)
    ipv6_loopback = b"\x00" * 15 + b"\x01"
    raw_v6 = struct.pack(
        fmt,
        1, 4, 4242, 4242, 4200, 65534, 6_000_000_000,
        b"go_srv\x00" + b"\x00" * 9,
        b"\x00" * 256,
        0,
        10,         # AF_INET6
        8443,
        0,
        ipv6_loopback,
        -111,       # -ECONNREFUSED
        0, 0, b"\x00" * 6,
    )
    evt6 = decode_mcp_event(raw_v6)
    assert evt6 is not None
    assert evt6.event == EVENT_NETWORK_CONNECT
    assert evt6.destination_ip == "::1"
    assert evt6.destination_port == 8443
    assert evt6.return_code == -111


def test_ebpf_never_reports_high_fidelity_when_collector_inactive_or_failed():
    """Regression test: inactive or failed eBPF collector must never yield HIGH tracer_fidelity."""
    from mcp_behave.report import compute_audit_confidence

    manifest_inactive = {
        "tools": [{"name": "ping"}],
        "syscalls_available": True,
        "_stats": {
            "tracer": "ebpf",
            "rounds": 1,
            "tools": {"called": 1, "executed_ok": 1, "tools_executed_count": 1},
        },
    }
    res_inactive = compute_audit_confidence(manifest_inactive)
    assert res_inactive["tracer_fidelity"] == "LOW"

    manifest_crashed = {
        "tools": [{"name": "ping"}],
        "syscalls_available": True,
        "_stats": {
            "tracer": "ebpf",
            "rounds": 1,
            "tools": {"called": 1, "executed_ok": 1, "tools_executed_count": 1},
            "ebpf_health": {"ready": True, "collector_rc": 1},
        },
    }
    res_crashed = compute_audit_confidence(manifest_crashed)
    assert res_crashed["tracer_fidelity"] == "LOW"


def test_ebpf_fails_fast_even_with_mock_env_var(monkeypatch):
    """Regression test: MCP_BEHAVE_MOCK_EBPF=1 must not allow untraced --tracer ebpf execution."""
    import pytest
    from mcp_behave import ebpf as ebpf_mod
    from mcp_behave import probe

    monkeypatch.setenv("MCP_BEHAVE_MOCK_EBPF", "1")
    monkeypatch.setattr(ebpf_mod, "is_ebpf_supported", lambda: (False, "unsupported-test"))
    with pytest.raises(RuntimeError, match="wrap-only monitoring"):
        probe.detect_tracer("ebpf")
