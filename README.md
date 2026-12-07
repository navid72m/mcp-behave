<p align="center">
  <img src="assets/logo.png" alt="mcp-behave logo" width="96" />
</p>

# mcp-behave

**Know what your MCP servers actually do — not just what they say they do.**

Open-source runtime security auditing and monitoring for MCP servers. Detect unexpected file access, network connections, process activity and behavioral changes, and investigate recorded activity from your AI assistant.

[![Version: 0.8.0](https://img.shields.io/badge/version-0.8.0-blue.svg)](https://pypi.org/project/mcp-behave/0.8.0/)
[![CI](https://github.com/navid72m/mcp-behave/actions/workflows/ci.yml/badge.svg)](https://github.com/navid72m/mcp-behave/actions/workflows/ci.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17655/badge)](https://www.bestpractices.dev/projects/17655)
[![MCP Behave — listed on Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/io-github-navid72m-mcp-behave?utm_source=badge)
[![PyPI](https://img.shields.io/pypi/v/mcp-behave.svg)](https://pypi.org/project/mcp-behave/)
[![npm](https://img.shields.io/npm/v/mcp-behave.svg)](https://www.npmjs.com/package/mcp-behave)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/mcp-behave?period=total&units=ABBREVIATION&left_color=BLACK&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/mcp-behave)
[![npm downloads](https://img.shields.io/npm/dw/mcp-behave)](https://www.npmjs.com/package/mcp-behave)

## What's new in v0.8.0

**Experimental Linux eBPF runtime monitoring is now available.** Observe selected kernel-level file access, connection attempts and process lifecycle events without relying on libc interposition. This extends visibility to supported operations from statically linked and non-libc workloads, including Go and Rust MCP servers.

- **Opt-in eBPF backend:** `wrap --tracer ebpf` for newly launched, trusted Linux servers and enrolled descendants.
- **Native qualification:** a two-hour mixed workload on Linux x86_64 completed 570,956 successful RPCs with zero RPC errors and reconciled 2,242,790 telemetry records.
- **Existing workflows preserved:** guided setup, auditing, live monitoring, behavioral baselines and the MCP security assistant continue to use the default tracing backend unless explicitly configured otherwise.

[Explore eBPF monitoring](#experimental-linux-ebpf-monitoring) · [Release notes and changelog](CHANGELOG.md) · [Get v0.8.0 on PyPI](https://pypi.org/project/mcp-behave/0.8.0/)

## Get started in one command

The guided setup wizard introduced in v0.7.0 eliminates manual MCP configuration editing for supported layouts.

On macOS or Linux, install [uv](https://docs.astral.sh/uv/getting-started/installation/) and a C compiler for native tracing (Xcode Command Line Tools on macOS or a Linux build toolchain).

Close your AI client, then run:

```bash
uvx mcp-behave@0.8.0 setup
```

1. Select your existing client configuration and the local MCP servers to monitor.
2. Optionally add the MCP security assistant.
3. Review and confirm the changes, then restart your client.

The wizard preserves existing server arguments and environment, creates a private configuration backup and prints a rollback command. Preview without writing:

```bash
uvx mcp-behave@0.8.0 setup --dry-run
```

**Supported configuration layouts:** Claude Desktop, Claude Code, Cursor, Codex, Antigravity, Gemini CLI, VS Code, Cline, Roo Code, Windsurf and Zed.

Only supported existing local stdio entries are wrapped. Remote transports, unsupported layouts and JSONC require manual configuration. Setup does not launch servers, verify tracing or enable enforcement.

[Setup guide & rollback](docs/setup.md) · [Integration examples](examples/integrations/README.md)

## Why mcp-behave?

MCP tool descriptions and annotations are not security boundaries. A tool claiming to be read-only may write files or contact external hosts. A server update may change runtime behavior without changing its tool metadata.

mcp-behave compares declared and observed behavior, so you can investigate that gap.

## See it in action

This controlled demo simulates a server update that writes an unexpected file while its tool description and response remain unchanged.

![Behavioral drift demo](assets/quickstart.gif)

Try it without an AI client, real MCP server or API key:

```bash
git clone https://github.com/navid72m/mcp-behave.git
cd mcp-behave
uv run --managed-python --script examples/demo/demo.py
```

The demo records a baseline, checks the unchanged server and detects a synthetic unexpected write. It reports inconclusive results when required evidence is unavailable.

[Demo details](examples/demo/README.md) — both existing demos pin v0.6.0 for reproducibility.

## Ways to use it

| Command | Purpose |
| --- | --- |
| `audit` | Probe a server before connecting and review observed behavior. |
| `wrap` | Monitor live tool calls and supported native runtime activity. |
| `serve` | Let an MCP client investigate retained telemetry. |
| `init` / `check` | Record a behavioral baseline and detect changes. |

**Audit a server** — replace the target with its actual launch command:

```bash
uvx mcp-behave@0.8.0 audit -- python -m your_mcp_server
```

Use `--json` or `--sarif` for CI integration.

**Monitor manually** — use this as your client's stdio server launch command:

```bash
uvx mcp-behave@0.8.0 wrap --server my-server -- python -m your_mcp_server
```

**Investigate with your AI assistant** — enable the optional security assistant during setup, or configure `uvx mcp-behave@0.8.0 serve` as a separate local stdio MCP server using the same state directory as the proxy. After generating monitored activity, ask:

> What MCP activity was recorded? Investigate the latest session and explain any coverage gaps.



[Wrap + Serve walkthrough](examples/demo/WRAP_SERVE.md)

## Experimental Linux eBPF monitoring

v0.8.0 introduces an optional kernel-level tracing backend alongside the existing native libc interposition backend. eBPF can observe supported operations even when a workload does not use libc wrappers.

### Choose your tracing backend

| Capability | Default native interposition (`--tracer auto`) | Experimental eBPF (`--tracer ebpf`) |
| --- | --- | --- |
| Platform | macOS and Linux | Linux only |
| Observation mechanism | libc interposition | Selected kernel tracepoints |
| Static or non-libc binaries | Limited visibility | Selected supported kernel operations |
| Live MCP monitoring (`wrap`) | Supported | Supported in the experimental deployment envelope |
| `audit` and lockfile enforcement | Supported within documented limits | Unsupported; fails closed |
| Installation | Standard native tracing setup | Administrator-prepared protected collector, barrier and BPF object |

### Enable eBPF

After completing the [protected deployment procedure](docs/research/ebpf/protected-deployment.md), run the proxy and MCP server as an unprivileged user inside the prepared session environment:

```bash
uvx mcp-behave@0.8.0 wrap --tracer ebpf --server my-server -- python -m your_mcp_server
```

The standard package does not install prebuilt eBPF collector artifacts or automatically grant privileges. The protected deployment requires verified native artifacts, a private tracefs metadata view and temporary collector-only capabilities. Do not run the proxy or MCP server as root to enable tracing.

To use the default backend instead:

```bash
uvx mcp-behave@0.8.0 wrap --tracer auto --server my-server -- python -m your_mcp_server
```

### Native qualification results

The following results describe a single protected Linux x86_64 qualification run (Ubuntu 24.04, kernel 6.8.0-151-generic), not a universal performance or security guarantee.

| Measurement | Observed result |
| --- | ---: |
| Workload duration | 7,200.024 seconds (2 hours) |
| Successful RPC calls | 570,956 |
| RPC errors | 0 |
| Sustained RPC throughput | ~79.3 calls/s |
| Native eBPF events | 1,100,867 |
| Reconciled telemetry records | 2,242,790 |
| Measured native pipeline loss | `known_zero` |
| Native regression tests | 802 passed, 15 expected skips |

The evidence was reconciled across SQLite and 29 archived JSONL segments. One bounded live-polling recovery occurred; no native collector recovery was attempted. The qualified runtime and native sources carry forward into v0.8.0. The protected native x86_64 **packaged-wheel smoke remains deferred under an explicitly accepted owner exception**; packaged activation in that specific environment is not yet verified.

### Support boundaries

- Linux x86_64: experimentally qualified in the specific protected environment above. Linux aarch64: development, build and regression validated, without equivalent two-hour native endurance.
- Kernel 5.11 is a feature floor, not a compatibility guarantee; BTF, tracefs and the required attachment points are also required.
- Observes selected `openat`, `connect`, `fork`, `exec` and `exit` events; not every syscall or network operation.
- Monitoring only: no eBPF audit, enforcement, arbitrary PID attachment, foreign PID/time/user namespaces, adversarial same-UID isolation or automatic collector recovery.
- Zero reported loss does not establish complete syscall coverage or prove that a server is safe.

[Experimental eBPF guide](docs/experimental-ebpf.md) · [Protected deployment guide](docs/research/ebpf/protected-deployment.md)

## How it works

```text
AI client <--> mcp-behave wrap <--> MCP server
                       |                |
                       |       native runtime events
                       v                |
                  JSONL + SQLite <------+
                       |
                       v
              MCP security assistant
```

Telemetry is retained locally under `~/.local/state/mcp-behave/` (or `$XDG_STATE_HOME/mcp-behave/`). Override it with `--state-dir`. Keep telemetry private; it may contain sensitive or adversarial content. Active audit execution through the assistant is denied by default.

## Security & limitations

- Auditing executes target code and may invoke mutating tools. Use synthetic data and an appropriately isolated container or VM for untrusted servers. Canary HOME redirection is not a sandbox; `--sandbox auto` can fall back to unsandboxed execution.
- Native tracing has partial coverage. Direct syscalls, static binaries, macOS SIP and hardened runtimes can limit observation; remote audits do not trace the remote host.
- Telemetry backpressure and shutdown uncertainty can cause incomplete records. Strict fail-closed enforcement can halt on coverage loss, and randomized temporary paths can cause baseline differences.
- Monitoring is not OS isolation. `--enforce` applies a reviewed lockfile to covered protocol actions, not universal syscall blocking. A clean audit is not proof of safety.

[Validation](VALIDATION.md) · [Benchmarks](BENCHMARK.md) · [Security policy](SECURITY.md)

## Documentation

[Architecture](ARCHITECTURE.md) · [Detection matrix](docs/detection_matrix.md) · [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Technical whitepaper](docs/mcp_behave_technical_whitepaper.pdf)

Also available via [PyPI](https://pypi.org/project/mcp-behave/) and the [npm launcher](https://www.npmjs.com/package/mcp-behave).

**v0.8.0 installation note:** the npm launcher delegates to Python without pinning the Python package version, so an older cached or installed Python version may run even when npm v0.8.0 is requested. Until version-pinned launcher delegation is released, use `uvx mcp-behave@0.8.0` or `pip install mcp-behave==0.8.0` in an isolated Python environment. Verify with `uvx mcp-behave@0.8.0 --version`.

## Feedback & contributions

**Find mcp-behave useful? [Give it a ⭐ on GitHub](https://github.com/navid72m/mcp-behave/stargazers).** Your support helps more developers discover the project and encourages continued development.

Tried the wizard or demo? Tell us which MCP client and OS you use, what worked and where you got stuck.

[GitHub Discussions](https://github.com/navid72m/mcp-behave/discussions) · [Report an issue](https://github.com/navid72m/mcp-behave/issues)

Do not share private telemetry or credentials. Report vulnerabilities privately according to [SECURITY.md](SECURITY.md).

MIT — [License](LICENSE).

<!-- mcp-name: io.github.navid72m/mcp-behave -->
