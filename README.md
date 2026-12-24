<div align="center">
  <img src="assets/logo.png" alt="mcp-behave logo" width="88" />
  <h1>mcp-behave</h1>
  <p>Runtime security auditing and monitoring for MCP servers.</p>
  <p><strong>Know what your MCP servers actually do — not just what they say they do.</strong></p>

  <p>
    <a href="https://pypi.org/project/mcp-behave/"><img src="https://img.shields.io/pypi/v/mcp-behave" alt="PyPI version" /></a>
    <a href="https://www.npmjs.com/package/mcp-behave"><img src="https://img.shields.io/npm/v/mcp-behave" alt="npm version" /></a>
    <a href="https://github.com/navid72m/mcp-behave/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/navid72m/mcp-behave/ci.yml?branch=main&label=CI" alt="CI status" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/navid72m/mcp-behave" alt="MIT License" /></a>
  </p>
  <p>
    <a href="https://pepy.tech/projects/mcp-behave"><img src="https://img.shields.io/pepy/dt/mcp-behave?label=PyPI%20downloads" alt="PyPI total downloads" /></a>
    <a href="https://www.npmjs.com/package/mcp-behave"><img src="https://img.shields.io/npm/dw/mcp-behave?label=npm%20downloads" alt="npm weekly downloads" /></a>
    <a href="https://www.bestpractices.dev/projects/17655"><img src="https://www.bestpractices.dev/projects/17655/badge" alt="OpenSSF Best Practices" /></a>
    <a href="https://glama.ai/mcp/servers/navid72m/mcp-behave"><img src="https://glama.ai/mcp/servers/navid72m/mcp-behave/badges/score.svg" alt="Glama MCP server" /></a>
    <a href="https://m8ven.ai/mcp/navid72m-mcp-behave-1uit21?s=readme"><img src="https://m8ven.ai/badge/mcp/navid72m-mcp-behave-1uit21?variant=verified&amp;v=c352860277340d8930bc1691af3010e0" alt="M8ven Verified" /></a>
    <a href="https://www.tensorblock.co/mcp/servers/github-navid72m-mcp-behave-da4978ea"><img src="https://mcp-index.tensorblock.co/v1/servers/github-navid72m-mcp-behave-da4978ea/badge.svg" alt="Indexed on TensorBlock MCP Index" /></a>
    <a href="https://whatstrending.ai/repos/navid72m/mcp-behave"><img src="https://whatstrending.ai/badge/repo/navid72m/mcp-behave.svg" alt="Trending AI Repo" /></a>
  </p>

  <p>
    <a href="https://www.navidmirnouri.com/mcp-behave/">Website</a> ·
    <a href="#documentation">Documentation</a> ·
    <a href="CHANGELOG.md">Changelog</a> ·
    <a href="#quick-start">Quick start</a>
  </p>
</div>

`mcp-behave` observes what Model Context Protocol (MCP) servers do at runtime — file access, network connections, subprocess activity, and behavioral drift — and lets you audit servers in CI or investigate retained telemetry from your AI assistant.

## Quick start

**Prerequisites (macOS or Linux):** [uv](https://docs.astral.sh/uv/getting-started/installation/) and a C compiler for native tracing (Xcode Command Line Tools on macOS, or `gcc`/`clang` on Linux).

Close your AI client, then run the guided setup wizard:

```bash
uvx mcp-behave@0.8.0 setup
```

Preview changes without modifying any files:

```bash
uvx mcp-behave@0.8.0 setup --dry-run
```

1. Select an existing client configuration and the local stdio MCP servers to monitor.
2. Optionally add the local MCP security assistant (`mcp-behave serve`).
3. Review and confirm the changes, then restart your client.

After setup, invoke tools in your client as usual and ask the assistant:

> What MCP activity was recorded? Investigate the latest session and explain any coverage gaps.

**Installation note (v0.8.0):** The npm launcher delegates to Python without pinning the Python package version, so an older cached or installed Python version may run even when npm `v0.8.0` is requested. Until version-pinned launcher delegation is released, use `uvx mcp-behave@0.8.0` or `pip install mcp-behave==0.8.0` in an isolated Python environment, and verify with `uvx mcp-behave@0.8.0 --version`.

**Rollback and setup boundaries:** The wizard preserves existing server arguments and environment variables, creates a private (`0600`) backup, and prints an exact rollback command. Only supported local stdio entries are wrapped; remote transports, unsupported layouts, and JSONC require manual configuration. Setup does not launch servers, verify tracing, or enable enforcement. See the [Setup guide & rollback](docs/setup.md).

## See it in action

This controlled demo simulates a server update that writes an unexpected file while its tool description and returned summary remain unchanged.

![Behavioral drift demo](assets/quickstart.gif)

Run it locally without an AI client, external MCP server, or API key:

```bash
git clone https://github.com/navid72m/mcp-behave.git
cd mcp-behave
uv run --managed-python --script examples/demo/demo.py
```

The script records a baseline (`init`), verifies the unchanged server (`check --json`), and detects a synthetic unexpected write (`exit 3`), reporting inconclusive results if required native evidence is unavailable. See [Demo details](examples/demo/README.md) (both existing demos pin `v0.6.0` for reproducibility).

## Core capabilities

| Capability | What it does |
| --- | --- |
| **Runtime auditing** (`audit`) | Probes an MCP server with schema-derived inputs and reports observed file, network, and process activity. |
| **Live behavioral monitoring** (`wrap`) | Sits inline as a stdio proxy to record MCP traffic alongside supported native runtime events. |
| **Tool-call attribution** | Correlates observed OS events with active MCP tool calls and flags uncertain or ambiguous attribution. |
| **Sensitive-path indicators** | Redirects `$HOME` to a disposable canary directory by default and flags access to sensitive path patterns. |
| **Network & subprocess visibility** | Logs outbound socket connections and spawned child processes observed by the active tracer. |
| **Behavioral baselines** (`init` / `check`) | Captures a reviewed `mcp-behave.lock` baseline and detects behavioral drift across updates. |
| **CI/CD integration** | Emits machine-readable `--json` and `--sarif` reports and runs regression gates via GitHub Actions. |
| **MCP security assistant** (`serve`) | Exposes read-only telemetry query tools so an AI assistant can inspect retained sessions and coverage gaps. |
| **Experimental Linux eBPF** | Opt-in Linux `--tracer ebpf` backend for monitoring static and non-libc binaries in protected deployments. |

**Monitoring vs. enforcement:** `audit`, `wrap`, and `serve` are observation and reporting modes — they do not block OS syscalls. Optional `--enforce` mode applies a reviewed lockfile to covered protocol actions, not universal syscall blocking. Native tracing does not observe every OS operation, and a clean report is not proof of safety.

## Why mcp-behave?

MCP tool descriptions, schemas, and annotations (such as `readOnlyHint: true`) are metadata, not security boundaries. A tool claiming to be read-only can still write files, spawn processes, or contact external hosts, and a server update can change runtime behavior without changing its declared manifest.

`mcp-behave` compares declared tool metadata against observed runtime behavior so you can inspect that gap before and after connecting a server.

## Usage examples

| Command | Purpose |
| --- | --- |
| `setup` | Guided wizard to wrap supported local stdio servers and optionally add the assistant. |
| `audit` | Probe a server and report observed behavior (`--json` or `--sarif` for CI). |
| `wrap` | Monitor live stdio tool calls and supported native runtime events. |
| `serve` | Expose retained local telemetry to an MCP client for investigation. |
| `init` / `check` | Record a behavioral baseline (`mcp-behave.lock`) and detect drift. |

**Audit a server before connecting:**

```bash
uvx mcp-behave@0.8.0 audit -- python -m your_mcp_server
```

**Monitor a local stdio server manually** (use as your client's launch command):

```bash
uvx mcp-behave@0.8.0 wrap --server my-server -- python -m your_mcp_server
```

**Query retained telemetry via the assistant:** configure `uvx mcp-behave@0.8.0 serve` as a separate local stdio MCP server sharing the same `--state-dir` (default `~/.local/state/mcp-behave/`). See the [Wrap + Serve walkthrough](examples/demo/WRAP_SERVE.md) and [MCP security assistant docs](docs/mcp_security_assistant.md).

## CI/CD integration

Run `mcp-behave` in GitHub Actions using [action.yml](action.yml). If the specified `lockfile` exists, the action runs `mcp-behave check`; otherwise it runs reporting-only `mcp-behave audit` and optionally uploads SARIF findings to GitHub Code Scanning.

```yaml
- name: Audit MCP server
  uses: navid72m/mcp-behave@main
  with:
    command: 'python -m your_mcp_server'
    version: '==0.8.0'
    rounds: '3'
    sarif: 'mcp-behave.sarif'
    upload-sarif: 'true'
```

For behavioral regression gating in CI, commit a reviewed `mcp-behave.lock` file and pass `lockfile: 'mcp-behave.lock'`. See [Integration examples](examples/integrations/README.md) for real-world server configurations.

## Supported MCP clients

`mcp-behave setup` supports automatic configuration for local stdio entries in:

- Claude Desktop, Claude Code
- Cursor, Windsurf, VS Code (and Copilot), Zed
- Cline, Roo Code
- Codex, Antigravity (`agy`), Gemini CLI

Other MCP clients can use `mcp-behave wrap` and `mcp-behave serve` via standard stdio configuration. See [Setup guide](docs/setup.md) for exact file paths and constraints.

## Agent Skill

Teach your coding agent how to audit MCP servers, enable runtime monitoring, investigate retained telemetry and explain behavioral changes with mcp-behave.

```bash
npx skills add navid72m/mcp-behave --skill mcp-behave
```

Works with compatible Agent Skills clients such as Antigravity, Codex, and Claude Code. The installer lets you choose your client. The skill targets mcp-behave v0.8.0 and guides the agent through version checks, permission-aware setup and conservative reporting. Installing the skill does not itself launch or audit MCP servers.

Try asking:

- "Use mcp-behave to review my MCP configuration without launching any servers."
- "Help me monitor my Playwright MCP server. Preview changes first."
- "Investigate the latest monitored session and explain its coverage gaps."

[Read the skill](skills/mcp-behave/SKILL.md) · [skills.sh](https://skills.sh)

## Architecture

```text
AI client <--> mcp-behave wrap <--> MCP server
                       |                |
                       |       native runtime events
                       v                |
                  JSONL + SQLite <------+
                       |
                       v
              MCP security assistant (serve)
```

Telemetry is stored locally under `~/.local/state/mcp-behave/` (or `$XDG_STATE_HOME/mcp-behave/`); override with `--state-dir`. Keep retained telemetry private, as it may contain sensitive paths or adversarial tool output. Active command execution through `serve` is denied by default unless explicitly allowlisted by the operator. See [Architecture](ARCHITECTURE.md) for component details.

## Experimental Linux eBPF

`v0.8.0` introduces an opt-in, experimental Linux eBPF monitoring backend (`mcp-behave wrap --tracer ebpf --server my-server -- python -m your_mcp_server`) alongside the default native libc interposition path (`--tracer auto`). It is **not** enabled by default.

- **Protected deployment prerequisites:** Linux only (`>= 5.11` kernel floor, `CONFIG_DEBUG_INFO_BTF=y`, `tracefs`, and required attachment points). Requires an administrator-prepared deployment with verified native artifacts, a private `tracefs` metadata view, and temporary collector-only capabilities (`CAP_BPF` and `CAP_PERFMON`). Standard packages do not install prebuilt eBPF collector artifacts or grant privileges; do not run the proxy or MCP server as root to enable tracing.
- **Observation mechanisms:** Selected kernel tracepoints (`openat`, `connect`, `fork`, `exec`, `exit`), extending visibility to supported operations from statically linked and non-libc workloads (such as Go and Rust servers).
- **Monitoring-only limitations:** Excludes `audit`, `--enforce`, arbitrary PID attachment, foreign PID/time/user namespaces, adversarial same-UID isolation, automatic collector recovery, and non-Linux hosts. Zero reported loss does not establish complete syscall coverage or prove that a server is safe.

See the [Experimental eBPF guide](docs/experimental-ebpf.md) and [Protected deployment guide](docs/research/ebpf/protected-deployment.md).

<details>
<summary>Native qualification results &amp; packaged-wheel exception</summary>

The following results describe a single protected Linux `x86_64` qualification run (Ubuntu 24.04, kernel `6.8.0-151-generic`), not a universal performance or security guarantee. Linux `aarch64` is development, build, and regression validated without equivalent two-hour native endurance.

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

The evidence was reconciled across SQLite and 29 archived JSONL segments. One bounded live-polling recovery occurred; no native collector recovery was attempted. The qualified runtime and native sources carry forward into `v0.8.0`. The protected native `x86_64` **packaged-wheel smoke remains deferred under an explicitly accepted owner exception**; packaged activation in that specific environment is not yet verified.

</details>

## Security and limitations

- **Not a sandbox:** Default host auditing uses canary `$HOME` redirection and environment scrubbing, not OS or container isolation. Use `--sandbox docker` / `--sandbox podman` or an isolated VM for untrusted servers. Auditing executes target code and may invoke mutating tools; `--sandbox auto` can fall back to unsandboxed execution.
- **Partial tracing coverage:** Native libc interposition can be bypassed by static binaries, direct syscalls, macOS SIP, or hardened runtimes; remote audits do not trace remote hosts.
- **Telemetry & baseline caveats:** Socket backpressure and shutdown uncertainty can leave incomplete records (`attribution_gap`). Strict fail-closed enforcement can halt on coverage loss, and randomized temporary paths can cause baseline diffs in `init`/`check`.
- **No universal safety guarantee:** Monitoring is not OS isolation, `--enforce` applies a reviewed lockfile to covered protocol actions rather than universal syscall blocking, and a clean audit is not proof that a server is safe.

See [Security policy](SECURITY.md), [Validation](VALIDATION.md), and [Benchmarks](BENCHMARK.md).

## Documentation

- [Setup guide & rollback](docs/setup.md)
- [Architecture](ARCHITECTURE.md)
- [Detection matrix](docs/detection_matrix.md)
- [MCP security assistant](docs/mcp_security_assistant.md)
- [Experimental Linux eBPF](docs/experimental-ebpf.md)
- [Validation report](VALIDATION.md) · [Benchmarks](BENCHMARK.md)
- [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Technical whitepaper](docs/mcp_behave_technical_whitepaper.pdf)

## Community and recognition

- **Package registries:** [PyPI (`mcp-behave`)](https://pypi.org/project/mcp-behave/) · [npm launcher (`mcp-behave`)](https://www.npmjs.com/package/mcp-behave)
- **MCP directories:** [Official MCP Registry (`io.github.navid72m/mcp-behave`)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.navid72m/mcp-behave) · [Tenable CyberAgents Exchange](https://exchange.tenable.com/mcp-servers/mcp-behave/) · [Glama](https://glama.ai/mcp/servers/navid72m/mcp-behave) · [Serverdex](https://serverdex.io/server/io-github-navid72m-mcp-behave) *(directory listings reflect availability, not endorsement)*
- **OpenSSF Best Practices:** [Project 17655](https://www.bestpractices.dev/projects/17655) *(in progress — 94%)*
- **Community:** [GitHub Discussions](https://github.com/navid72m/mcp-behave/discussions) · [Issue tracker](https://github.com/navid72m/mcp-behave/issues) · [Support guide](SUPPORT.md) · [Star on GitHub](https://github.com/navid72m/mcp-behave)

<!-- BEGIN:EXTERNAL_RANKINGS -->
## External Rankings & Evaluations

Automated weekly tracker of third-party MCP directories, test runners, and registries (snapshot retrieved 2026-12-21 UTC; unchanged weekly checks do not rewrite identical snapshots). See [Rankings & Methodologies](docs/RANKINGS.md) and [raw JSON](data/rankings.json) for full history, generated rank badges, formulas, and caveats.

<p>
  <a href="https://protocolprobe.com/mcp/servers/io.github.navid72m/mcp-behave"><img src="https://protocolprobe.com/api/v1/badge/io.github.navid72m/mcp-behave" alt="ProtocolProbe official badge" /></a>
  <a href="https://testedmcp.com/tools/mcp-behave/"><img src="https://testedmcp.com/badge/mcp-behave.svg" alt="TestedMCP official badge" /></a>
  <a href="https://agentrank-ai.com/tool/navid72m--mcp-behave/"><img src="https://agentrank-ai.com/api/v1/badge/navid72m--mcp-behave" alt="AgentRank official badge" /></a>
</p>

| Source | Score / Metric | Rank & Population | Percentile | Methodology & Window | Evaluated Version | Evaluation Date | Snapshot Retrieved (UTC) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [ProtocolProbe](https://protocolprobe.com/mcp/servers/io.github.navid72m/mcp-behave) | 9/9 record checks met | #620 / 26,107 | Top 2.4% | Public-record checks (9/9) + monthly package downloads (Monthly download window as of 2026-12-07) | `0.8.0` | 2026-12-07 | 2026-12-21 | **Stale** (last confirmed 2026-12-16) |
| [TestedMCP](https://testedmcp.com/tools/mcp-behave/) | 100/100 | #13 / 72 (low-token cost in Security) | Top 18.1% | Automated install/handshake/docs/maintenance/license score; Security category ranked by low-token cost (Point-in-time test (2026-11-20)) | `0.4.2` | 2026-11-20 | 2026-12-21 | Source confirmed |
| [AgentRank](https://agentrank-ai.com/tool/navid72m--mcp-behave/) | 53.6/100 | #15,651 / 24,847 | Top 63.0% | Weighted GitHub & ecosystem signal composite (0-100) (Rolling GitHub snapshot (2026-12-16)) | — | 2026-12-16 | 2026-12-21 | Source confirmed |
| [GetMCPIndex](https://getmcpindex.com/s/io-github-navid72m-mcp-behave) | 404 npm/wk | #1,482 / 3,333 | Top 44.5% | 7-day npm package download count (7-day window ending 2026-12-17) | `0.8.0` | 2026-12-17 | 2026-12-21 | Source confirmed |

> **Scope & caveats:** Automated install/handshake tests (TestedMCP), public-record checks (ProtocolProbe), and GitHub/download popularity indices (AgentRank, GetMCPIndex) are **not** security certifications or audits of `mcp-behave`'s runtime behavior. Package download counts reflect registry fetches and CI/automation activity, not unique users. Evaluation dates and versions reflect when each external tracker last tested or indexed the package, which may lag behind the latest release.
<!-- END:EXTERNAL_RANKINGS -->

## Contributing and license

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).

Do not share private telemetry or credentials in public issues. Report security vulnerabilities privately following [SECURITY.md](SECURITY.md).

Licensed under the [MIT License](LICENSE).

<!-- mcp-name: io.github.navid72m/mcp-behave -->
