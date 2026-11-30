# Contributing to mcp-behave

Thank you for your interest in contributing to `mcp-behave`! We welcome contributions that improve observation trustworthiness, expand behavioral regression testing, harden sandbox defenses, and reduce false positives.

Please read the [Code of Conduct](CODE_OF_CONDUCT.md) before participating. For security vulnerabilities, follow the private reporting process in [SECURITY.md](SECURITY.md) rather than opening a public issue.

---

## 1. Development Setup

`mcp-behave` uses [`uv`](https://docs.astral.sh/uv/) for Python environment and dependency management.

### Prerequisites

- Python 3.10, 3.11, or 3.12
- `uv` ([installation instructions](https://docs.astral.sh/uv/getting-started/installation/))
- A C compiler for native tracing components (`clang` on macOS; `gcc` or `clang` on Linux)
- On Linux, `strace` for the tracing tests

The test suite is currently validated in CI on Linux and macOS, not native Windows. Some project modules use Unix-only features, including `fcntl`, so test collection may fail on native Windows. If you are developing on Windows, use WSL2 with a Linux distribution to run the test suite.

On Ubuntu or Debian, install the Linux tracing dependency with:

```bash
sudo apt-get update
sudo apt-get install -y strace
```

On macOS, install the Xcode Command Line Tools if a C compiler is not already available:

```bash
xcode-select --install
```

### Fork, clone, and install

1. Fork [`navid72m/mcp-behave`](https://github.com/navid72m/mcp-behave) on GitHub.
2. Clone your fork, replacing `YOUR-GITHUB-USERNAME` with your GitHub username:

   ```bash
   git clone https://github.com/YOUR-GITHUB-USERNAME/mcp-behave.git
   cd mcp-behave
   ```

3. Add the original repository as the `upstream` remote:

   ```bash
   git remote add upstream https://github.com/navid72m/mcp-behave.git
   ```

4. Install the project and its test dependencies:

   ```bash
   uv sync --extra test
   ```

The `test` optional dependency group currently installs `pytest`. Project dependencies and optional groups are declared in `pyproject.toml`. If you already have an `upstream` remote, do not add it a second time.

## 2. Running Tests

Run the complete test suite:

```bash
uv run pytest
```

Run a focused test file while working on a specific area:

```bash
uv run pytest tests/test_server.py
uv run pytest tests/test_setup.py
uv run pytest tests/test_wrap_lifecycle.py
```

You can also select tests by keyword:

```bash
uv run pytest -k "lockfile or canary"
```

The GitHub Actions CI workflow runs tests on Ubuntu with Python 3.10, 3.11, and 3.12, and on macOS with Python 3.12. Linux CI installs `strace` before running the suite. The workflow also builds the distribution and checks its package metadata. If a test fails locally, include the command, operating system, Python version, and relevant failure output when reporting the problem. Do not describe a test run as passing unless you ran it.

## 3. Architecture & Codebase Map

The main Python package lives in `src/mcp_behave/`. These files are useful starting points when exploring the code:

- `cli.py`: command-line entry point and command dispatch.
- `server.py`: MCP server interface. Its seven tools are `audit_server`, `inspect_manifest`, `scan_client_configs`, `list_monitored_servers`, `get_security_overview`, `get_session_summary`, and `query_runtime_events`.
- `setup.py`, `setup_config.py`, and `install.py`: guided client setup, configuration discovery, validation, backup, rollback, and client installation management.
- `wrap.py`: inline stdio proxy that monitors MCP traffic and coordinates runtime observation and policy enforcement.
- `probe.py`, `launcher.py`, `tracer_server.py`, and `analyze.py`: target process startup, native tracing, event collection, and behavioral trace analysis.
- `inspect.py` and `lint.py`: live inspection of correlated MCP and operating-system activity, and offline static manifest checks.
- `attribution.py`, `events.py`, and `bus.py`: request attribution, behavioral event definitions, and event distribution.
- `enforce.py`, `sandbox.py`, and `seatbelt.py`: runtime policy enforcement, container isolation, and macOS sandbox profile support.
- `ebpf/`: Linux eBPF-based runtime event collection.
- `canary.py` and `heuristics.py`: canary token tracking and reusable security-content heuristics.
- `identity.py`, `manifest.py`, `approve.py`, and `lockfile.py`: package identity checks, manifest handling, approval of behavioral changes, and behavioral baseline generation and regression checking.
- `config.py` and `config_scanner.py`: project configuration and MCP client configuration scanning.
- `telemetry.py` and `telemetry_query.py`: telemetry storage and bounded, read-only queries over retained events.
- `report.py`, `scorecard.py`, and `sarif.py`: audit reporting, security scoring, and SARIF output.
- `push.py`: submission of JSON audit results to the mcp-behave dashboard.
- `linux_tracer.c` and `macos_tracer.c`: native tracing/interposition components for Linux and macOS.
- `tests/`: automated tests, including unit, integration, regression, and platform-specific coverage.
- `targets/` and `fixtures/`: test targets and supporting test data.

This is an orientation map, not an exhaustive module reference. For a feature, start with the relevant module and follow its related tests.

## 4. Behavioral Lockfiles in Development

When testing server targets:

```bash
# Generate a baseline lockfile.
uv run mcp-behave init --lockfile test.lock -- python targets/honest_server.py

# Verify compliance with the baseline.
uv run mcp-behave check --lockfile test.lock -- python targets/honest_server.py
```

## 5. Adding Evasion & Test Targets

When adding new test servers to `targets/`:

1. Keep fixtures minimal and dependency-free.
2. Honest targets must score **100% clean with zero findings**.
3. Malicious/evasive targets must clearly demonstrate a specific behavior (e.g. symlink traversal, delayed network beacon, secret harvesting).
4. Add corresponding assertions to `tests/test_fixture_servers.py` or `tests/test_production_hardening.py`.

## 6. Pull Request Guidelines

1. **Run relevant tests:** Run focused tests for the code you changed and, when practical, the full `uv run pytest` suite. Include the commands and results in your pull request.
2. **Preserve comments and documentation:** Maintain useful docstrings and explanatory comments.
3. **Avoid host contamination:** New tests must never access real user credentials or unrelated host files. Use the project's canary isolation or pytest's `tmp_path` fixture.
4. **Use clear commits:** Conventional commit prefixes such as `feat:`, `fix:`, `docs:`, and `test:` are preferred.
5. **Explain behavior changes:** Describe the threat scenario or user-facing behavior your change addresses, along with known limitations.
6. **Keep changes focused:** Prefer a small pull request that is straightforward to review.

### Fork-to-pull-request workflow

After forking and cloning your fork, add the original repository as the `upstream` remote as shown in the setup steps above.

If you want to start from the latest upstream `main` branch, update your local `main` before creating your feature branch:

```bash
git fetch upstream
git switch main
git merge --ff-only upstream/main
```

Then make your changes:

1. Create a branch for the change:

   ```bash
   git switch -c docs/short-description
   ```

2. Make the change and run the relevant tests.
3. Review the files you changed:

   ```bash
   git status
   git diff --check
   git diff
   ```

4. Commit and push your branch. Replace `path/to/changed-file` with the path to the file you edited:

   ```bash
   git add path/to/changed-file
   git commit -m "docs: describe your change"
   git push -u origin docs/short-description
   ```

5. Open a pull request on GitHub from your fork and branch into `navid72m/mcp-behave`'s `main` branch. In the description, summarize the change, link any related issue, list the tests you ran, and mention anything you could not test.

New contributors can start with the [good-first-issue list](https://github.com/navid72m/mcp-behave/labels/good%20first%20issue). You do not need to open an issue before every contribution. For substantial changes, opening an issue first can help agree on the approach before investing in implementation.

## 7. Release & Pre-Publication Validation Policy

No `mcp-behave` release may be published to PyPI, npm, or the MCP Registry without first passing the mandatory pre-publication validation gate documented in [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md):

1. All focused regression tests and full macOS/Linux suites pass, with independent Codex review approval.
2. Distribution artifacts (wheel, sdist, npm tarball) are built locally and their commit, tree, and SHA-256 hashes are recorded.
3. The actual candidate wheel is installed in isolated evaluation containers (no local source imports or `PYTHONPATH` overrides) and validated against the six-server core application suite (MotherDuck MCP, Excel MCP Server, Qdrant MCP, DBHub, MCP Memory Service, and Desktop Commander MCP).
4. Results are compared against the previous published release; any new security regression, unexplained functional failure, or misleading confidence claim blocks publication.
5. Explicit owner approval is required before publishing the exact validated artifacts.

Thank you for helping make `mcp-behave` more reliable and useful.
