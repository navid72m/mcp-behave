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

### Clone and install

Fork the repository on GitHub, then clone your fork:

```bash
git clone https://github.com/<YOUR-GITHUB-USERNAME>/mcp-behave.git
cd mcp-behave

# Add the original repository as the upstream remote.
git remote add upstream https://github.com/navid72m/mcp-behave.git

# Install the project and its test dependencies.
uv sync --extra test
```

The `test` optional dependency group currently installs `pytest`. The project dependencies and optional groups are declared in `pyproject.toml`.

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

If a test fails, check whether it is related to your change and include the failure details in your pull request. Some tests exercise platform-specific tracing behavior, so note the operating system when reporting platform-dependent results.

## 3. Architecture & Codebase Map

The main Python package lives in `src/mcp_behave/`. The following files are useful starting points:

- `cli.py`: command-line entry point and command dispatch.
- `server.py`: MCP server interface, including audit, manifest inspection, client configuration scanning, and read-only telemetry query tools.
- `setup.py` and `setup_config.py`: guided client setup, configuration discovery, validation, backup, and rollback.
- `wrap.py`: inline stdio proxy that monitors MCP traffic and coordinates runtime observation and policy enforcement.
- `tracer_server.py`: MCP interface for the tracer and its runtime event stream.
- `probe.py`: controlled server probing and process setup.
- `launcher.py`: process launch preparation and platform-specific executable handling.
- `linux_tracer.c` and `macos_tracer.c`: native tracing/interposition components for Linux and macOS.
- `telemetry.py` and `telemetry_query.py`: telemetry storage and bounded, read-only queries over retained events.
- `events.py` and `bus.py`: event definitions and event distribution.
- `scanner.py`, `config_scanner.py`, and `manifest.py`: behavioral scanning, client configuration scanning, and manifest handling.
- `lockfile.py`: behavioral lockfile generation and regression checking.
- `report.py`, `scorecard.py`, and `sarif.py`: audit reporting, security scoring, and SARIF output.
- `tests/`: automated tests, including unit, integration, regression, and platform-specific coverage.
- `targets/` and `fixtures/`: test targets and supporting test data.

The package is larger than this map, so use the filenames and tests as entry points when tracing a particular feature.

## 4. Behavioral Lockfiles in Development

When testing server targets:

```bash
# Generate a baseline lockfile.
uv run mcp-behave init python targets/honest_server.py --lockfile test.lock

# Verify compliance with the baseline.
uv run mcp-behave check python targets/honest_server.py --lockfile test.lock
```

## 5. Adding Evasion & Test Targets

When adding new test servers to `targets/`:

1. Keep fixtures minimal and dependency-free.
2. Honest targets must score **100% clean with zero findings**.
3. Malicious/evasive targets must clearly demonstrate a specific behavior (e.g. symlink traversal, delayed network beacon, secret harvesting).
4. Add corresponding assertions to `tests/test_fixture_servers.py` or `tests/test_production_hardening.py`.

## 6. Pull Request Guidelines

1. **Tests pass:** Run the relevant focused tests and, when practical, the full `uv run pytest` suite.
2. **Preserve comments & docs:** Maintain existing docstrings and explanatory comments.
3. **No host contamination:** New tests must never access real user credentials or host files. Always rely on canary isolation or `tmp_path`.
4. **Clean commits:** Use conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`).
5. **Explain behavior changes:** Include the threat scenario or user-facing behavior your change addresses, plus any known limitations.
6. **Keep changes focused:** Prefer a small pull request that is straightforward to review.

### Fork-to-pull-request workflow

1. Create a fork of `navid72m/mcp-behave` on GitHub and clone your fork locally.
2. Add the original repository as the `upstream` remote if you have not already done so.
3. Create a branch for your change:

   ```bash
   git switch -c docs/short-description
   ```

4. Make your changes and run the relevant tests.
5. Commit and push your branch:

   ```bash
   git add <files-you-changed>
   git commit -m "docs: describe your change"
   git push -u origin docs/short-description
   ```

6. Open a pull request on GitHub from your fork and branch into `navid72m/mcp-behave`'s `main` branch. Describe what changed and which tests you ran.

You do not need to open an issue before every contribution. For substantial changes, opening an issue first can help agree on the approach before investing in implementation.

## 7. Release & Pre-Publication Validation Policy

No `mcp-behave` release may be published to PyPI, npm, or the MCP Registry without first passing the mandatory pre-publication validation gate documented in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md):

1. All focused regression tests and full macOS/Linux suites pass, with independent Codex review approval.
2. Distribution artifacts (wheel, sdist, npm tarball) are built locally and their commit, tree, and SHA-256 hashes are recorded.
3. The actual candidate wheel is installed in isolated evaluation containers (no local source imports or `PYTHONPATH` overrides) and validated against the six-server core application suite (MotherDuck MCP, Excel MCP Server, Qdrant MCP, DBHub, MCP Memory Service, and Desktop Commander MCP).
4. Results are compared against the previous published release; any new security regression, unexplained functional failure, or misleading confidence claim blocks publication.
5. Explicit owner approval is required before publishing the exact validated artifacts.

Thank you for helping make `mcp-behave` more reliable and useful.
