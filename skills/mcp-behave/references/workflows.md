# Workflow examples (mcp-behave 0.8.0)

These are examples, not automatic actions. Follow the authorization, isolation and privacy rules in SKILL.md. Substitute only verified targets and paths. Never paste tokens into shell commands or reports.

## Preflight

```bash
command -v uvx
uvx mcp-behave@0.8.0 --version
uvx mcp-behave@0.8.0 --help
uvx mcp-behave@0.8.0 audit --help
uvx mcp-behave@0.8.0 wrap --help
uvx mcp-behave@0.8.0 serve --help
```

The first invocation of uvx may fetch dependencies. The Python package is pinned here because the npm launcher can resolve a different Python version. Check actual CLI output and stop on a mismatch. Never run a placeholder target literally.

## Antigravity setup

```bash
uvx mcp-behave@0.8.0 setup --client agy --dry-run
```

For a known existing local server called `playwright`, preview explicit selection:

```bash
uvx mcp-behave@0.8.0 setup --client agy --server playwright --assistant --dry-run
```

After user approval and client shutdown, repeat without `--dry-run` and review the interactive confirmation. Use the printed rollback command if recovery is needed; do not overwrite later edits. The backup may contain secrets. Restart the client and test an authorized harmless call.

## Manual wrap + serve example

The following is a generic JSON configuration fragment for a client that supports `mcpServers`. It is not a complete replacement configuration and is not for Codex TOML. Replace `/absolute/private/state` with an existing user-owned private location and use absolute executable paths if the GUI client cannot resolve PATH. Preserve original target arguments, environment, and other entries. Use a pinned and reviewed target package rather than `@latest`.

```json
{
  "mcpServers": {
    "my-server": {
      "command": "uvx",
      "args": ["mcp-behave@0.8.0", "wrap", "--server", "my-server", "--state-dir", "/absolute/private/state", "--", "python", "-m", "your_mcp_server"]
    },
    "mcp-behave": {
      "command": "uvx",
      "args": ["mcp-behave@0.8.0", "serve", "--state-dir", "/absolute/private/state"]
    }
  }
}
```

Confirm flags against the release help. The assistant must use the same state directory as wrap, must not be wrapped recursively, and must retain its default deny-active-execution posture. Do not enable detailed runtime fields without a specific need and permission.

## Audit output and baseline

Inspect help first. The following commands use placeholder modules, to be replaced with approved targets:

```bash
uvx mcp-behave@0.8.0 audit --json -- python -m your_mcp_server
uvx mcp-behave@0.8.0 audit --sarif -- python -m your_mcp_server
uvx mcp-behave@0.8.0 init --help
uvx mcp-behave@0.8.0 check --help
```

Only run active audits in the authorized environment. Check process exit status AND report integrity; a successful exit is not an assurance verdict. Use actual version-specific baseline flags from help; don't assume a clean check means complete coverage.

## Example interpretation

A monitored browser session may finish all RPCs successfully while reporting a SIP-protected descendant, dropped telemetry and sensitive configuration file accesses during package startup. Report functional success separately from partial native visibility. Investigate npm startup separately from tool calls. Do not infer credential transmission from a sensitive path alert or conclude there were no other connections from a small observed event count. Repeat with a pinned, preinstalled target and synthetic browser profile only if authorized.

## Authoritative sources

- [Public 0.8.0 release](https://pypi.org/project/mcp-behave/0.8.0/)
- [Release source and README](https://github.com/navid72m/mcp-behave/tree/6db4a8a48d6547533672b6a4da2295dc03ff61fc)
- [Setup and rollback](https://github.com/navid72m/mcp-behave/blob/6db4a8a48d6547533672b6a4da2295dc03ff61fc/docs/setup.md)
- [Wrap and serve walkthrough](https://github.com/navid72m/mcp-behave/blob/6db4a8a48d6547533672b6a4da2295dc03ff61fc/examples/demo/WRAP_SERVE.md)
- [Security policy](https://github.com/navid72m/mcp-behave/blob/6db4a8a48d6547533672b6a4da2295dc03ff61fc/SECURITY.md)
