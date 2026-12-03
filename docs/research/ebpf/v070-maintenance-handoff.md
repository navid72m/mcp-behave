# Stable `v0.7.0` Maintenance Release Handoff (Independent of eBPF)

- **Protected `main` Baseline:** `761289a3847fde9929049b3e6d556604eeaad151`
- **Patch Artifact:** `docs/research/ebpf/v070-false-assurance-fix.patch` (`3,295` bytes, SHA-256 `dc2a62451c1bd8920d2603dd0f5eac564a0e1c9f69988f51c61f6864a2d8ac27`)
- **Published `v0.7.0` PyPI Digests:**
  - `mcp_behave-0.7.0-py3-none-any.whl`: `f7e99e3bbca1f732cbbafb960effea53854e41958c145685e589e63238589920`
  - `mcp_behave-0.7.0.tar.gz`: `ca1daa8fcaa34b1409a0853174412845a9b4eae7e0c31276a55f6b91e3d336f0`

## Scope
This maintenance patch is **strictly independent** of `dev/ebpf-experimental` and addresses false-assurance reporting in the stable interposition/untraced backend (`src/mcp_behave/probe.py`, `src/mcp_behave/report.py`, `tests/test_ebpf.py`).

## Verification & Publication Prerequisites
1. Verified `patch -p1 --dry-run < docs/research/ebpf/v070-false-assurance-fix.patch` applies cleanly to `main` (`761289a`).
2. Before publishing a maintenance release (e.g., `v0.7.1`):
   - Apply patch on a clean maintenance branch off `main` (`761289a`).
   - Run full macOS & Linux stable-backend `pytest` suites.
   - Obtain explicit owner approval for version bump, tag, and PyPI/GitHub publication.
