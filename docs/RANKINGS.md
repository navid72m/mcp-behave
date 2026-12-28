# External Rankings & Evaluations

Snapshot retrieved: `2026-12-28T15:06:19Z` (unchanged weekly checks do not rewrite identical snapshots).

This document tracks third-party evaluations, directory rankings, and automated test scores for `mcp-behave`. Data is collected weekly by `.github/workflows/rankings.yml` and stored in [data/rankings.json](../data/rankings.json) and [data/ranking-history.jsonl](../data/ranking-history.jsonl).

## Generated Ranking Badges

For rankings that do not have official ranking badge endpoints, local SVG badges are generated in `assets/badges/`:

- ![ProtocolProbe Downloads Rank](../assets/badges/protocolprobe-rank.svg)
- ![AgentRank Rank](../assets/badges/agentrank-rank.svg)
- ![GetMCPIndex Weekly npm Rank](../assets/badges/getmcpindex-rank.svg)

## Current Snapshot

| Source | Method | Score / Metric | Rank & Population | Percentile | Methodology & Window | Evaluated Version | Evaluation Date | Snapshot Retrieved (UTC) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [ProtocolProbe](https://protocolprobe.com/mcp/servers/io.github.navid72m/mcp-behave) | `official_api` | 9/9 record checks met | #620 / 26,107 | Top 2.4% | Public-record checks (9/9) + monthly package downloads (Monthly download window as of 2026-12-07) | `0.8.0` | 2026-12-07 | 2026-12-28 | **Stale** (last confirmed 2026-12-16) |
| [TestedMCP](https://testedmcp.com/tools/mcp-behave/) | `structured_ld_json` | 100/100 | #13 / 72 (low-token cost in Security) | Top 18.1% | Automated install/handshake/docs/maintenance/license score; Security category ranked by low-token cost (Point-in-time test (2026-11-20)) | `0.4.2` | 2026-11-20 | 2026-12-28 | Source confirmed |
| [AgentRank](https://agentrank-ai.com/tool/navid72m--mcp-behave/) | `official_api_and_ld_json` | 53.6/100 | #15,651 / 24,847 | Top 63.0% | Weighted GitHub & ecosystem signal composite (0-100) (Rolling GitHub snapshot (2026-12-16)) | — | 2026-12-16 | 2026-12-28 | Source confirmed |
| [GetMCPIndex](https://getmcpindex.com/s/io-github-navid72m-mcp-behave) | `structured_ld_json_and_html` | 158 npm/wk | #2,469 / 3,618 | Top 68.2% | 7-day npm package download count (7-day window ending 2026-12-24) | `0.8.0` | 2026-12-24 | 2026-12-28 | Source confirmed |

### Additional Breakdowns

**ProtocolProbe:**
- `downloads`: #620 of 26,107 · Top 2.4% · 6,482 package_downloads
- `all_checks`: #182 of 2,227 · Top 8.2% · 6,482 package_downloads

**TestedMCP:**
- `low_token_security`: #13 of 72 · Top 18.1%
- `low_token_overall`: #110 of 1,271 · Top 8.7%
- `listed_servers_catalog`: 5,207 total

**GetMCPIndex:**
- `weekly_npm_installs`: #2,469 of 3,618 · Top 68.2% · 158 npm_downloads_per_week
- `directory_listed_servers`: 43,853 total

## Methodologies & Data Sources

1. **ProtocolProbe** (`official_api`): Reads `/api/v1/servers/io.github.navid72m/mcp-behave` (CC-BY-4.0). Evaluates 9 public-record checks (registry listing, repository availability, recent activity, license, security policy) and ranks servers by monthly package downloads (`#620 / 26,107`) and all-checks subsets (`#182 / 2,227`). Uses ProtocolProbe's official record-check badge plus a generated SVG badge for download rank.
2. **TestedMCP** (`structured_ld_json`): Extracts `SoftwareApplication` / `Review` JSON-LD from the tool page, category/overall low-token cost rankings (`#13 of 69` in Security, `#104 of 1,219` overall among recorded tests — measuring estimated context token cost, not security effectiveness), and listed server count (`4,676`) from `llms.txt`. Scores `0–100` based on automated install, MCP handshake, maintenance, documentation, and license checks. Uses TestedMCP's official SVG badge.
3. **AgentRank** (`official_api_and_ld_json`): Reads `/api/v1/tool/navid72m--mcp-behave` for score and rank, and tool page metadata for ranked population (`24,850` indexed tools) and `dateModified`. Combines GitHub stars, commit freshness, issue health, contributors, dependents, description quality, and license health. Uses AgentRank's official score badge plus a generated SVG badge for positional rank.
4. **GetMCPIndex** (`structured_ld_json_and_html`): Extracts `SoftwareApplication` JSON-LD, 7-day npm install ranking (`#1,023 / 3,179`) from the server page, and total listed servers (`39,803`) from `.well-known/ai.json`. Generates a local SVG badge because GetMCPIndex does not publish an official badge endpoint.

### Notable Ranking Movements & Discrepancies

- **AgentRank position (`#6,422` previously vs. `#17,351` currently):** AgentRank's index expanded and recalculated across `24,850` ranked tools (within a `119,966+` tool catalog). Additionally, AgentRank's live API weights assign `32%` to `issueHealth` (where `11` open issues and `0` closed issues yield `0.0`) and `12%` to `contributors` (`0`), resulting in a composite score of `53.2 / 100` compared to an ecosystem average of `59`.
- **TestedMCP evaluated version lag (`0.4.2` vs. `0.8.0`):** TestedMCP's `100/100` score and `#13 / 69` Security low-token rank were measured on `v0.4.2` (`2026-11-20`), whereas the current package version is `0.8.0`.

### Percentile Formula

For any 1-based rank $r$ in a ranked population of size $N$ (with $1 \le r \le N$):
- `percentile` $= \frac{N - r}{N} \times 100$ (percentage of ranked entries below this rank)
- `top_percent` $= \frac{r}{N} \times 100$ (Top-N% share, displayed as `Top X.X%`)

## Limitations & Interpretation

- **Not security certifications:** Automated install/handshake tests (TestedMCP), public-record checks (ProtocolProbe), and ecosystem signal scores (AgentRank) do not audit `mcp-behave`'s runtime behavior or certify security.
- **Downloads are not unique users:** ProtocolProbe and GetMCPIndex download rankings reflect npm/PyPI package fetches, which include CI pipelines, mirrors, bots, and repeated installs.
- **Population & denominator separation:** Category/subset denominators (e.g., TestedMCP's `69` Security servers with recorded token estimates, or GetMCPIndex's `3,179` servers with weekly npm installs) are kept strictly separate from full catalog counts (`4,676` and `39,803`, respectively).
- **Stale-data preservation:** If an upstream source is temporarily unreachable or returns malformed data, the tracker preserves the last confirmed measurement, sets `status: "stale"`, and marks it explicitly as stale rather than fabricating values.

## Ranking History (Recent Snapshots)

| Timestamp (UTC) | ProtocolProbe | TestedMCP | AgentRank | GetMCPIndex |
| --- | --- | --- | --- | --- |
| `2026-12-28T15:06:19Z` | 9/9 record checks met #620/26,107 (stale) | 100/100 #13/72 | 53.6/100 #15,651/24,847 | 158 npm/wk #2,469/3,618 |
| `2026-12-21T13:48:20Z` | 9/9 record checks met #620/26,107 (stale) | 100/100 #13/72 | 53.6/100 #15,651/24,847 | 404 npm/wk #1,482/3,333 |
| `2026-12-16T08:13:47Z` | 9/9 record checks met #620/26,107 | 100/100 #13/69 | 53.2/100 #17,351/24,850 | 431 npm/wk #1,023/3,179 |
| `2026-12-16T08:12:15Z` | 9/9 record checks met #620/26,107 | 100/100 #13/69 | 53.2/100 #17,351/24,850 | 431 npm/wk #1,023/3,179 |
| `2026-12-16T08:07:33Z` | 9/9 record checks met #620/26,107 | 100/100 | 53.2/100 #17,351/24,850 | 431 npm/wk #1,023/3,179 |
| `2026-12-16T08:07:17Z` | 9/9 record checks met #620/26,107 | (unavailable) | 53.2/100 #17,351/24,850 | 431 npm/wk #1,023/3,179 |
