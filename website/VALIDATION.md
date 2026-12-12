# Website validation

Reviewed against main at `f34971d` on 2026-12-12. No runtime package, workflow or security policy changes.

## Evidence review

- PyPI and npm registry metadata returned 0.8.0. GitHub's latest Release was v0.5.8. The changelog still labels 0.8.0 unreleased. Installation targets the published Python package. The npm launcher may resolve a different Python version.
- Compared README, CLI parsers, setup adapters, events, attribution, lockfile diff logic, Action, architecture, tracing decisions and qualification notes. The net example requires a closed-world declaration. The sensitive read is independent of read-only status. Attribution is conditional. The process comparison relies on a reviewed baseline.
- The experimental graph uses the specific x86_64 mixed run in CHANGELOG.md and docs/experimental-ebpf.md. Earlier qualification reports, older benchmark data and the historical demos describe different builds or environments. No performance projection is made.
- The composite Action uses incompatible flags for 0.8.0. The site recommends direct CLI steps and explains the discrepancy. There was no verified repository funding destination, so sponsorship inquiries go to the maintainer's site.
- The original landing page linked older releases, used an on-demand recording and offered little opportunity to examine missing evidence. The new example and tracing-gap control keep these limits explicit. Historical material remains available.

## Results

| Chrome viewport | Local LCP | Initial CLS |
| --- | ---: | ---: |
| 1440 × 960 | 132 ms | 0 |
| 1920 × 1080 | 76 ms | 0 |
| 768 × 1024 | 76 ms | 0 |
| 390 × 844 | 80 ms | 0 |

Single unthrottled localhost navigation per size using Chrome PerformanceObserver. The longest Event Timing entry during the final scripted interactions was 48 ms. These figures do not establish production INP, field percentiles or real-device results.

- Visual review covered the header and tracing illustration, phone layout, dashboard, architecture, feature grid and onboarding. Refinements included tighter copy, diagram spacing, wrapping trace headers, underlined links, keyboard menu focus and clearer attribution language.
- Chrome via Playwright checked 320, 390, 768, 820, 1024, 1440 and 1920px widths with no page overflow. Interaction checks at 320, 390 and 1440 included five scenarios, replay, evidence loss, expandable findings, backend changes, benchmark details, copyable command tabs and reduced motion. Mobile keyboard menu and Escape were checked at 390px. No unexpected console or page errors were recorded.
- axe-core 4.10.3 reported zero violations on the tested home and survey states after fixing inline link contrast. Automated checks cannot certify WCAG conformance. Manual screen-reader, Firefox, Safari and physical device testing remain outstanding.
- Survey feedback was mocked. No live submission, client configuration, external server execution or production deployment was performed.
- Both documents parsed without html5lib errors. Node syntax, local link and asset checks, sitemap, structured data and prior home fragments passed. The npm web page returned HTTP 403 to curl. The registry endpoint confirmed the package. GitHub source links were checked against files locally. Other checked destinations responded successfully on initial or repeat checks.
- Parsed setup, audit, wrap, init, check, serve and SARIF arguments with the repository's 0.8.0 parsers, stopping before workload execution. Verified the CLI version. Package installation and real CI were not executed.
- 85 existing tests passed across setup, setup clients, config scanning, lockfiles, SARIF, attribution and events. The site has no framework build, lint or TypeScript pipeline. The full native, privileged and cross-platform suites were outside this website-only validation.

## Critical review

The first screen gives new visitors a product description and install command. The incident example connects the visual identity to evidence a developer can inspect. Maintainers get a separate regression workflow. Security reviewers can distinguish protocol hints, observed effects and unresolved uncertainty. Infrastructure readers can switch tracing backends and inspect the qualified environment. Enterprise reviewers can see where local data resides and where monitoring ends. Contributors have direct links to source, policy and contribution guidance. These are design judgments without user-study or conversion data.
