# mcp-behave website

The Pages artifact is the existing `docs/` directory. HTML, CSS, JavaScript, SVG and the licensed Inter font are served directly. There is no build, package install, site analytics or remote resource dependency on the home page. The survey keeps the existing FormSubmit email option, identifies that processor and excludes the reply address field from public drafts.

## Preview and checks

Run from the repository root with Python 3.10+ and Node for the syntax checks.

```sh
python3 website/check.py
node --check docs/ui/site.js
node --check docs/ui/survey.js
python3 -m http.server 8473 --bind 127.0.0.1 --directory docs
```

Open [localhost](http://127.0.0.1:8473/). Use HTTP on localhost for the Clipboard API. The page also supports selecting a command if permission is denied. The survey sends real data on submission. Mock the endpoint during testing.

## Design and maintenance

The same document search runs through the header trace, declaration comparison, investigation and lockfile diff. A sensitive file read, a closed-world violation and a new subprocess represent three different reasons to investigate. The diagram is conceptual. The proxy observes supported operations and does not mediate all system calls.

- Edit semantic copy, diagrams and code examples in `docs/index.html`. Keep the original fragment IDs. Documentation links resolve against the repository because Pages uploads unrendered Markdown.
- Edit tokens and components in `docs/ui/site.css`. Inter handles reading text and the system monospace stack handles evidence. Cyan identifies activity, green indicates an expected observation, amber invites review and red marks a violated declaration. Text conveys every state. Borders separate observations from interpretations.
- The layout moves to compact navigation at 1000px, a single-column hero at 800px and phone controls at 590px. Check 320px, keyboard focus, reduced motion and zoom when changing controls.
- Synthetic scenarios in `docs/ui/site.js` render with DOM text nodes. No command is executed by the demo. IntersectionObserver pauses offscreen motion. Keep example addresses in documentation ranges. Recheck severity and flags against the implementation before changing package pins.
- Keep the canonical domain, sitemap, social image and structured data aligned. The project-level robots file only takes effect if served at the host root. Coordinate the host-level sitemap directive separately.

## Publishing

Only after owner approval, review the branch changes and use the normal main-branch review process. The existing `.github/workflows/pages.yml` uploads all of `docs/` on a qualifying push to main. It also supports manual dispatch. Check the Pages run and verify both canonical pages, anchors, social image and survey links on the public host. No deployment is required for local preview.
