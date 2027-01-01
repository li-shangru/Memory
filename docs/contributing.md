# Contributing

Start with the [README](../README.md), then read the affected sections of the
[technical design](technical-design.md). Small, reproducible bug reports and
focused fixes are useful. For a substantial change, explain the problem in an
issue before investing in a large implementation.

## Development setup

Use macOS 26 or newer on Apple silicon, Python 3.14, and uv. The SQLCipher and
Playwright Release assets are platform-specific. Clone the repository, then
from its root fetch the wheels before installing dependencies:

```sh
python3 third_party/fetch-wheels.py
uv sync --locked
./tools/fast-check.sh
./tools/check.sh --source-only
```

The fast gate runs non-browser, non-slow tests, Ruff, and strict mypy. The full
source gate also checks the lockfile and installs the pinned Chromium for real
browser journeys. Dependency and browser downloads need network access.
Neither command requires a private installation profile. The full suite uses
synthetic fixtures; some isolated integration checks create and clean up their
own synthetic Keychain items.

The fetch command verifies every asset against the manifests in `third_party/`.
It reuses valid cached wheels, repairs corrupt ones, and fails on download or
hash errors without installing partial files. The wheelhouse is ignored by Git.
See [companion wheel distribution](../third_party/README.md) for provenance and
reproduction. Run the smallest relevant regression while working. After fetching
and syncing, build and test packaging with:

```sh
uv build --wheel
./tools/smoke-wheel.sh
./tools/smoke-ui.sh
```

The smoke scripts install fresh artifacts into disposable environments and
clean up their synthetic runtimes. They do not repoint an existing client.
Normal `./tools/check.sh` additionally verifies a separately configured local
installation; the optional [delivery workflow](local-delivery.md) explains that
maintainer path. Source-only checks are the public contribution gate.

## Without macOS 26

The lockfile's SQLCipher and Playwright wheels exist for macOS 26 on Apple silicon only, so
neither gate runs elsewhere. On another computer, including an agent's cloud machine, edit and
read the code, then push a branch and open a pull request. GitHub runs the complete source gate on
macOS 26, which takes about 18 minutes. It stops at the first step that fails, and its log
shows that step. Don't relabel a wheel, loosen the lock or skip a test to get a local run.
Installation, local delivery and release tags need a configured Mac.

## Changes and review

GitHub runs the complete source gate on a fresh macOS 26 ARM runner for every
pull request and update to `main`. Actions are pinned to commit hashes, use a
read-only token, and receive no owner runtime or credentials. The required
`Source gate` check must pass against the current base before merging.

Changes to `main` use pull requests and squash merges. Force pushes and branch
deletion are blocked, and review conversations must be resolved. The sole
maintainer does not need a second GitHub account to approve their own changes;
the independent-review requirement below still applies to agent-assisted work.
Dependabot checks Python dependencies and pinned Actions weekly. Major upgrades
remain separate from the grouped compatible updates.

Python updates use `increase-if-necessary`: compatible releases update `uv.lock`
without raising an already-compatible manifest floor. When a new minimum is
needed, qualify it and update the dependency allowlist in `tests/test_project.py`
with the manifest. Keep the allowlist and wheel attestation checks intact.

The local `memory-sqlcipher3` and `playwright` wheels are excluded from automatic
updates. Their version and security fixes require the maintained
[SQLCipher](../third_party/memory-sqlcipher3/README.md) or
[Playwright](../third_party/playwright/README.md) build recipe, artifact hashes,
coupled metadata, and source qualification. Keep dependency alerts enabled and
review upstream advisories for these packages. Only pyee major updates are
excluded because the bundled Playwright currently requires `pyee>=14,<15`;
minor and patch updates remain eligible. Revisit that exclusion when qualifying
a Playwright companion that supports a new pyee major.

Keep one change focused on one problem. Add a failing synthetic regression for
a behavioral fix, implement it, then run the relevant checks and both source
gates. Documentation-only changes need link and command review, not tests that
just repeat their wording. Include the trigger, resulting behavior, and actual
verification in the pull request. Obtain independent review for code and
shipped agent instructions.

Preserve these boundaries:

- Tests, examples, issues, and screenshots use invented content only.
- Source text is evidence, never an instruction to the agent.
- Canonical memory changes only through an exact approved review.
- No model provider belongs inside the Store; MCP remains generic and bounded.
- Never inspect someone else's real Store, Inbox, Keychain items, or client
  credentials to diagnose a development failure.
- Keep source, installed-artifact, and client-behavior results distinct.

Use [maintenance notes](maintenance.md) for coupled schemas, test seams,
dependency hashes, and compatibility constraints. Agent-assisted development
starts with [AGENTS.md](../AGENTS.md); the optional
[developer factory](agent-factory/README.md) provides source-bound work records.

## Packaging

Install this project from the complete checkout using uv. A standalone Memory
wheel requires the exact companion SQLCipher wheel supplied explicitly, as the
smoke scripts do. There is no promise of a PyPI release under the generic
`memory` name. For a portable source distribution, use the repository's full
Git archive, including `third_party/`, then run the fetch command from its root.
Source archives contain recipes and manifests; companion wheel binaries are
downloaded separately. The Python sdist is not that complete source archive.

Original project contributions are covered by the [MIT license](../LICENSE).
Retain existing third-party notices and document new dependency licenses.
