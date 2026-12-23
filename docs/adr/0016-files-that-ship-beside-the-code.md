# ADR-0016: Files that ship beside the code

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-24 |
| Deciders | Project lead, packaging owner |
| Issue | #287 (E39-01) |
| Affects | `codekavach.core.resources`, `hatch_build.py`, `codekavach.analysis.rules.loader`, `codekavach.server.config` |

## Context and problem statement

The rule packs, the risk knowledge base, the sample project, the example policies and the built dashboard live next to `src/` in the repository. The code found each of them by walking up from its own file, and only the knowledge base was put into the wheel. An installation from the wheel, with `uv tool install` or through the GitHub Action therefore had no rule packs: the scan logged a warning, found less, and ended as if nothing were wrong. Where do these files live in an installation, and what happens when one is missing?

## Decision drivers

- Every way to install CodeKavach must find the same weaknesses.
- A scan that looks for less must not look like a clean scan.
- Contributors edit rules and policies at the top of the repository, not inside the Python package.

## Considered options

1. Move the files into `src/codekavach/`.
2. Copy them into the package when the wheel is built, and find them through one function.
3. Keep them outside the wheel and download them on first use.

## Decision outcome

Option 2. `codekavach.core.resources.BUNDLED` lists each directory with its place in the package and in a checkout. The build hook `hatch_build.py` copies them into the wheel from that table, and `bundled()` finds them: in the package first, in the checkout second. An editable install copies nothing. The source archive holds the same files, so a wheel can be built from it.

A configured rule pack that is not there is the error `RulePackNotFoundError`. `codekavach scan` refuses to start (`rule_pack_not_found`, exit code 2); in the server the analysis stage fails and the scan is shown as completed with errors; the required check `rules:packs` of `codekavach doctor` fails.

A build without a source directory stops. The dashboard is the exception, because it needs Node: a wheel built without it has the API only, and the release workflow sets `CODEKAVACH_BUILD_REQUIRE_DASHBOARD=1`, which makes it mandatory.

Option 1 was rejected because the paths are part of the documented repository layout. Option 3 was rejected because CodeKavach has to work offline and has one outbound path (ADR-0003).

### Consequences (positive, negative, neutral)

- Positive: a wheel, an image and a checkout give the same findings, and a test compares them.
- Positive: the air-gapped installer no longer copies rule packs or names them in `config.toml`.
- Negative: the wheel is larger, by about 4 MB with the dashboard.
- Negative: the sample project contains deliberately vulnerable code and synthetic secrets, so a scanner that looks at installed packages may report them. They are under `codekavach/samples/`, and every planted value is in the ground-truth manifest.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `tests/integration/test_wheel_install.py` builds and installs the wheel, compares its rules and findings with the checkout, and checks that an installation without rules refuses to scan.
- The `build` job of `ci.yml` checks that the wheel holds the rules, the knowledge base and the sample.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The prompt names a rule only when its id is in the shipped packs; without them it said `custom-rule`, which disclosed less, not more. No connection is added (I1).

## Links

- [ADR-0003: single egress](0003-single-egress.md)
