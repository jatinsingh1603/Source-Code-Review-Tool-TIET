# CodeKavach

[![CI](https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET/actions/workflows/ci.yml)

**Privacy-preserving, LLM-assisted secure source code review.**

*Kavach* (कवच) means armour: CodeKavach lets an organisation get a standards-based security review of its source code from any large language model, **while keeping secrets and personal data local, and minimising and measuring how much business logic is disclosed to the LLM provider.**

> Status: a working product: web dashboard, REST API, command line, VS Code extension, GitHub Action, privacy layer with an egress ledger, audit reports and an evaluation harness. You install it from this repository; no release has been tagged yet. What it does not protect is stated under [Known limits](#known-limits).

**Hosted preview:** <https://jatinsingh1603.github.io/Source-Code-Review-Tool-TIET/> shows the dashboard on synthetic sample data. It is answered in your browser, with no server and no model behind it; choose *Explore the preview*. To scan code, [install CodeKavach](#quickstart).

## What it is

CodeKavach finds vulnerabilities in source code with deterministic engines, lets a large language model judge and explain each candidate, and produces an audit-style report. Between the two it puts a **privacy layer**: secrets and personal data are redacted, identifiers are pseudonymised, only a minimal slice of code is prepared, an **egress guard** blocks anything that still contains a known secret or business term, and an **egress ledger** records each payload that was sent or blocked, so the claim "this is what the provider saw" can be checked.

![The Overview of a scanned sample project: open findings by severity, the privacy score and the risk matrix](docs/img/dashboard-overview.png)

*Privacy Inspect: the original on the left, what the model receives on the right.*

![Privacy Inspect: the original code next to the pseudonymised payload](docs/img/dashboard-inspect.png)

The screens show the bundled KavachBank sample, scanned offline with the `mock` provider.

## Quickstart

One command sets up the dashboard, the REST API and the CLI, starts the server and prints the address and the first password:

```bash
git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach
cd codekavach
./setup.sh                    # Linux, macOS, WSL
.\setup.ps1                   # Windows (PowerShell)
```

It uses Docker when Docker is running, and otherwise sets up a local installation with [uv](https://docs.astral.sh/uv/) (and Node 20 for the web pages). `./setup.sh --check` tests the installation, `--stop` stops it, `--help` lists the rest. Run it again after `git pull` to update. The manual steps, the options and the troubleshooting table are in [Installation](docs/guide/install.md).

**The CLI alone**, with uv (which installs Python 3.12 if needed):

```bash
uv sync --all-extras
uv run codekavach selftest --out selftest-out    # offline check on the sample project; writes a report
uv run codekavach scan PATH --provider mock      # scan your own project; nothing leaves the machine
```

The PDF report needs the Pango libraries ([table](docs/guide/install.md#from-a-checkout-with-uv)); without them the self-test says so and writes the other formats. To run the dashboard from a checkout by hand, build its pages first: `(cd ui && npm ci && npm run build)`, then `uv run codekavach serve`.

A new server has no project: add your own under **Getting started**, or the bundled KavachBank sample with `./setup.sh --sample`. Without a key, scan with the `mock` or `replay` provider; nothing leaves the machine. With a key: `uv run codekavach scan PATH --provider agentrouter --accept-egress`. AgentRouter is a gateway: it receives every payload in addition to the vendor of the model, and its terms have not been verified by this project. Read [Using AgentRouter](docs/guide/providers.md#using-agentrouter) before you send client code.

### If something fails

| Problem | What to do |
|---------|------------|
| The port is in use | `./setup.sh --port 8090` |
| The build cannot reach the network | Behind a proxy set `HTTPS_PROXY`, and configure Docker's proxy for the image build |
| No usable keyring (WSL, a headless server) | Use a passphrase for the vault: in your user configuration set `privacy.vault.key_source = "passphrase"` and `privacy.vault.passphrase = "env:NAME"`. `setup.sh` does it for you in local mode |
| No PDF report | Install the Pango libraries, or use the Docker image, which has them |
| The dashboard address shows no web pages | They were not built: install Node 20 and run `./setup.sh` again |

`./setup.sh --check` names the part that fails; the [installation guide](docs/guide/install.md#troubleshooting) has more.

## Documentation

| For | Read |
|-----|------|
| First scan and dashboard tour | [User guide](docs/guide/user-guide.md) |
| Reading a report, the attestation and the ledger | [Auditor guide](docs/guide/auditor-guide.md) |
| Docker deployment, users, policy | [Admin guide](docs/guide/admin-guide.md) |
| AgentRouter, OpenAI, Anthropic, Ollama | [Provider guide](docs/guide/providers.md) |
| The privacy approach and its limits | [Whitepaper](docs/guide/whitepaper.md) |
| Detection and leakage measurements | [Evaluation guide](docs/guide/evaluation.md), [results](docs/research/results/README.md) |
| Commands and API | [CLI reference](docs/reference/cli.md), [REST API](docs/reference/rest-api.md) |
| Taking over an installation | [Hand-over](docs/handover.md), [offline self-test](docs/guide/selftest.md) |
| Questions a security team asks | [Security questions and answers](docs/guide/faq.md) |

Build the documentation site locally with `make docs` (strict, offline build into `site/`) or preview it with `make docs-serve`; [tools/docs/README.md](tools/docs/README.md) describes how it is put together.

## The problem

LLMs are good at reasoning about vulnerable code, but a bank, a hospital or a product company cannot paste its source code into a third-party model. The code *is* the business: pricing rules, risk engines, fraud logic, partner integrations, and, too often, hardcoded credentials and customer data in fixtures. Conventional SAST tools keep code local but produce noisy results with little reasoning, and they cannot explain impact the way an auditor does.

## The approach

CodeKavach does the heavy lifting locally and sends the LLM only what it needs to judge a specific candidate, in a form designed to reveal as little as possible about the rest of the system.

```
 repository
     |
     v
 [1] Ingest & parse ............ tree-sitter ASTs, symbol tables, call graph        (local)
 [2] Deterministic analysis .... SAST engines, secrets, SCA, IaC, taint engine      (local)
 [3] Candidate findings ........ source -> sink paths, rule hits, hotspots          (local)
 [4] PRIVACY LAYER ............. redact secrets/PII -> slice -> pseudonymise        (local)
     |                           + egress ledger: every byte that leaves is logged
     v
 [5] LLM reasoning ............. any provider or a self-hosted model               (remote or local)
     |
     v
 [6] De-pseudonymise ........... map verdicts back to real files, lines, names      (local)
 [7] Risk rating ............... CWE, OWASP, CVSS v4.0, compliance mapping          (local)
 [8] Audit report .............. PDF, DOCX, HTML, SARIF, JSON, CSV                  (local)
 [9] Issue sync ................ GitHub issues + Kanban cards in the client's repo  (optional)
```

### Privacy levels

| Level | What leaves the machine | Protects secrets/PII | Protects business logic |
|-------|-------------------------|----------------------|-------------------------|
| L0 | Nothing. Local model or deterministic engines only | yes | yes (nothing leaves) |
| L1 | Code with secrets and PII redacted | yes | no |
| L2 | L1 + all identifiers, strings and comments pseudonymised | yes | partially (structure still visible) |
| **L3 (default)** | L2, but only the minimal vulnerability-relevant slice of code | yes | reduced: names, literals, comments and domain words removed, no whole files; the slice's control flow, literal shapes and public API names are still disclosed |
| L4 | No code at all, only abstract data-flow facts and questions | yes | strongest: only abstract facts are disclosed |

The numbers are not the order: from the strictest to the most open it is L0, L4, L3, L2, L1.

"Protects secrets/PII" means the values that a detector recognises. A detector can miss one of an unusual form: at L1 it is then sent with the code, while from L2 up all texts and comments are replaced.

Pseudonymisation is reversible only with a mapping vault that never leaves the client's environment.

### Known limits

<!-- known-limits:start -->
CodeKavach reduces and measures disclosure; it does not make disclosure impossible. Stated plainly:

- A vulnerability-relevant slice is still real program structure. At L2 and L3 the control flow of the slice, the shapes of literals (for example the skeleton of an SQL string) and the names of public library APIs are visible to the provider. Public API names can reveal the technology stack and hint at the domain.
- The automated leak check proves that no *recorded* original identifier, literal, secret or listed domain term of four or more characters appears verbatim in anything sent. It does not prove that no *meaning* can be inferred.
- How much an adversarial provider can reconstruct (identifier recovery, business-logic summarisation, slice re-assembly, re-identification of the project) is an open research question that this project measures in its [leakage evaluation](docs/research/results/README.md) rather than assumes. The published runs use heuristic attackers, no language model, and one small synthetic project: at L3 nearly four names in ten in the code sent were still readable, whole or in part, and at L1 half of the planted business terms went out when nobody had listed them. Treat the business-logic protection as a hypothesis under test, and measure your own project with `codekavach eval leakage --scan latest`.
- A provider of kind `cli-bridge` is a program on your machine. CodeKavach checks and records the prompt it gives that program, but it cannot see or limit what the program itself sends, or to whom. The kind is off unless the operator sets `llm.allow_command_providers`.
- Paths that must not be disclosed in any form should be assigned L4, L0 or `never-send` by policy.
- What the tool does not defend against, beyond privacy (an insider, a compromised provider account, an engine the operator chose to install), is listed in [the threat model](docs/THREAT_MODEL.md#9-what-we-do-not-defend-against).
<!-- known-limits:end -->

## Design goals

- **Any LLM**: Anthropic Claude, OpenAI, Google Gemini, xAI Grok, AWS Bedrock, Azure OpenAI, or self-hosted open models (Qwen, DeepSeek, GLM, Kimi, Llama) via Ollama or vLLM. Bring your own key.
- **Runs anywhere**: CLI, CI (GitHub Action), GitHub App, REST API server, web dashboard, VS Code extension. Self-hosted, air-gapped, or hosted.
- **Audit-style output**: reports with executive summary, scope, methodology, risk matrix, evidence-backed findings, impact analysis, remediation guidance and compliance mapping.
- **Standards-based**: OWASP Code Review Guide, ASVS, Top 10, MITRE CWE and CAPEC, NIST SSDF, CVSS v4.0, SARIF. See [REFERENCE.md](REFERENCE.md).
- **Evidence-based**: built on published research and open-source engines. See [RESOURCE.md](RESOURCE.md).
- **Measured, not claimed**: a leakage evaluation harness quantifies what an adversarial provider could reconstruct at each privacy level, and the results are published with the tool.

## Repository map

| Path | Contents |
|------|----------|
| `REFERENCE.md` | Frameworks, standards and methodologies the tool is built on |
| `RESOURCE.md` | Research papers, datasets, open-source tools and documentation links |
| `docs/` | Plan, architecture, [decision records](docs/adr/README.md), [domain model reference](docs/reference/domain-model.md), threat model, guides, research notes, status notes, schemas, sample reports |
| `src/codekavach/` | Python core; package tree as in `docs/ARCHITECTURE.md` section 3 |
| `tests/` | Unit, integration, end-to-end and privacy (property-based) tests; how they are organised: [`tests/README.md`](tests/README.md) |
| `ui/` | Web dashboard; its approved design is [`ui/design/codekavach-dashboard.html`](ui/design/codekavach-dashboard.html) |
| `extensions/vscode/` | VS Code extension |
| `action/` | GitHub Action |
| `rules/` | Native rule packs (YAML) |
| `data/` | Taxonomy and compliance mapping tables |
| `fixtures/` | Deliberately vulnerable sample projects with fake planted secrets; KavachBank is the main one |
| `deploy/` | Docker, Compose, Helm and the air-gapped bundle |
| `tools/` | Project tooling that is not part of the shipped package |
| `tools/dev/` | Developer scripts behind the Makefile targets and the pre-commit hooks; every script has a row in [`tools/dev/README.md`](tools/dev/README.md) |
| `docs/adr/` | Architecture decision records, numbered and indexed: [`docs/adr/README.md`](docs/adr/README.md) |
| `changelog.d/` | One changelog fragment per user-visible change, assembled by towncrier into `CHANGELOG.md` |
| `.devcontainer/` | Development container with Python, `uv`, `make` and the report libraries |

## Dashboard design

The web dashboard follows one approved design: [`ui/design/codekavach-dashboard.html`](ui/design/codekavach-dashboard.html), made with Claude Design. Open it in a browser to see every screen. It is the single source of truth for the dashboard's look: design tokens, typography (IBM Plex Sans, Mono and Serif), the app shell, components and screens. Anyone changing `ui/` matches it; where the app and the design disagree, the design wins. See [`ui/design/README.md`](ui/design/README.md).

The design is also extracted into a code-ready kit next to it, so nobody has to re-read the prototype to build a screen: [`tokens.css`](ui/design/tokens.css) (every token, prototype names), [`components.css`](ui/design/components.css) (the component classes, rendering the prototype pixel for pixel), [`tailwind.preset.cjs`](ui/design/tailwind.preset.cjs) (the same tokens as Tailwind utilities), [`COMPONENTS.md`](ui/design/COMPONENTS.md) (markup per component) and [`SCREENS.md`](ui/design/SCREENS.md) (per screen: route, layout, copy, states, icons, and the data mapped to the `/api/v1` contract, with missing endpoints marked NEW).

## Configuration

Settings come from a project file (`codekavach.toml`), a per-user file, `CODEKAVACH_*` environment variables, CLI flags and named profiles, in that order of increasing precedence. API keys are given as references (`env:`, `keyring:` or `file:`) and not written into a file; the loader refuses a plaintext key (E03-19). Start with `codekavach init`, then read the [CLI user guide](docs/guide/cli.md) and the [configuration guide](docs/configuration/README.md); every command and option is in the [command-line reference](docs/reference/cli.md); the [key reference](docs/configuration/reference.md) and the [error codes](docs/configuration/error-codes.md) are generated from the code.

## Development

Requires [uv](https://docs.astral.sh/uv/) and `make`; uv installs Python 3.12 if needed. No API key, token or login is needed.

```bash
uv sync --all-extras
uv run pre-commit install
uv run pytest
uv run codekavach --help
```

`make setup` runs the first two commands and `make check` runs every gate CI runs on the code; `make help` lists the other targets, and `make prepush` adds the documentation, changelog, licence and telemetry checks. [`CONTRIBUTING.md`](CONTRIBUTING.md) goes from a clone to a first commit.

Work is planned in one-week sprints on the project board; the rhythm and the rules for moving a card are in [`docs/process/sprint-cadence.md`](docs/process/sprint-cadence.md).

## Contributing

[`CONTRIBUTING.md`](CONTRIBUTING.md) takes you from a clone to a first commit and says which document governs what. Coding agents and the core team work from [`AGENTS.md`](AGENTS.md).

## Security

Please report vulnerabilities privately, as described in [`SECURITY.md`](SECURITY.md). A bypass of a privacy invariant counts as a vulnerability.

## Academic context

CodeKavach is developed at the Thapar Institute of Engineering and Technology as an open-source project and the basis of a research paper on the privacy-utility trade-off in LLM-assisted vulnerability detection.

## Licence

[MIT](LICENSE)
