# `deploy/`

Deployment: images, Compose, Helm, the air-gapped bundle and a hosted sketch. Owning epics: E39 (E39-02) and #288. The step-by-step guides are [`docs/guide/deploy.md`](../docs/guide/deploy.md) and [`docs/guide/install.md`](../docs/guide/install.md); this page is the inventory and the facts behind it.

| Path | What it is |
|------|------------|
| [`docker/Dockerfile.cli`](docker/Dockerfile.cli) | Slim CLI image: CodeKavach and the tree-sitter grammars only, no engine binaries, no report libraries. `ENTRYPOINT ["codekavach"]`, user 10001, state in `/state`. |
| [`docker/Dockerfile.full`](docker/Dockerfile.full) | Full CLI image: the report extras and every engine that may be bundled, each in its own stage and each left out with an empty build argument. `--build-arg VARIANT=hosted` keeps only components whose licence allows hosting. |
| [`docker/Dockerfile.server`](docker/Dockerfile.server) | The server image: web dashboard, REST API and CLI in one image, health check on `/api/v1/health`, `codekavach serve --data-dir /data`. |
| [`docker/licences.toml`](docker/licences.toml), [`docker/licence_gate.py`](docker/licence_gate.py) | The licence manifest of every component and the build-time gate that reads it (below). |
| [`docker/build.sh`](docker/build.sh) | `make images`: builds `codekavach-cli:local`, `codekavach-full:local` and `codekavach-server:local`, never pushes, prints each size. |
| [`docker/refresh-digests.sh`](docker/refresh-digests.sh) | Re-pins every `ARG *_IMAGE` base image in `Dockerfile.*` to the current digest of its tag. |
| [`../docker-compose.yml`](../docker-compose.yml) | The one compose stack: `codekavach`; profile `local-llm` (Ollama); profile `airgapped` (server and Ollama on an internal network, with a proxy for the dashboard); profile `scan` (a one-off CLI scan with `network_mode: none`). |
| [`docker/compose.ghcr.yml`](docker/compose.ghcr.yml) | Override that runs the published image instead of building. |
| [`docker/compose-smoke.sh`](docker/compose-smoke.sh) | Starts those profiles, checks that they answer and that the airgapped server cannot connect out; run by CI. |
| [`helm/codekavach/`](helm/codekavach/) | Helm chart: Deployment, Service, PVC, ConfigMap, ServiceAccount, optional Ingress, default-deny egress NetworkPolicy, optional in-cluster model (`localModel`). Goldens in [`../tests/golden/helm/`](../tests/golden/helm/). |
| [`bundle/`](bundle/) | `build-bundle.sh` (wraps `tools/bundle/build_bundle.py`), `install.sh` and `install.ps1` (offline installers), `MANIFEST.schema.json`, `models.json`. |
| [`hosted/main.tf`](hosted/main.tf) | **Sketch, not validated**: one server on AWS ECS Fargate. |
| [`budgets.toml`](budgets.toml) | Size ceilings for the bundle and the images. |

`make images`, `make image-server`, `make up`, `make down`, `make logs`, `make bundle`, `make helm-lint` and `make helm-goldens` wrap these.

## Modes

| Mode | How | What leaves the machine |
|------|-----|-------------------------|
| Laptop | `uv run codekavach ...`, the CLI images, or `docker compose up -d` | With `mock`, `replay` or a local Ollama model: no connection is opened by the review. With a remote provider: the sanitised payloads recorded in each scan's egress ledger, to that provider's host only. `codekavach sca update` is the one other network action, and only when you run it. |
| Self-hosted server | Helm chart or compose on a server | As for the laptop. The NetworkPolicy denies all egress except DNS, the CIDRs you list per provider host and, with `localModel.enabled`, the model pods. |
| Air-gapped | `make bundle` on a connected machine, `install.sh` / `install.ps1` on the offline one; compose profile `airgapped` | Nothing. The installers make the `airgapped` profile the default, which disables remote providers and integrations; `codekavach --offline doctor --category airgapped` fails, naming the address, if a check tries to connect. |
| Hosted | `hosted/main.tf` (sketch) or the Helm chart | As for the self-hosted server. Only components marked `hosted = true` in `licences.toml` may be in the image you run. |

## Images

All three images pin their base image by digest with the tag in a comment, run as user 10001, set `DO_NOT_TRACK=1` and `HF_HUB_DISABLE_TELEMETRY=1`, carry OCI labels, clear the apt lists, use BuildKit cache mounts, and declare their state and `/tmp` as volumes so they run with `--read-only`.

- **cli**: `uv sync --locked --no-dev`, the grammars checked at build time. The vault key is a passphrase read from `CODEKAVACH_VAULT_PASSPHRASE`.
- **full**: adds the `reports` extra and the engines: Bandit 1.9.4, detect-secrets 1.5.0, Checkov 3.4.15 and zizmor 1.33.1 (each in its own venv under `/opt/engines`); ESLint 9.39.5 with eslint-plugin-security 4.2.1 and eslint-plugin-no-unsanitized 4.1.5 (MPL-2.0) and the Node runtime; Opengrep 1.33.1, Gitleaks 8.28.0, OSV-Scanner 2.2.4, Syft 1.33.0 and Grype 0.100.0 as release binaries checked against their published sha256 for amd64 and arm64.
- **server**: unchanged in scope; renamed from `Dockerfile` to `Dockerfile.server` and given a read-only root.

The images keep the checkout layout under `/app`, because the rule packs, the sample project and the dashboard are read from it. An installed wheel carries the same files inside the package (`hatch_build.py`).

### Licence gate

Every component in an image has an entry in `docker/licences.toml`: its SPDX id, a mode (`bundled`, `client-installed` or `evaluation-only`, from `docs/research/INSIGHTS.md` section 6.2 item 3) and whether it may be `hosted`. Each stage writes a marker for what it installed; the `licence-gate` stage runs `licence_gate.py` over the markers and fails the build when a present component is not `bundled`, when the `hosted` variant contains one with `hosted = false`, or (with `--require`) when a required component is missing. TruffleHog, Brakeman, Bearer, CodeQL and the Semgrep registry rules are `client-installed`; the OWASP Benchmark is `evaluation-only`; none of them is in an image.

### Publishing

`.github/workflows/images.yml` builds `server` and `cli` (standard) and `full` (standard and hosted) for linux/amd64 and linux/arm64 with an SBOM (BuildKit's Syft scanner) and provenance, attests them, and pushes on a `v*` tag; a manual run builds, and pushes only when its `push` input is set. The server image is `ghcr.io/jatinsingh1603/codekavach`; the others end in `-cli` and `-full`.

## Air-gapped bundle

`tools/bundle/build_bundle.py` stages one wheel set per interpreter and platform (hash-checked against `uv export`), the project wheel, `rules/`, `data/`, `fixtures/kavachbank`, the OSV, KEV and EPSS mirror, the profile, the compose files, optionally a `docker save` of the server image, the installers and the standard-library verifier, then writes `MANIFEST.json` (schema in `bundle/MANIFEST.schema.json`) and `SHA256SUMS`. `install.sh --pip` checks every file, installs from the wheels with `--no-index --require-hashes`, copies the rule packs and the KavachBank sample beside the other data, and writes a `config.toml` with the `airgapped` profile, the rule packs and a `replay` provider on the sample's cassettes, so the printed next steps work from a wheel install. `models.json` lists the permitted model weights by checksum; it is empty for now.

The `airgapped` CI job builds the bundle, checks it against the budgets, then installs it in `python:3.12-slim` started with `--network none` and runs the airgapped doctor checks and a replay scan of KavachBank under `tools/bundle/no_egress.py`, which names any address the run tries to reach and fails the job on it.

## Sizes and budgets

Ceilings in [`budgets.toml`](budgets.toml), checked by `tests/unit/repo/test_size_budgets.py` when there is something to measure (a bundle named in `CODEKAVACH_BUNDLE_DIR`, or a `codekavach-<name>:local` image and a Docker daemon); the CI job checks the bundle on every run.

| Artefact | Ceiling | Last measured |
|----------|---------|---------------|
| One wheel set of the bundle | 120 MB | 61.9 MB (cp312, manylinux x86-64, 2026-12-18) |
| The bundle's OSV, KEV and EPSS mirror | 400 MB | not yet measured |
| `codekavach-cli` image | 450 MB | not yet measured |
| `codekavach-full` image | 2500 MB | not yet measured |
| `codekavach-server` image | 700 MB | 617 MB (2026-11-12), 624 MB (2026-11-13), linux/amd64 |

The 2026-11 server-image measurements were taken with Docker 28.5. On that build a `--network none --read-only` mock scan completed all stages and the offline self-test wrote `report.pdf`; `docker compose up` reached `(healthy)`, the dashboard and `admin` login worked, and scans, users and the vault passphrase survived a restart. On 2026-12-18 the bundle was built and verified, installed with `install.sh --pip` into a fresh home, and the printed next steps (doctor, then a replay scan of KavachBank) ran under the no-egress wrapper with no connection attempt; the OSV check failed only because that bundle was built with `--no-osv`.

## Helm

The chart targets Kubernetes 1.27 or later and Helm 3.17 (the `codekavach.dev/tested-helm-version` annotation). The golden renderings in `tests/golden/helm/` have not been recorded yet, because no Helm binary was available where this was written: run `make helm-goldens` with Helm 3.17 and commit the output, after which `test_helm_golden.py` compares every values set in `helm/codekavach/ci/`.

## Engines: in the same container, Docker-in-Docker or a mounted socket

Every engine CodeKavach runs today is a plain subprocess, so the images run them in the same container and need neither. If an engine ever has to run in its own container:

- **Mounted Docker socket** (`/var/run/docker.sock`): simple and fast, but anything in the CodeKavach container can then start any container on the host as root, so a compromised scan of hostile code owns the host. Not acceptable for scanning untrusted repositories.
- **Docker-in-Docker**: isolates the engines from the host daemon, but the DinD container needs `--privileged`, and its image cache starts empty unless it gets its own volume.
- **Rootless alternatives** (rootless DinD, or a Kubernetes Job per engine): the safer route for the server; not built.

## Secrets

Neither the images, the compose files, the chart nor the sketch holds a secret value.

| Variable | Kind | Used for |
|----------|------|----------|
| `CODEKAVACH_ADMIN_PASSWORD` | secret value, optional | the first password of the built-in `admin` account, replaced at the first sign-in. When it is empty the server generates one, prints it once in its log and keeps it in `/data/initial-admin-password` (mode 0600) until `admin` has chosen another. `CODEKAVACH_ADMIN_PASSWORD_FILE` names a mounted file instead |
| `CODEKAVACH_AGENTROUTER_API_KEY` | secret value | the `agentrouter` provider; empty means offline |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GITHUB_TOKEN` and the others in `.env.example` | secret values, optional | hosted providers you configure, and GitHub; the airgapped service gets none of them |
| `CODEKAVACH_VAULT_PASSPHRASE` (compose, CLI images) / `CODEKAVACH_SERVER_VAULT_PASSPHRASE` (server container) | secret value, optional for the server | the key of the pseudonym vault. A container has no OS keyring, so the images set `privacy.vault.key_source = passphrase`. When the server's is empty, [`docker/codekavach.sh`](docker/codekavach.sh) generates `/data/vault.passphrase` (mode 0600) on first start. |

## Not done yet

- Separate database, worker and UI services. The server runs the API, the dashboard and the workers in one process on SQLite (`data_dir/server.db`), so compose and Helm run one server; splitting them needs Postgres support and an out-of-process worker first.
- The images, `docker compose config`, the Helm goldens and the hosted sketch were written where no Docker daemon, Helm or Terraform was available; their tests skip until those tools are present, and the image sizes above are unmeasured.
- Cosign signing of the published images with the E39-01 helpers.
- The permitted-model list in `bundle/models.json`.
- Running engines in their own containers (above).
