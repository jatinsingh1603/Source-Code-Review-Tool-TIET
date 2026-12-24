# Installing CodeKavach

Owning epic: E39 (issues E39-01, E39-02). Deploying the dashboard on a server or a cluster: [`deploy.md`](deploy.md).

Three ways in, from the least to the most set-up:

| Way | You need | You get |
|-----|----------|---------|
| Docker Compose | Docker 24 or newer with the compose plugin | Dashboard, REST API and CLI on `http://127.0.0.1:8080` |
| From a checkout with uv | Python 3.12 or 3.13, [uv](https://docs.astral.sh/uv/), git | The CLI; `codekavach serve` for the dashboard |
| Air-gapped bundle | Docker, or Python 3.12, on a machine with no network | Either of the above, installed from local files only |

Supported platforms: Linux (x86-64 and arm64) and macOS. Windows through WSL 2 or Docker Desktop.

## Docker Compose (recommended for the dashboard)

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach
$ cd codekavach
$ cp .env.example .env        # add the AgentRouter key for a real model
$ docker compose up -d --build
$ docker compose logs -f codekavach    # shows the first admin password once; Ctrl-C to stop following
```

Open `http://127.0.0.1:8080` and log in as `admin` with the password from the log (or from `CODEKAVACH_ADMIN_PASSWORD` in `.env`, if you set one); you then choose your own ([First sign-in](deploy.md#first-sign-in)). The first build takes a few minutes; later starts take seconds. State (database, vaults, ledgers, reports) lives in the Docker volume `codekavach_codekavach-data` and survives `docker compose down`. `docker compose down -v` deletes it.

The same image runs the CLI:

```console
$ docker compose exec -w /data codekavach codekavach doctor
$ docker compose exec codekavach codekavach demo --out /data/demo-out
```

`make up`, `make down` and `make logs` are shortcuts for the compose commands.

## From a checkout with uv

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach
$ cd codekavach
$ uv sync --all-extras
$ uv run codekavach --version
$ uv run codekavach demo --out demo-out             # offline, mock provider
$ uv run codekavach serve --host 127.0.0.1 --port 8080   # dashboard (needs ui/dist: cd ui && npm ci && npm run build)
```

PDF reports need the Pango and HarfBuzz runtime libraries:

| System | Command |
|--------|---------|
| Debian, Ubuntu | `sudo apt-get install libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core` |
| Fedora | `sudo dnf install pango harfbuzz dejavu-sans-fonts` |
| macOS | `brew install pango` |

Without them every other report format still works and the PDF is skipped with a message.

Optional engines, found on `PATH`: [Opengrep](https://github.com/opengrep/opengrep/releases) 1.33.1 (release binary), Bandit (`uv tool install bandit==1.9.4`) and eslint-plugin-security (needs Node). `codekavach doctor` lists what it found. The Docker image already contains Opengrep and Bandit.

Build-tier engines analyse compiled output or run the project's build, so they stay off until
`engines.allow_build = true` is set in your user or command-line settings (a repository cannot set
it). Without them the scan still runs; the coverage notes say which code went unanalysed.

| Engine | Install | Needs before the scan | Lost without it |
| --- | --- | --- | --- |
| SpotBugs + FindSecBugs | SpotBugs 4.8 with `findsecbugs-plugin*.jar` in its `plugin` folder | compiled classes or jars in the tree | bytecode-level Java and Kotlin checks |
| .NET analysers | the .NET 8 SDK | `dotnet restore` (the sandbox has no network) | CA2100, CA3xxx and CA5xxx findings in C# |
| Security Code Scan | `dotnet tool install --global security-scan` | `dotnet restore` | a cross-check only; unmaintained since 2022 |

## Using a real model

The `agentrouter` provider calls the AgentRouter gateway (model `deepseek-v4.1-flash` unless you name another). Put the key in the environment, never in a file inside the repository:

```console
$ export CODEKAVACH_AGENTROUTER_API_KEY=...        # or add it to .env for compose
$ uv run codekavach scan fixtures/kavachbank --provider agentrouter
```

Only the sanitised payloads recorded in the scan's egress ledger are sent. Without a key, use `--provider mock` (local, deterministic), or configure a provider of kind `replay` (recorded answers; see the [provider guide](providers.md#local-providers-nothing-leaves-the-machine)).

## Air-gapped bundle

On a connected machine, stage the advisory mirror once, then build the bundle:

```console
$ codekavach sca update                        # dated OSV, KEV and EPSS snapshots
$ make bundle                                  # with Docker: server image + wheels for 3.12 and 3.13
$ python tools/bundle/build_bundle.py --out dist/bundle --wheelhouse WHEELS --pack   # without Docker
```

The bundle holds one wheel set per interpreter and platform (default CPython 3.12 and 3.13 on `manylinux_2_28_x86_64` and `manylinux_2_28_aarch64`), the rule packs, the mapping tables with their retrieval date, the advisory mirror, the sample project, the installers and a `MANIFEST.json` that lists every file with its size, sha256, SPDX licence, distribution mode and data notice. `--wheelhouse` takes wheels you downloaded already; without it the tool runs `pip download --only-binary=:all:`, and a requirement with no wheel for a set stops the build rather than falling back to a source build.

Copy the `.tar.gz` and its `.sha256` file to the offline machine, then:

```console
$ sha256sum -c codekavach-airgapped-<version>.tar.gz.sha256
$ tar xzf codekavach-airgapped-<version>.tar.gz
$ python3 codekavach-airgapped-<version>/tools/verify_bundle.py codekavach-airgapped-<version>
$ codekavach-airgapped-<version>/install.sh            # Docker mode when the bundle has an image, else pip mode
$ codekavach-airgapped-<version>/install.sh --pip      # a virtual environment from the bundled wheels
PS> .\codekavach-airgapped-<version>\install.ps1      # Windows, pip mode
$ codekavach --offline doctor --category airgapped     # every check should pass, with the snapshot dates
```

The installer checks every file against `SHA256SUMS` before it does anything else, installs with `pip install --no-index --find-links <wheel set> --require-hashes`, makes the built-in `airgapped` profile the default in a new `config.toml`, and copies the advisory mirror where `codekavach` reads it. Models are never in the bundle: `install.sh --model FILE` (or `install.ps1 -Model FILE`) copies a GGUF or safetensors weight only when its sha256 is in the bundle's `models/MODELS.json` (built with `--include-models` from `deploy/bundle/models.json`), and refuses every other file.
