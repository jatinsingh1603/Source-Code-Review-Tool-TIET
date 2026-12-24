# Installing CodeKavach

Owning epic: E39 (issues E39-01, E39-02). Requirements, extras and further ways: [installation reference](../reference/installation.md). A newer version: [upgrading](../UPGRADING.md). Deploying the dashboard on a server or a cluster: [`deploy.md`](deploy.md).

## One command

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach
$ cd codekavach
$ ./setup.sh                   # Linux, macOS and WSL
PS> .\setup.ps1                # Windows, in PowerShell
```

The script starts the dashboard on `http://127.0.0.1:8080` (the next free port when 8080 is taken) and prints the address and the first password of `admin`. You choose your own password at the first sign-in ([First sign-in](deploy.md#first-sign-in)). It needs no administrator rights.

- With Docker running and Compose v2 present it builds the image and starts the container. `--pull` takes the published image instead, once a release has been published.
- Without Docker, or with `--local`, it runs from the checkout. It needs [uv](https://docs.astral.sh/uv/), which it offers to install in your home directory, and Node 20 or newer to build the web pages. Without Node the server runs with the REST API only.

Run it again after `git pull` to update: it keeps the mode, port, settings and data, and restarts the server only when the version or a setting changed.

| `setup.sh` | `setup.ps1` | What it does |
|------------|-------------|--------------|
| `--docker`, `--local` | `-Docker`, `-Local` | Choose the mode |
| `--port N` | `-Port N` | Port of the dashboard; refused when it is in use |
| `--sample` | `-Sample` | Add the bundled KavachBank sample project |
| `--api-key-file FILE` | `-ApiKeyFile FILE` | Store the AgentRouter key from the first line of a file |
| `--data-dir DIR` | `-DataDir DIR` | Local mode: where the data lives |
| `--project-name NAME` | `-ProjectName NAME` | Docker mode: Compose project name, for a second installation |
| `--check` | `-Check` | Run `codekavach doctor`, an [offline self-test](selftest.md) and a request to the server |
| `--status`, `--stop` | `-Status`, `-Stop` | Say where the server runs; stop it and keep the data |
| `--uninstall` | `-Uninstall` | Remove it. The data goes only when you say so, or with `--purge` |

`--help` lists every option. A key or password is refused as an argument, because other users could read it in the process list. Settings and the key are kept in `.env` (Docker) or in `setup.env` in the data directory (local), which only your user can read.

The local data directory is `~/.local/share/codekavach` on Linux, `~/Library/Application Support/codekavach` on macOS and `%LOCALAPPDATA%\codekavach` on Windows. Where the machine has no usable keyring, local mode also writes a passphrase for the pseudonym vault of the command line, and a `config.toml` that names it when you have none; `--uninstall --purge` removes both.

If Windows refuses to run the script, start it with `powershell -ExecutionPolicy Bypass -File .\setup.ps1`.

## Other ways

The rest of this page has the steps behind the script and the installation without a network:

| Way | You need | You get |
|-----|----------|---------|
| Docker Compose | Docker 24 or newer with the compose plugin | Dashboard, REST API and CLI on `http://127.0.0.1:8080` |
| From a checkout with uv | Python 3.12 or 3.13, [uv](https://docs.astral.sh/uv/), git | The CLI; `codekavach serve` for the dashboard |
| Air-gapped bundle | Docker, or Python 3.12, on a machine with no network | Either of the above, installed from local files only |

Supported platforms: Linux (x86-64 and arm64) and macOS, and Windows through Docker Desktop or WSL 2. `setup.ps1` also has a local mode for Windows itself. It is tested in PowerShell 7 on Linux, and the test suite of the product does not run on Windows, so prefer Docker Desktop or WSL 2 there.

On Windows itself, files have no owner-only mode: the state directory `.codekavach`, which holds the vault, gets the access list of the folder above it. Keep checkouts under your user profile, and run `codekavach doctor`: its check `storage:access` warns when another account of the machine may open the directory and shows the `icacls` command that closes it.

## Docker Compose by hand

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
$ docker compose exec codekavach codekavach selftest --out /data/selftest-out
```

`make up`, `make down` and `make logs` are shortcuts for the compose commands.

## From a checkout with uv

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach
$ cd codekavach
$ uv sync --all-extras
$ uv run codekavach --version
$ uv run codekavach selftest --out selftest-out     # offline, mock provider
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

## Troubleshooting

| Symptom | What to do |
|---------|------------|
| `port ... is in use by another program` | Choose another one with `--port`, or leave the option out: the script then takes the next free port. |
| The image build or `uv sync` cannot reach the network | Behind a proxy, set `HTTPS_PROXY` before you run the script (local mode), `npm config set proxy http://HOST:PORT` for the web pages, and the [proxy settings of Docker](https://docs.docker.com/engine/cli/proxy/) for the build. |
| `npm error Exit handler never called` in the image build | Docker's build network stalls npm on some hosts. Build with `docker build --network host -f deploy/docker/Dockerfile.server -t codekavach:local .`, then `docker compose up -d --no-build`. |
| `could not pull` with `--pull` | No release has been published yet, or the network is down. Leave `--pull` out to build the image from the checkout. |
| The dashboard address shows no web pages | Local mode was set up without Node 20. Install it and run the script again. |
| PDF reports are missing | Install Pango ([table above](#from-a-checkout-with-uv)). On Windows see the [WeasyPrint instructions](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#windows); the Docker image has everything. |
| The first password is lost | Docker: `docker compose exec codekavach codekavach admin reset-password`. Local: the script prints the command when you run it again. |
| `a Compose project named ... belongs to another folder` | Another checkout runs under that name. Give this one its own with `--project-name`. |
| `CODEKAVACH_ADMIN_PASSWORD ... needs at least 10 characters` | Choose a longer one in the file named, or leave it empty and the server makes one. |
| Anything else | `./setup.sh --check` names the failing part. The server log is `docker compose logs codekavach`, or `server.log` in the local data directory. |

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
