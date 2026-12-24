# Install runbook

Every way to get CodeKavach onto a machine, in the order we would recommend them to a new user. Each path ends with a check command and its expected result. Every path starts from the public repository: the files are built on your machine, and nothing here waits for a published release.

Nothing here needs a paid key. The `mock` provider answers on the machine; for a real model see "Using a real model" at the end.

## 1. The set-up script (dashboard + API + CLI)

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach && cd codekavach
$ ./setup.sh             # Windows: .\setup.ps1
$ ./setup.sh --check
```

Expected: the script prints the address of the dashboard and the first password of `admin`, and `--check` ends with `PASS`. It uses Docker when Docker runs, else a local installation. Stop with `./setup.sh --stop` (the data stays); `./setup.sh --uninstall` removes it. The options and the same steps by hand are in the [installation guide](../guide/install.md). The Compose profiles `local-llm` (Ollama) and `airgapped` are described at the top of `docker-compose.yml`.

## 2. `uv tool install` from git (CLI only, no clone)

```console
$ curl -LsSf https://astral.sh/uv/install.sh | sh      # once, if uv is missing
$ uv tool install "codekavach @ git+https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET"
$ codekavach --version
$ codekavach demo --out demo-out        # offline, mock provider; writes report.html
```

The package carries its rule packs, the sample project and the example policies, so nothing else has to be downloaded for a scan. Add extras when you need them: `"codekavach[server,reports] @ git+https://..."`. Pin a commit with `@<commit>` after the URL. Upgrade with `uv tool upgrade codekavach`.

## 3. A wheel built from the checkout

```console
$ uv build                                      # writes the wheel and the sdist to dist/
$ uv tool install ./dist/codekavach-*.whl       # or: pip install ./dist/codekavach-*.whl
$ codekavach --version
```

The wheel is one file that can be copied to another machine. For a machine without a network use the [air-gapped bundle](../guide/install.md#air-gapped-bundle), which carries the dependencies too.

## 4. VS Code extension (.vsix)

```console
$ cd extensions/vscode && npm ci && npm run build
$ npx @vscode/vsce package --no-dependencies    # writes codekavach-0.1.0.vsix
$ code --install-extension codekavach-0.1.0.vsix
```

Or in VS Code: Extensions view, "..." menu, "Install from VSIX...". The extension needs either the CLI (path 2 or 3) or a running server (path 1). Full steps: [`vscode.md`](vscode.md).

## 5. GitHub Action

In the repository to be scanned, add the workflow of the [GitHub Action guide](../guide/github-action.md). It starts without a model (no key, nothing leaves the runner) and uploads SARIF to the Security tab. To use a real model, the client adds their own provider key as a repository secret, as the guide describes. We never add our key to any repository.

## Using a real model

The demo machine can use AgentRouter (`--provider agentrouter`, model `gpt-5.6-sol`); keep the key in a file outside the repository and export it into the shell only. The key must never be committed, pasted into a doc or added as a GitHub secret by us.

## From source (developers)

```console
$ uv sync --all-extras
$ uv run codekavach --version
```
