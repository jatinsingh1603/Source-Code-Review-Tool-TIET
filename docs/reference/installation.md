# Installation reference

What CodeKavach needs, which parts are optional, and every way to install it. For a first installation
follow [Installing CodeKavach](../guide/install.md).

## Requirements

| | |
|---|---|
| Python | 3.12 or 3.13. The installers bring their own when it is missing, except in the air-gapped bundle |
| Linux | x86-64 and arm64 |
| macOS | Through Docker Desktop or directly |
| Windows | Docker Desktop or WSL 2. `setup.ps1` has a local mode, but the tests do not run on Windows |
| Network | None for a scan with a local model or without one |

## Extras

`codekavach` alone is the command line with the built-in analysis and the HTML, Markdown, SARIF, JSON and
CSV reports. An extra adds to it:

| Extra | Adds | Also needs |
|---|---|---|
| `server` | The dashboard and the REST API (`codekavach serve`) | |
| `reports` | PDF, Word and Excel reports | Pango and HarfBuzz for PDF ([packages by system](../guide/install.md#from-a-checkout-with-uv)) |
| `all` | All of the above | |
| `engines`, `providers`, `pii`, `eval` | Nothing at present; the names are reserved ([ADR-0033](../adr/0033-release-contents-versions-and-distribution.md)) | For names of people in code: a [model installed by hand](detection-extras.md) |

The other [engines](../guide/install.md#from-a-checkout-with-uv) are programs of their own. Install those
you want and put them on `PATH`; `codekavach doctor` lists what it finds. Bandit can also go into the
environment of CodeKavach, for example with `pipx inject codekavach bandit==1.9.4`.

## The command line

CodeKavach is not on the Python package index. **A package named `codekavach` there is not ours.** Install
from a wheel, which you build from the checkout or take from a release:

```console
$ (cd ui && npm ci && npm run build)        # the dashboard; leave it out if you do not use it
$ uv build                                  # writes dist/codekavach-<version>-py3-none-any.whl
$ uv tool install "codekavach[all] @ file://$PWD/dist/codekavach-<version>-py3-none-any.whl"
$ codekavach --version
```

With pipx or pip:

```console
$ pipx install "codekavach[all] @ file://$PWD/dist/codekavach-<version>-py3-none-any.whl"
$ python3 -m pip install "codekavach[all] @ file://$PWD/dist/codekavach-<version>-py3-none-any.whl"
```

These commands take the newest packages that the wheel allows. To get exactly the versions that were
tested, use `uv sync --frozen --extra all` in the checkout, the images, or the bundle.

## Homebrew

`deploy/homebrew/codekavach.rb` is a formula for a tap of your own. It installs the locked packages, each
checked against its hash, and builds the dashboard:

```console
$ brew tap-new example/tools
$ cp deploy/homebrew/codekavach.rb "$(brew --repository example/tools)/Formula/"
$ brew install --HEAD example/tools/codekavach
```

`--HEAD` builds the `main` branch. A release carries a formula for its own version, which needs no `--HEAD`.
The formula has not been tried on macOS by the project; its installation steps are those of the checkout
and were run on Linux.

## Containers and offline machines

- [Docker Compose](../guide/install.md#docker-compose-by-hand), and the [images and the Helm
  chart](../guide/deploy.md).
- [Air-gapped bundle](../guide/install.md#air-gapped-bundle): everything in one directory, checked against
  its digests before anything is installed.

## Checking a release

A release carries `SHA256SUMS`, a bill of materials and an attestation that names the commit and the
workflow that built the files. Check a download before you install it:

```console
$ sha256sum --check SHA256SUMS
$ gh attestation verify codekavach-<version>-py3-none-any.whl \
    --repo jatinsingh1603/Source-Code-Review-Tool-TIET \
    --signer-workflow jatinsingh1603/Source-Code-Review-Tool-TIET/.github/workflows/release.yml
```

The digests show that the download is complete. The second command shows who built it: it is the one that
protects you from a file that somebody else made.

You can also build the two Python archives of a tag yourself and compare them, because the same commit
gives the same bytes: `make release-artefacts`, then compare `build/release/SHA256SUMS`.

`codekavach.cdx.json` (CycloneDX) and `codekavach.spdx.json` (SPDX) list every package an installation
contains, for your own vulnerability scanner. `NOTICE.md` has the licences.

## Upgrading

[Upgrading](../UPGRADING.md) says what happens to existing data and how to go back.
