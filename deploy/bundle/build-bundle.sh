#!/usr/bin/env bash
# Build the air-gapped bundle (E39-02) on a connected machine, with the server image.
#
#   deploy/bundle/build-bundle.sh [--out DIR] [--image TAG] [--no-image]
#                                 [-- extra options for tools/bundle/build_bundle.py]
#
# This wrapper builds and saves the server image with docker, downloads the wheel sets with pip
# inside a python container (so the host needs no matching interpreter), and then hands over to
# tools/bundle/build_bundle.py, which assembles the bundle, writes MANIFEST.json and SHA256SUMS
# and packs it. Without docker, run the Python tool directly:
#   python tools/bundle/build_bundle.py --out dist/bundle --pack
# The bundle layout, the manifest and the installers are described in that tool's docstring and
# in deploy/README.md. Models are never shipped; see deploy/bundle/models.json.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${ROOT}/deploy/bundle/out"
IMAGE="${CODEKAVACH_IMAGE:-codekavach:local}"
WITH_IMAGE=1
PLATFORMS=(manylinux_2_28_x86_64 manylinux_2_28_aarch64)
PYTHONS=(3.12 3.13)
# python:3.12-slim-bookworm, used only to run `pip download` for the target platforms.
PY_IMAGE="python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df"

while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --image) IMAGE="$2"; shift 2 ;;
        --no-image) WITH_IMAGE=0; shift ;;
        --) shift; break ;;
        -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

cd "${ROOT}"
WORK="$(mktemp -d)"
trap 'rm -rf -- "${WORK:?}"' EXIT
ARGS=(--out "${OUT}" --pack --wheelhouse "${WORK}/wheels" --requirements "${WORK}/requirements.txt")
for p in "${PLATFORMS[@]}"; do ARGS+=(--platform "${p}"); done
for v in "${PYTHONS[@]}"; do ARGS+=(--python "${v}"); done

if [ "${WITH_IMAGE}" = 1 ]; then
    if ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
        echo "==> building ${IMAGE}"
        docker build -f deploy/docker/Dockerfile.server -t "${IMAGE}" .
    fi
    echo "==> saving ${IMAGE}"
    docker save "${IMAGE}" | gzip -6 > "${WORK}/codekavach-image.tar.gz"
    ARGS+=(--image "${WORK}/codekavach-image.tar.gz")
fi

echo "==> resolving wheels for ${PLATFORMS[*]} / CPython ${PYTHONS[*]}"
mkdir -p "${WORK}/wheels"
uv export --locked --no-dev --all-extras --no-emit-project --format requirements-txt \
    > "${WORK}/requirements.txt"
for v in "${PYTHONS[@]}"; do
    for p in "${PLATFORMS[@]}"; do
        tags=()
        while IFS= read -r tag; do tags+=(--platform "${tag}"); done < <(
            python3 -c 'import sys; sys.path.insert(0, "."); from tools.bundle.build_bundle import platform_tags; print("\n".join(platform_tags(sys.argv[1])))' "${p}")
        docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "${WORK}:/w" "${PY_IMAGE}" \
            python -m pip download --quiet --no-deps --only-binary=:all: --timeout 120 --retries 5 \
            "${tags[@]}" --python-version "${v}" --implementation cp \
            -r /w/requirements.txt -d /w/wheels
    done
done

uv run --no-sync python tools/bundle/build_bundle.py "${ARGS[@]}" "$@"
