#!/usr/bin/env bash
# Build the three CodeKavach images for the host architecture (E39-02).
#
#   deploy/docker/build.sh                  # cli, full and server, tagged codekavach-<image>:local
#   deploy/docker/build.sh cli              # one image
#   deploy/docker/build.sh --variant hosted full
#   deploy/docker/build.sh --tag 1.0.0      # codekavach-<image>:1.0.0
#
# Multi-architecture builds and publishing are done by .github/workflows/images.yml; this script
# only builds locally, never pushes. The licence gate runs as a build stage of cli and full, so a
# component that may not ship fails the build here as well.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TAG=local
VARIANT=standard
PREFIX="${CODEKAVACH_IMAGE_PREFIX:-codekavach}"
images=()
while [ $# -gt 0 ]; do
    case "$1" in
        --tag) TAG="$2"; shift 2;;
        --variant) VARIANT="$2"; shift 2;;
        --prefix) PREFIX="$2"; shift 2;;
        -h|--help) sed -n '2,11p' "${BASH_SOURCE[0]}"; exit 0;;
        cli|full|server) images+=("$1"); shift;;
        *) echo "unknown argument: $1" >&2; exit 2;;
    esac
done
[ ${#images[@]} -gt 0 ] || images=(cli full server)
command -v docker >/dev/null || { echo "docker is not installed" >&2; exit 1; }
VERSION="$(sed -nE 's/^version = "([^"]+)"/\1/p' "${ROOT}/pyproject.toml" | head -1)"
REVISION="$(git -C "${ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
for image in "${images[@]}"; do
    name="${PREFIX}-${image}:${TAG}"
    [ "${VARIANT}" = standard ] || name="${PREFIX}-${image}:${TAG}-${VARIANT}"
    echo "building ${name}"
    # DOCKER_BUILD_FLAGS, for example --network host where the default bridge stalls npm.
    # shellcheck disable=SC2086
    docker build ${DOCKER_BUILD_FLAGS:-} -f "${ROOT}/deploy/docker/Dockerfile.${image}" -t "${name}" \
        --build-arg VERSION="${VERSION}" --build-arg REVISION="${REVISION}" \
        --build-arg VARIANT="${VARIANT}" "${ROOT}"
    docker image inspect --format '{{.Size}}' "${name}" | awk -v n="${name}" '{printf "%s: %.0f MB\n", n, $1/1000000}'
done
