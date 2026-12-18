#!/usr/bin/env bash
# Re-pin the base images of every deploy/docker/Dockerfile.* to the current digest of their tag.
# A base update is then a reviewable one-line diff per image and file.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Each pinned base appears as "ARG <NAME>_IMAGE=<name>:<tag>@sha256:<digest>"; collect the tags.
mapfile -t refs < <(sed -nE 's/^ARG [A-Z_]+_IMAGE=([^@]+)@sha256:[0-9a-f]{64}$/\1/p' "${DIR}"/Dockerfile.* | sort -u)
for ref in "${refs[@]}"; do
    docker pull --quiet "${ref}" >/dev/null
    digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "${ref}" | sed 's/.*@//')"
    name="${ref%:*}"
    tag="${ref##*:}"
    # Rewrite "<name>:<tag>@sha256:<old>" to the new digest, wherever it occurs.
    sed -i -E "s#(${name//\//\\/}:${tag})@sha256:[0-9a-f]{64}#\1@${digest}#g" "${DIR}"/Dockerfile.*
    echo "${ref} -> ${digest}"
done
git --no-pager diff --stat -- "${DIR}" || true
