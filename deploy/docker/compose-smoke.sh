#!/usr/bin/env bash
# Start every long-running profile of docker-compose.yml and check that each part answers (#11).
#
#   CODEKAVACH_IMAGE=codekavach:local deploy/docker/compose-smoke.sh
#
# Used by the docker job in CI. The image must exist already; nothing is built. The stack runs
# under its own project name with its own volumes and ports and is removed at the end.
set -euo pipefail
cd "$(dirname "$0")/../.."

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-codekavach-smoke}"
export CODEKAVACH_BIND=127.0.0.1
export CODEKAVACH_PORT="${CODEKAVACH_PORT:-18480}"
export CODEKAVACH_AIRGAPPED_PORT="${CODEKAVACH_AIRGAPPED_PORT:-18481}"
export CODEKAVACH_OLLAMA_MODEL="${CODEKAVACH_OLLAMA_MODEL:-qwen2.5-coder:7b}"
compose=(docker compose --env-file /dev/null --profile local-llm --profile airgapped)

finish() {
  status=$?
  if [ "$status" -ne 0 ]; then "${compose[@]}" logs --tail 40 >&2 || true; fi
  "${compose[@]}" down --volumes --timeout 10 >/dev/null 2>&1 || true
  exit "$status"
}
trap finish EXIT

"${compose[@]}" up -d --no-build --wait --wait-timeout 180

echo "== both dashboards answer"
curl -fsS "http://127.0.0.1:${CODEKAVACH_PORT}/api/v1/health"; echo
curl -fsS "http://127.0.0.1:${CODEKAVACH_AIRGAPPED_PORT}/api/v1/health"; echo

connects() { # service host port: whether a TCP connection opens within 5 seconds
  "${compose[@]}" exec -T "$1" python -c \
    'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 5)' "$2" "$3" \
    >/dev/null 2>&1
}

for service in codekavach codekavach-airgapped; do
  echo "== ${service} reaches the local model server and lists the provider"
  connects "$service" ollama 11434
  "${compose[@]}" exec -T -w /data "$service" codekavach providers list | grep -E '^ +ollama +ollama +'
done

echo "== the airgapped server has no way out"
if connects codekavach-airgapped 1.1.1.1 443; then
  echo "codekavach-airgapped opened a connection to the internet" >&2
  exit 1
fi
echo "compose smoke test passed"
