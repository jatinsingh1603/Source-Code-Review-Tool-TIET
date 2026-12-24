#!/usr/bin/env bash
# Seed a running CodeKavach server with one sample scan so the dashboard has data.
# Uses the REST API only (curl, no jq) and the offline "mock" provider: no key, no network.
#
#   scripts/demo-docker-seed.sh http://127.0.0.1:8080 admin <password>
set -euo pipefail

BASE="${1:-http://127.0.0.1:8080}"
USER_NAME="${2:-admin}"
PASSWORD="${3:-${CODEKAVACH_ADMIN_PASSWORD:-}}"
[ -n "$PASSWORD" ] || { echo "give the admin password as the third argument" >&2; exit 2; }
API="${BASE}/api/v1"
TIMEOUT="${CODEKAVACH_SEED_TIMEOUT:-300}"

# Pull a top-level-ish string field out of a JSON document without jq.
field() { sed -n 's/.*"'"$1"'" *: *"\([^"]*\)".*/\1/p' | head -n 1; }

login=$(curl -fsS -X POST "${API}/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"${USER_NAME}\",\"password\":\"${PASSWORD}\"}") || {
  echo "login failed: check the admin password" >&2
  exit 1
}
case "$login" in
  *'"must_change_password":true'*)
    echo "sign in at ${BASE} once and choose a password, then run this with the new one" >&2
    exit 1
    ;;
esac
token=$(printf '%s' "$login" | field token)
[ -n "$token" ] || { echo "no token in login response" >&2; exit 1; }
auth=(-H "Authorization: Bearer ${token}")

# A server started with the sample project has "KavachBank (sample)"; scan that project instead of adding a
# second copy of it. Create it only if it is missing.
project_id=prj_kavachbank_sample
if ! curl -fsS "${API}/projects/${project_id}" "${auth[@]}" >/dev/null 2>&1; then
  project=$(curl -fsS -X POST "${API}/projects" "${auth[@]}" -H 'Content-Type: application/json' \
    -d '{"name":"KavachBank (sample)","description":"Bundled sample project","source":{"type":"sample"}}')
  project_id=$(printf '%s' "$project" | field id)
  [ -n "$project_id" ] || { echo "could not create the sample project: $project" >&2; exit 1; }
fi

scan=$(curl -fsS -X POST "${API}/projects/${project_id}/scans" "${auth[@]}" \
  -H 'Content-Type: application/json' -d '{"provider":"mock"}')
scan_id=$(printf '%s' "$scan" | field id)
[ -n "$scan_id" ] || { echo "could not start the scan: $scan" >&2; exit 1; }

echo -n "Scanning ${scan_id} (mock provider) "
deadline=$((SECONDS + TIMEOUT))
while :; do
  status=$(curl -fsS "${API}/scans/${scan_id}" "${auth[@]}" | field status)
  case "$status" in
    completed | complete | succeeded | done | failed | cancelled | error) break ;;
  esac
  [ "$SECONDS" -lt "$deadline" ] || { echo; echo "timed out; status=${status}" >&2; exit 1; }
  echo -n "."
  sleep 3
done
echo " ${status}"
[ "$status" = failed ] || [ "$status" = error ] && exit 1
exit 0
