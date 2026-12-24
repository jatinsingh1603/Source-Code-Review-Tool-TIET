#!/usr/bin/env bash
# CodeKavach set-up: from a fresh clone to a running dashboard in one command.
#
#   ./setup.sh                 pick Docker or local mode, start the dashboard, print the login
#   ./setup.sh --check         run the health checks and an offline self-test
#   ./setup.sh --stop          stop the dashboard (data is kept)
#   ./setup.sh --uninstall     stop it and, after asking, delete its data
#   ./setup.sh --help          every option
#
# Works on Linux, macOS and WSL with bash 3.2 or newer. Never needs sudo. Safe to run again: it
# keeps the mode, settings, data and port of the installation it finds, and updates it.
# On Windows without WSL use setup.ps1, which takes the same options.
#
# No secret is taken from the command line. The server makes the first admin password itself and
# keeps it in a file that only its user can read until admin has signed in; this script shows it.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CALLED_FROM="$PWD"
cd "$REPO"

GHCR_IMAGE="ghcr.io/jatinsingh1603/codekavach:latest"
LOCAL_IMAGE="codekavach:local"
UV_VERSION="0.13.8"
UV_INSTALLER="https://astral.sh/uv/$UV_VERSION/install.sh"
HEALTH_PATH="/api/v1/health"
WAIT_SECONDS="${CODEKAVACH_WAIT_SECONDS:-180}"
CONFIG_MARK="# Written by the CodeKavach set-up script; delete this file to undo."

mode="" action="setup" port="" port_given=0 data_dir="" project_name=""
pull=0 sample="" yes=0 start=1 purge=0 provider="" key_file=""

# ------------------------------------------------------------------------------------------
# Output
# ------------------------------------------------------------------------------------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  bold=$'\033[1m' dim=$'\033[2m' red=$'\033[31m' green=$'\033[32m' yellow=$'\033[33m' off=$'\033[0m'
else
  bold="" dim="" red="" green="" yellow="" off=""
fi
step() { printf '%s==>%s %s\n' "$bold" "$off" "$*"; }
info() { printf '    %s\n' "$*"; }
good() { printf '%s ok %s %s\n' "$green" "$off" "$*"; }
warn() { printf '%s !! %s %s\n' "$yellow" "$off" "$*" >&2; }
die() {
  printf '%serror:%s %s\n' "$red" "$off" "$1" >&2
  shift
  for line in "$@"; do printf '       %s\n' "$line" >&2; done
  exit 1
}

usage() {
  cat <<'EOF'
CodeKavach set-up

Usage: ./setup.sh [options]

Without options the script picks a mode, starts the dashboard and prints the address, the admin
user name and the first password. Run it again to update: it keeps the mode, port and data.

Mode (default: the one already installed; else Docker when it runs with Compose v2; else local)
  --docker              Run the dashboard, API and CLI in one container.
  --local               Run from this checkout with uv (Python 3.12; Node 20 for the dashboard).

Set-up options
  --port N              Port of the dashboard (default 8080, or the next free one).
  --pull                Docker: pull the published image instead of building it here.
  --sample              Add the bundled KavachBank sample project (no scan is run).
  --no-sample           Do not add it and do not ask.
  --yes, -y             Take the default answer to every question; never prompt.
  --data-dir DIR        Local: where the data lives (default ~/.local/share/codekavach, or
                        ~/Library/Application Support/codekavach on macOS).
  --project-name NAME   Docker: Compose project name (default codekavach).
  --no-start            Prepare everything but do not start the server.

Model key (optional; without one CodeKavach works offline)
  --provider NAME       Hosted provider the key belongs to (set up here: agentrouter).
  --api-key-file FILE   File whose first line is the API key. Without it, --provider asks for
                        the key and does not show it. A key is never accepted as an argument.

Other actions
  --check               Run the health checks and the offline self-test; report pass or fail.
  --status              Say whether the dashboard is running and where (exit code 1: it is not).
  --stop                Stop the dashboard. Data and settings are kept.
  --uninstall           Stop it and ask whether to delete its data. With --yes the data is kept
                        unless --purge is given too.
  --purge               With --uninstall: delete the data without asking.
  --help, -h            Show this help.

Examples
  ./setup.sh
  ./setup.sh --local --port 9000 --sample
  ./setup.sh --docker --pull --yes
  ./setup.sh --provider agentrouter --api-key-file ~/agentrouter.key
EOF
}

# ------------------------------------------------------------------------------------------
# Arguments
# ------------------------------------------------------------------------------------------
need_value() { [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value" "see ./setup.sh --help"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --port=* | --data-dir=* | --project-name=* | --provider=* | --api-key-file=*)
      option="${1%%=*}" value="${1#*=}"
      shift
      set -- "$option" "$value" "$@"
      ;;
  esac
  case "$1" in
    --docker) mode=docker ;;
    --local) mode=local ;;
    --pull) pull=1 ;;
    --sample) sample=1 ;;
    --no-sample) sample=0 ;;
    --yes | -y) yes=1 ;;
    --no-start) start=0 ;;
    --purge) purge=1 ;;
    --port) need_value "$@"; port="$2"; port_given=1; shift ;;
    --data-dir) need_value "$@"; data_dir="$2"; shift ;;
    --project-name) need_value "$@"; project_name="$2"; shift ;;
    --provider) need_value "$@"; provider="$2"; shift ;;
    --api-key-file) need_value "$@"; key_file="$2"; shift ;;
    --api-key | --api-key=* | --key | --key=* | --password | --password=*)
      die "a secret is never accepted as an argument (it would show in the process list)" \
        "put the key in a file and pass --api-key-file FILE, or pass --provider and type it when asked" ;;
    --check) action=check ;;
    --status) action=status ;;
    --stop) action=stop ;;
    --uninstall) action=uninstall ;;
    --help | -h) usage; exit 0 ;;
    *) die "unknown option: ${1%%=*}" "see ./setup.sh --help" ;;
  esac
  shift
done

if [ "$port_given" = 1 ]; then
  case "$port" in
    *[!0-9]* | ??????*) die "--port needs a number between 1 and 65535" ;;
  esac
  if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    die "--port needs a number between 1 and 65535"
  fi
fi
case "$project_name" in
  [!a-z0-9]* | *[!a-z0-9_-]*) die "--project-name may hold lower-case letters, digits, - and _" ;;
esac
if [ "$purge" = 1 ] && [ "$action" != uninstall ]; then die "--purge goes with --uninstall"; fi
if [ -n "$key_file" ]; then
  [ -n "$provider" ] || provider=agentrouter
  case "$key_file" in /*) ;; *) key_file="$CALLED_FROM/$key_file" ;; esac
  [ -r "$key_file" ] || die "cannot read the key file: $key_file"
fi
case "$provider" in
  "" | agentrouter) ;;
  *) die "--provider $provider is not set up by this script" \
    "set up here: agentrouter" \
    "every other provider is described in docs/guide/providers.md" ;;
esac

# ------------------------------------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

interactive() { [ "$yes" = 0 ] && [ -t 0 ]; }

# confirm QUESTION DEFAULT(y|n): the default when --yes is given or there is no terminal.
confirm() {
  local answer hint="y/N"
  [ "$2" = y ] && hint="Y/n"
  if ! interactive; then [ "$2" = y ]; return; fi
  printf '%s [%s] ' "$1" "$hint"
  read -r answer || answer=""
  case "$answer" in
    [Yy] | [Yy][Ee][Ss]) return 0 ;;
    "") [ "$2" = y ] ;;
    *) return 1 ;;
  esac
}

# 2*N hex characters from the kernel's random source.
random_hex() { od -An -N "$1" -tx1 /dev/urandom | tr -d ' \n'; }

# port_busy PORT [HOST]. An open port on this machine answers at once. A closed one is refused at
# once, except under WSL's mirrored networking, where the attempt hangs for minutes: two seconds
# without an answer count as closed.
port_busy() {
  local probe tick=0
  (exec 3<>"/dev/tcp/${2:-127.0.0.1}/$1") 2>/dev/null &
  probe=$!
  while kill -0 "$probe" 2>/dev/null; do
    tick=$((tick + 1))
    if [ "$tick" -gt 20 ]; then
      kill "$probe" 2>/dev/null || true
      wait "$probe" 2>/dev/null || true
      return 1
    fi
    sleep 0.1
  done
  wait "$probe" 2>/dev/null
}

# choose_port HOST: sets port to a free one. A port named on the command line is used or refused.
choose_port() {
  local wanted="$port" tries=0
  port_busy "$port" "$1" || return 0
  if [ "$port_given" = 1 ]; then
    die "port $port is in use by another program" "choose another one with --port"
  fi
  while port_busy "$port" "$1"; do
    port=$((port + 1))
    tries=$((tries + 1))
    if [ "$tries" -gt 200 ] || [ "$port" -gt 65535 ]; then
      die "no free port found from $wanted upwards; choose one with --port"
    fi
  done
  warn "port $wanted is in use by another program; using $port"
}

http_ok() {
  if have curl; then
    curl -fsS --noproxy '*' --max-time 5 "$1" >/dev/null 2>&1
  elif have wget; then
    wget -q --no-proxy -T 5 -O /dev/null "$1" >/dev/null 2>&1
  else
    # No HTTP client: an open port is the best available signal.
    local rest="${1#http://}"
    rest="${rest%%/*}"
    port_busy "${rest##*:}" "${rest%:*}"
  fi
}

# wait_health URL [ALIVE]: 0 when the server answers within WAIT_SECONDS while ALIVE holds.
wait_health() {
  local deadline=$((SECONDS + WAIT_SECONDS))
  printf '    waiting for %s ' "$1"
  until http_ok "$1"; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      printf ' no answer after %s s\n' "$WAIT_SECONDS"
      return 1
    fi
    if [ -n "${2:-}" ] && ! "$2"; then
      printf ' the server stopped\n'
      return 1
    fi
    printf '.'
    sleep 2
  done
  printf ' ready\n'
}

# kv_get FILE KEY: the value of KEY=VALUE in FILE without quotes around it (empty when absent).
kv_get() {
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | tail -n 1 | tr -d '\r' |
    sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# kv_set FILE KEY VALUE: replace or append KEY=VALUE; the file stays mode 0600. The value travels
# in the environment of awk, not in its arguments, so it does not show in the process list.
kv_set() {
  local file="$1" key="$2" tmp
  tmp="$(umask 077 && mktemp "${file}.XXXXXX")"
  if [ -f "$file" ]; then
    CK_KEY="$key" CK_VALUE="$3" awk '
      BEGIN { key = ENVIRON["CK_KEY"]; value = ENVIRON["CK_VALUE"]; done = 0 }
      index($0, key "=") == 1 { if (!done) print key "=" value; done = 1; next }
      { print }
      END { if (!done) print key "=" value }
    ' "$file" >"$tmp"
  else
    printf '%s=%s\n' "$key" "$3" >"$tmp"
  fi
  chmod 600 "$tmp"
  mv "$tmp" "$file"
}

# store_key FILE: ask for the model key when one was announced and keep it in FILE.
key_stored=0
store_key() {
  local key=""
  if [ -n "$key_file" ]; then
    IFS= read -r key <"$key_file" || true
    key="${key%$'\r'}"
    [ -n "$key" ] || die "the first line of the key file is empty: $key_file"
  elif [ -n "$provider" ]; then
    if interactive; then
      printf 'API key for %s (not shown; Enter to skip): ' "$provider"
      IFS= read -rs key || key=""
      printf '\n'
    else
      die "--provider needs --api-key-file when there is no terminal to ask on"
    fi
  fi
  case "$key" in
    *[!A-Za-z0-9_.:/+=~-]*) die "the API key holds a space or another character no key has" ;;
  esac
  if [ -n "$key" ]; then
    kv_set "$1" CODEKAVACH_AGENTROUTER_API_KEY "$key"
    info "stored the $provider key in $1"
  fi
  if [ -n "$(kv_get "$1" CODEKAVACH_AGENTROUTER_API_KEY)" ]; then key_stored=1; fi
}

# store_sample FILE FIRST: keep the choice about the sample project; ask at the first set-up only.
store_sample() {
  if [ -z "$sample" ]; then
    [ "$2" = 1 ] || return 0
    if confirm "Add the bundled KavachBank sample project, to try a scan on?" n; then sample=1; else sample=0; fi
  fi
  if [ "$sample" = 1 ] || [ -n "$(kv_get "$1" CODEKAVACH_SERVER_SAMPLE_PROJECT)" ]; then
    kv_set "$1" CODEKAVACH_SERVER_SAMPLE_PROJECT "$sample"
  fi
}

# check_admin_password FILE: a first password the server would refuse is found here, not in a log.
check_admin_password() {
  local chosen
  chosen="$(kv_get "$1" CODEKAVACH_ADMIN_PASSWORD)"
  case "$chosen" in
    "") ;;
    # The published password of early releases (a pattern, so that no file spells it out).
    [Kk]avach-[Aa]dmin)
      kv_set "$1" CODEKAVACH_ADMIN_PASSWORD ""
      warn "removed the published admin password of an earlier release from $1; the server makes a new one" ;;
    ?????????*?) ;;
    *) die "CODEKAVACH_ADMIN_PASSWORD in $1 needs at least 10 characters" \
      "or leave it empty: the server then makes one" ;;
  esac
}

# summary URL PASSWORD [extra lines...]; PASSWORD is empty when the server holds no first password.
summary() {
  local url="$1" password="$2" admin_line="$3"
  shift 3
  printf '\n%sCodeKavach is running.%s\n\n' "$bold$green" "$off"
  printf '  Dashboard   %s\n' "$url"
  printf '  User name   admin\n'
  if [ -n "$password" ]; then
    printf '  Password    %s\n' "$password"
    printf '              (made for the first sign-in, which asks you to choose your own)\n'
  else
    printf '  Password    %s\n' "$admin_line"
  fi
  printf '  API docs    %s/api/docs\n' "$url"
  for line in "$@"; do printf '  %s\n' "$line"; done
  printf '\n%sNext:%s sign in and open Getting started. It names your organisation, adds your first\n' "$bold" "$off"
  printf 'project (a .zip, a git address or a folder on the server) and runs a scan.\n'
  if [ "$key_stored" = 1 ]; then
    printf 'The model key is stored. A scan uses it when you choose the provider agentrouter.\n'
  else
    printf '%sNo model key is stored: scans run offline on this machine. To add a hosted model:\n' "$dim"
    printf './setup.sh --provider agentrouter --api-key-file FILE%s\n' "$off"
  fi
  printf '\n  Check   ./setup.sh --check        Stop     ./setup.sh --stop\n'
  printf '  Update  git pull && ./setup.sh    Remove   ./setup.sh --uninstall\n'
}

# ==========================================================================================
# Docker mode
# ==========================================================================================
ENV_FILE="$REPO/.env"

docker_ready() { have docker && docker compose version >/dev/null 2>&1 && docker info >/dev/null 2>&1; }

docker_project() {
  local named
  named="$(kv_get "$ENV_FILE" COMPOSE_PROJECT_NAME)"
  printf '%s' "${project_name:-${named:-${COMPOSE_PROJECT_NAME:-codekavach}}}"
}

compose() { docker compose -p "$PROJECT" "$@"; }

# The folder a Compose project of this name was started from (empty when there is none).
docker_project_home() {
  docker ps -a --filter "label=com.docker.compose.project=$PROJECT" \
    --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null | sed -n 1p
}

# A Compose project name is machine-wide. Never touch one that belongs to another checkout.
docker_foreign() {
  local home
  home="$(docker_project_home)"
  [ -n "$home" ] && [ "$home" != "$REPO" ]
}

docker_refuse_foreign() {
  if docker_foreign; then
    die "a Compose project named $PROJECT already exists and belongs to another folder:" \
      "$(docker_project_home)" \
      "manage it from there, or give this checkout its own name: ./setup.sh --docker --project-name NAME"
  fi
}

docker_running() { ! docker_foreign && [ -n "$(compose ps -q --status running codekavach 2>/dev/null)" ]; }

docker_volume_exists() { docker volume inspect "${PROJECT}_codekavach-data" >/dev/null 2>&1; }

docker_require() {
  have docker || die "Docker is not installed" \
    "install Docker Desktop or Docker Engine, or use the local mode: ./setup.sh --local"
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing (docker compose version fails)" \
    "install the compose plugin, or use the local mode: ./setup.sh --local"
  docker info >/dev/null 2>&1 || die "Docker is installed but not running, or this user may not use it" \
    "start Docker and run ./setup.sh again, or use the local mode: ./setup.sh --local"
}

# The address the dashboard is reached at from this machine.
docker_host() {
  local bind
  bind="$(kv_get "$ENV_FILE" CODEKAVACH_BIND)"
  case "$bind" in
    "" | 0.0.0.0) printf '127.0.0.1' ;;
    *) printf '%s' "$bind" ;;
  esac
}

docker_setup() {
  local first=0 image host base current_port
  docker_require
  PROJECT="$(docker_project)"
  docker_refuse_foreign
  step "Docker mode (Compose project: $PROJECT)"

  if [ -f "$ENV_FILE" ]; then
    chmod 600 "$ENV_FILE"
    info "keeping the settings in .env"
  else
    [ -f "$REPO/.env.example" ] || die ".env.example is missing; is this a complete checkout?"
    (umask 077 && cp "$REPO/.env.example" "$ENV_FILE")
    chmod 600 "$ENV_FILE"
    info "created .env (readable by you only, ignored by git)"
    first=1
  fi
  if docker_volume_exists; then first=0; else check_admin_password "$ENV_FILE"; fi
  if [ "$PROJECT" != "$(kv_get "$ENV_FILE" COMPOSE_PROJECT_NAME)" ] && [ "$PROJECT" != codekavach ]; then
    kv_set "$ENV_FILE" COMPOSE_PROJECT_NAME "$PROJECT"
  fi
  store_key "$ENV_FILE"
  store_sample "$ENV_FILE" "$first"

  # --- port ---------------------------------------------------------------------------------
  host="$(docker_host)"
  current_port="$(kv_get "$ENV_FILE" CODEKAVACH_PORT)"
  [ -n "$port" ] || port="${current_port:-8080}"
  if ! { docker_running && [ "$port" = "$current_port" ]; }; then choose_port "$host"; fi
  [ "$port" = "$current_port" ] || kv_set "$ENV_FILE" CODEKAVACH_PORT "$port"
  base="http://$host:$port"

  # --- image --------------------------------------------------------------------------------
  image="${CODEKAVACH_IMAGE:-$(kv_get "$ENV_FILE" CODEKAVACH_IMAGE)}"
  image="${image:-$LOCAL_IMAGE}"
  case "$image" in
    ghcr.io/*) pull=1 ;;
    *) if [ "$pull" = 1 ]; then image="$GHCR_IMAGE"; fi ;;
  esac
  if [ "$pull" = 1 ]; then
    step "Pulling $image"
    if ! docker pull "$image"; then
      docker image inspect "$image" >/dev/null 2>&1 || die "could not pull $image" \
        "check the network, or build the image here: set CODEKAVACH_IMAGE=$LOCAL_IMAGE in .env and" \
        "run ./setup.sh --docker without --pull"
      warn "could not pull $image; using the copy that is already on this machine"
    fi
  fi
  [ "$image" = "$(kv_get "$ENV_FILE" CODEKAVACH_IMAGE)" ] || kv_set "$ENV_FILE" CODEKAVACH_IMAGE "$image"
  # What is exported in this shell must not override what was just written to .env.
  unset CODEKAVACH_PORT CODEKAVACH_IMAGE CODEKAVACH_SERVER_SAMPLE_PROJECT
  if [ "$pull" = 0 ]; then
    step "Building the image $image (the first build takes a few minutes)"
    compose build codekavach || die "the image build failed" \
      "behind a proxy, configure it for Docker: docs/guide/install.md#troubleshooting" \
      "or use the published image: ./setup.sh --docker --pull"
  fi

  if [ "$start" = 0 ]; then
    good "prepared; start it with: ./setup.sh"
    return 0
  fi

  # --- start --------------------------------------------------------------------------------
  step "Starting the container"
  compose up -d --no-build codekavach
  if ! wait_health "$base$HEALTH_PATH"; then
    compose logs --tail 40 codekavach >&2 || true
    die "the server did not become healthy" "its log is above, or: docker compose -p $PROJECT logs codekavach"
  fi
  local admin_line
  if [ -n "$(kv_get "$ENV_FILE" CODEKAVACH_ADMIN_PASSWORD)" ]; then
    admin_line="the one you chose; before the first sign-in, CODEKAVACH_ADMIN_PASSWORD in .env"
  else
    admin_line="the one you chose at the first sign-in (lost? docker compose -p $PROJECT exec codekavach codekavach admin reset-password)"
  fi
  summary "$base" "$(compose exec -T codekavach cat /data/initial-admin-password 2>/dev/null | tr -d '\r\n' || true)" \
    "$admin_line" "Data        Docker volume ${PROJECT}_codekavach-data" "Settings    $ENV_FILE"
}

docker_check() {
  local failed=0 selftest
  docker_require
  PROJECT="$(docker_project)"
  docker_refuse_foreign
  docker_running || die "the container is not running" "start it with ./setup.sh"
  step "Health checks (codekavach doctor)"
  compose exec -T -w /data codekavach codekavach doctor || failed=1
  selftest="$(selftest_name compose exec -T codekavach codekavach)"
  step "Offline self-test (codekavach $selftest)"
  if compose exec -T -w /tmp codekavach codekavach "$selftest" --out /tmp/codekavach-selftest >/dev/null 2>&1; then
    good "the offline self-test passed"
  else
    warn "the offline self-test failed; run it to see why:"
    info "docker compose -p $PROJECT exec -w /tmp codekavach codekavach $selftest --out /tmp/codekavach-selftest"
    failed=1
  fi
  compose exec -T codekavach rm -rf /tmp/codekavach-selftest >/dev/null 2>&1 || true
  if http_ok "http://$(docker_host):$(kv_get "$ENV_FILE" CODEKAVACH_PORT)$HEALTH_PATH"; then
    good "the server answers on http://$(docker_host):$(kv_get "$ENV_FILE" CODEKAVACH_PORT)"
  else
    warn "the server does not answer on port $(kv_get "$ENV_FILE" CODEKAVACH_PORT)"
    failed=1
  fi
  report_check "$failed"
}

docker_stop() {
  docker_require
  PROJECT="$(docker_project)"
  docker_refuse_foreign
  step "Stopping the container (Compose project: $PROJECT)"
  compose stop
  good "stopped; the data is kept. Start again with ./setup.sh"
}

docker_uninstall() {
  docker_require
  PROJECT="$(docker_project)"
  docker_refuse_foreign
  step "Removing the containers (Compose project: $PROJECT)"
  if [ "$purge" = 1 ] || { interactive &&
    confirm "Also delete ALL CodeKavach data (projects, scans, reports, users) and .env? This cannot be undone." n; }; then
    compose down --volumes --remove-orphans
    rm -f "$ENV_FILE"
    good "removed the containers, the data volume and .env"
  else
    compose down --remove-orphans
    good "removed the containers; the data volume ${PROJECT}_codekavach-data and .env are kept"
    info "delete them too with: ./setup.sh --docker --uninstall --purge"
  fi
  info "the image stays; docker image ls lists it and docker image rm removes it"
}

docker_status() {
  PROJECT="$(docker_project)"
  if docker_ready && docker_running; then
    good "running in Docker: http://$(docker_host):$(kv_get "$ENV_FILE" CODEKAVACH_PORT)"
  else
    info "not running in Docker"
    return 1
  fi
}

# ==========================================================================================
# Local mode
# ==========================================================================================
DATA_DIR_RECORD="$REPO/.venv/codekavach-data-dir"

default_data_dir() {
  case "$(uname -s)" in
    Darwin) printf '%s' "$HOME/Library/Application Support/codekavach" ;;
    *) printf '%s' "${XDG_DATA_HOME:-$HOME/.local/share}/codekavach" ;;
  esac
}

# The data directory: --data-dir, else the one of the last set-up of this checkout, else the default.
local_paths() {
  if [ -z "$data_dir" ] && [ -s "$DATA_DIR_RECORD" ]; then data_dir="$(cat "$DATA_DIR_RECORD")"; fi
  [ -n "$data_dir" ] || data_dir="$(default_data_dir)"
  case "$data_dir" in
    /*) ;;
    \~/*) data_dir="$HOME/${data_dir#\~/}" ;;
    *) data_dir="$CALLED_FROM/$data_dir" ;;
  esac
  LOCAL_ENV="$data_dir/setup.env"
  PID_FILE="$data_dir/server.pid"
  LOG_FILE="$data_dir/server.log"
  SERVER_DIR="$data_dir/server"
  PASS_FILE="$data_dir/vault.passphrase"
  CLI="$REPO/.venv/bin/codekavach"
}

# The process id in the pid file, when it is our server. The number alone does not say so: after
# a restart of the machine it may belong to any other program.
local_pid() {
  local pid command
  [ -f "$PID_FILE" ] || return 1
  pid="$(cat "$PID_FILE" 2>/dev/null)"
  case "$pid" in
    "" | *[!0-9]*) return 1 ;;
  esac
  if [ -r "/proc/$pid/cmdline" ]; then
    command="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)"
  else
    command="$(ps -ww -p "$pid" -o args= 2>/dev/null)" || return 1
  fi
  case "$command" in
    *" serve "*"--data-dir $SERVER_DIR"*) printf '%s' "$pid" ;;
    *) return 1 ;;
  esac
}

local_running() { local_pid >/dev/null; }

ensure_uv() {
  if ! have uv && [ -x "$HOME/.local/bin/uv" ]; then PATH="$HOME/.local/bin:$PATH"; fi
  if ! have uv && [ -x "$HOME/.cargo/bin/uv" ]; then PATH="$HOME/.cargo/bin:$PATH"; fi
  have uv && return 0
  step "uv is not installed"
  info "uv installs Python 3.12 and the dependencies. Its official installer puts it in"
  info "your home directory (.local/bin) and needs no sudo. The command is:"
  info "  curl -LsSf $UV_INSTALLER | sh"
  have curl || die "curl is needed to install uv" "install curl, or install uv yourself: https://docs.astral.sh/uv/"
  confirm "Run it now?" y || die "the local mode needs uv" "install it with the command above and run ./setup.sh again"
  curl -LsSf "$UV_INSTALLER" | sh
  PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
  have uv || die "uv was installed but is not on PATH" "open a new terminal and run ./setup.sh again"
}

node_major() {
  have node || return 1
  node --version 2>/dev/null | sed -n 's/^v\([0-9][0-9]*\).*/\1/p'
}

dashboard_missing=0
build_dashboard() {
  local major stale
  if [ -f ui/dist/index.html ]; then
    stale="$(find ui/src ui/public ui/index.html ui/package-lock.json ui/vite.config.ts -newer ui/dist/index.html -print 2>/dev/null | sed -n 1p)" || true
    if [ -z "$stale" ]; then
      info "the dashboard is up to date (ui/dist)"
      return 0
    fi
  fi
  major="$(node_major || true)"
  if [ "${major:-0}" -ge 20 ] && have npm; then
    step "Building the dashboard (Node $(node --version))"
    (cd ui && npm ci --no-audit --no-fund && npm run build) || die "the dashboard build failed" \
      "behind a proxy: npm config set proxy http://HOST:PORT (docs/guide/install.md#troubleshooting)"
    [ -f ui/dist/index.html ] || die "the dashboard build produced no ui/dist/index.html"
  elif [ -f ui/dist/index.html ]; then
    warn "Node 20 or newer is missing; the dashboard stays the one that was built earlier"
  else
    warn "Node 20 or newer with npm is missing, so the dashboard cannot be built"
    info "the server will run with the REST API and its documentation only (no web pages)"
    info "install Node 20 or newer from https://nodejs.org and run ./setup.sh again, or use Docker"
    dashboard_missing=1
  fi
}

# On WSL and headless Linux there is no usable OS keyring, where the command line keeps the key of
# the pseudonym vault. Give it a passphrase file instead, unless the user has a configuration file
# already. The server has a key of its own in its data directory either way.
configure_vault_key() {
  local status config
  status="$("$CLI" doctor --json --check secrets:keyring 2>/dev/null | sed -n 's/.*"status":"\([a-z]*\)".*/\1/p' | head -n 1)" || status=""
  [ "$status" != pass ] || return 0
  config="$("$CLI" config path --json 2>/dev/null | sed -n 's/.*"label":"user config","path":"\([^"]*\)".*/\1/p' | head -n 1)" || config=""
  [ -n "$config" ] || return 0
  if [ -f "$config" ]; then
    grep -q '^\[privacy\.vault\]' "$config" && return 0
    warn "scans on the command line need a vault key and there is no usable OS keyring; add to $config:"
    info '[privacy.vault]'
    info 'key_source = "passphrase"'
    info 'passphrase = "file:/path/to/a/file/only/you/can/read"'
    return 0
  fi
  [ -s "$PASS_FILE" ] || (umask 077 && random_hex 32 >"$PASS_FILE")
  chmod 600 "$PASS_FILE"
  mkdir -p "$(dirname "$config")"
  (
    umask 077
    {
      printf '%s\n' "$CONFIG_MARK"
      printf '# There is no usable OS keyring on this machine, so the key of the pseudonym vault is\n'
      printf '# derived from a passphrase kept in a file that only you can read.\n'
      printf '[privacy.vault]\n'
      printf 'key_source = "passphrase"\n'
      printf 'passphrase = "file:%s"\n' "$PASS_FILE"
    } >"$config"
  )
  kv_set "$LOCAL_ENV" CODEKAVACH_SETUP_CONFIG "$config"
  info "command-line scans: no usable OS keyring, so the vault key comes from a passphrase file"
  info "  wrote $config and $PASS_FILE (readable by you only)"
}

# What the running server was started with: the version of the code and every setting.
local_fingerprint() {
  {
    git rev-parse HEAD 2>/dev/null || cat uv.lock pyproject.toml
    cat ui/dist/index.html 2>/dev/null || true
    grep -v '^CODEKAVACH_SETUP_STARTED=' "$LOCAL_ENV"
  } | cksum | tr ' ' '-'
}

local_start() {
  local pid now
  now="$(local_fingerprint)"
  if local_running; then
    if [ "$now" = "$(kv_get "$LOCAL_ENV" CODEKAVACH_SETUP_STARTED)" ]; then
      info "the server is already running with this version and these settings"
      return 0
    fi
    info "the version or a setting changed; a restart applies it and ends a scan that is running"
    if ! confirm "Restart the server now?" y; then
      warn "the running server keeps the old version and settings until ./setup.sh runs again"
      return 0
    fi
    local_stop
  fi
  step "Starting the server on port $port"
  (
    umask 077
    # The lines are read as text, not run by the shell, so a value cannot be a command.
    while IFS= read -r line || [ -n "$line" ]; do
      case "$line" in
        CODEKAVACH_SETUP_*) ;;
        [A-Z]*=*) export "${line%%=*}=$(kv_get "$LOCAL_ENV" "${line%%=*}")" ;;
      esac
    done <"$LOCAL_ENV"
    nohup "$CLI" serve --host 127.0.0.1 --port "$port" --data-dir "$SERVER_DIR" \
      >>"$LOG_FILE" 2>&1 </dev/null &
    printf '%s' "$!" >"$PID_FILE"
  )
  sleep 1
  if ! wait_health "http://127.0.0.1:$port$HEALTH_PATH" local_running; then
    tail -n 30 "$LOG_FILE" >&2 || true
    die "the server did not start" "its log is $LOG_FILE"
  fi
  kv_set "$LOCAL_ENV" CODEKAVACH_SETUP_STARTED "$now"
}

local_setup() {
  local first=0 current_port base admin_line initial=""
  local_paths
  step "Local mode (data in $data_dir)"
  if [ "$data_dir" != "$(default_data_dir)" ] && [ ! -f "$LOCAL_ENV" ] && [ ! -d "$SERVER_DIR" ] &&
    [ -n "$(ls -A "$data_dir" 2>/dev/null)" ]; then
    die "$data_dir is not empty and holds no CodeKavach data" "name an empty or a new directory with --data-dir"
  fi

  ensure_uv
  step "Installing CodeKavach and its dependencies with uv"
  # --inexact: a contributor's environment keeps its development tools.
  uv sync --locked --inexact --no-dev --extra server --extra reports || die "uv sync failed" \
    "behind a proxy: export HTTPS_PROXY=http://HOST:PORT and run ./setup.sh again"
  [ -x "$CLI" ] || die "the codekavach command was not installed in .venv"
  printf '%s\n' "$data_dir" >"$DATA_DIR_RECORD"
  if ! "$REPO/.venv/bin/python" -c 'import weasyprint' >/dev/null 2>&1; then
    warn "PDF reports need the Pango library, which this machine lacks; every other format works"
    info "how to install it: docs/guide/install.md#troubleshooting"
  fi
  build_dashboard

  mkdir -p "$data_dir"
  chmod 700 "$data_dir"
  if [ ! -f "$LOCAL_ENV" ]; then
    (umask 077 && : >"$LOCAL_ENV")
    [ -f "$SERVER_DIR/server.db" ] || first=1
  fi
  chmod 600 "$LOCAL_ENV"
  [ -f "$SERVER_DIR/server.db" ] || check_admin_password "$LOCAL_ENV"
  store_key "$LOCAL_ENV"
  store_sample "$LOCAL_ENV" "$first"
  configure_vault_key

  current_port="$(kv_get "$LOCAL_ENV" CODEKAVACH_SETUP_PORT)"
  [ -n "$port" ] || port="${current_port:-8080}"
  if ! { local_running && [ "$port" = "$current_port" ]; }; then choose_port 127.0.0.1; fi
  [ "$port" = "$current_port" ] || kv_set "$LOCAL_ENV" CODEKAVACH_SETUP_PORT "$port"
  base="http://127.0.0.1:$port"

  if [ "$start" = 0 ]; then
    good "prepared; start it with: ./setup.sh"
    return 0
  fi
  local_start
  port="$(kv_get "$LOCAL_ENV" CODEKAVACH_SETUP_PORT)"

  if [ -f "$SERVER_DIR/initial-admin-password" ]; then
    initial="$(tr -d '\r\n' <"$SERVER_DIR/initial-admin-password")"
  fi
  if [ -n "$(kv_get "$LOCAL_ENV" CODEKAVACH_ADMIN_PASSWORD)" ]; then
    admin_line="the one you chose; before the first sign-in, CODEKAVACH_ADMIN_PASSWORD in $LOCAL_ENV"
  else
    admin_line="the one you chose at the first sign-in (lost? .venv/bin/codekavach admin reset-password --data-dir \"$SERVER_DIR\")"
  fi
  if [ "$dashboard_missing" = 1 ]; then
    summary "$base" "$initial" "$admin_line" "Data        $data_dir" "Log         $LOG_FILE" \
      "Note        the web pages are not built (Node 20 or newer is missing)"
  else
    summary "$base" "$initial" "$admin_line" "Data        $data_dir" "Log         $LOG_FILE" \
      "Terminal    $CLI scan PATH"
  fi
}

local_check() {
  local failed=0 selftest out
  local_paths
  [ -x "$CLI" ] || die "CodeKavach is not installed in .venv" "run ./setup.sh --local first"
  step "Health checks (codekavach doctor)"
  "$CLI" doctor || failed=1
  selftest="$(selftest_name "$CLI")"
  step "Offline self-test (codekavach $selftest)"
  out="$(mktemp -d)"
  if (cd "$out" && "$CLI" "$selftest" --out "$out/result" >"$out/log" 2>&1); then
    good "the offline self-test passed"
  else
    warn "the offline self-test failed; its last lines:"
    tail -n 15 "$out/log" >&2 || true
    failed=1
  fi
  rm -rf "$out"
  if local_running; then
    port="$(kv_get "$LOCAL_ENV" CODEKAVACH_SETUP_PORT)"
    if http_ok "http://127.0.0.1:$port$HEALTH_PATH"; then
      good "the server answers on http://127.0.0.1:$port"
    else
      warn "the server runs but does not answer on port $port; its log is $LOG_FILE"
      failed=1
    fi
  else
    info "the server is not running (start it with ./setup.sh)"
  fi
  report_check "$failed"
}

local_stop() {
  local pid waited=0
  local_paths
  if ! pid="$(local_pid)"; then
    info "the server is not running"
    rm -f "$PID_FILE"
    return 0
  fi
  step "Stopping the server (process $pid)"
  kill "$pid" 2>/dev/null || true
  while local_running; do
    sleep 1
    waited=$((waited + 1))
    if [ "$waited" -eq 20 ]; then kill -9 "$pid" 2>/dev/null || true; fi
    [ "$waited" -lt 25 ] || die "process $pid does not end"
  done
  rm -f "$PID_FILE"
  good "stopped; the data is kept in $data_dir"
}

local_uninstall() {
  local config
  local_stop
  if [ ! -f "$LOCAL_ENV" ] && [ ! -d "$SERVER_DIR" ]; then
    info "there is no CodeKavach data in $data_dir"
  elif [ "$purge" = 1 ] || { interactive &&
    confirm "Delete ALL CodeKavach data in $data_dir (projects, scans, reports, users)? This cannot be undone." n; }; then
    config="$(kv_get "$LOCAL_ENV" CODEKAVACH_SETUP_CONFIG)"
    if [ -n "$config" ] && [ -f "$config" ] && [ "$(head -n 1 "$config")" = "$CONFIG_MARK" ]; then
      rm -f "$config"
      info "removed $config (written by this script)"
    fi
    # Only what the set-up and the server made: the directory may hold something else.
    rm -rf "$SERVER_DIR"
    rm -f "$LOCAL_ENV" "$LOG_FILE" "$PID_FILE" "$PASS_FILE" "$DATA_DIR_RECORD"
    if rmdir "$data_dir" 2>/dev/null; then good "deleted $data_dir"; else
      good "deleted the CodeKavach data in $data_dir; other files there were left alone"
    fi
  else
    good "the data in $data_dir is kept"
    info "delete it too with: ./setup.sh --local --uninstall --purge"
  fi
  info "the Python environment and the built dashboard stay in this checkout;"
  info "remove them with: rm -rf .venv ui/node_modules ui/dist"
}

local_status() {
  local_paths
  if local_running; then
    good "running locally: http://127.0.0.1:$(kv_get "$LOCAL_ENV" CODEKAVACH_SETUP_PORT) (process $(local_pid))"
  else
    info "not running locally"
    return 1
  fi
}

# ==========================================================================================
# Shared: self-test name, check report, mode choice
# ==========================================================================================
# selftest_name COMMAND...: the self-test is `selftest`; a CLI without it has it as `demo`.
selftest_name() { if "$@" selftest --help >/dev/null 2>&1; then printf 'selftest'; else printf 'demo'; fi; }

report_check() {
  if [ "$1" = 0 ]; then
    printf '\n%sPASS%s  CodeKavach is installed and works.\n' "$bold$green" "$off"
  else
    printf '\n%sFAIL%s  see the messages above.\n' "$bold$red" "$off"
    exit 1
  fi
}

# The mode of the installation of this checkout, or nothing when there is none.
existing_mode() {
  local_paths
  PROJECT="$(docker_project)"
  if docker_ready && ! docker_foreign && [ -n "$(compose ps -aq codekavach 2>/dev/null)" ]; then
    printf 'docker'
  elif [ -f "$DATA_DIR_RECORD" ] && [ -f "$LOCAL_ENV" ]; then
    printf 'local'
  elif [ -f "$ENV_FILE" ] && docker_ready && ! docker_foreign && docker_volume_exists; then
    printf 'docker'
  fi
}

if [ -z "$mode" ]; then
  mode="$(existing_mode)"
  if [ -z "$mode" ] && [ "$action" != setup ]; then
    if [ "$action" = status ]; then
      info "CodeKavach is not set up here; run ./setup.sh"
      exit 1
    fi
    die "no CodeKavach installation of this checkout was found" \
      "run ./setup.sh first, or name the mode: --docker or --local (with its --data-dir)"
  fi
fi
if [ -z "$mode" ]; then
  if docker_ready; then
    mode=docker
  else
    mode=local
    if have docker; then
      info "Docker is not running, or Compose v2 is missing: using the local mode"
    else
      info "Docker is not installed: using the local mode"
    fi
  fi
fi
"${mode}_${action}"
