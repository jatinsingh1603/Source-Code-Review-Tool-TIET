#!/usr/bin/env bash
# Offline installer of the CodeKavach air-gapped bundle (E39-02). Reads only this directory.
#
#   ./install.sh                 docker mode when the bundle carries an image and docker is
#                                installed, otherwise pip mode
#   ./install.sh --pip [PREFIX]  pip mode: a virtual environment at PREFIX (default
#                                ~/.local/share/codekavach/venv), installed with
#                                pip install --no-index --find-links <wheel set> --require-hashes
#   ./install.sh --docker        docker mode: load image/*.tar.gz, write the compose files
#   ./install.sh --verify        only check the bundle against SHA256SUMS
#   ./install.sh --model FILE    copy one model weight into the models directory, only when its
#                                sha256 is in models/MODELS.json (GGUF or safetensors only)
#
# Every file is checked against SHA256SUMS first; a mismatch stops the install. The user
# configuration directory is created with mode 0700, the built-in "airgapped" profile becomes the
# default in a new config.toml, and the dated advisory mirror is copied where codekavach reads it.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="auto"
PREFIX="${HOME}/.local/share/codekavach/venv"
MODEL=""
case "${1:-}" in
    "") ;;
    --pip) MODE="pip"; PREFIX="${2:-${PREFIX}}" ;;
    --docker) MODE="docker" ;;
    --verify) MODE="verify" ;;
    --model) MODE="model"; MODEL="${2:?--model needs a file}" ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
esac

cd "${HERE}"
echo "==> verifying bundle contents"
sha256sum --quiet --strict -c SHA256SUMS
echo "    all files match SHA256SUMS"
[ "${MODE}" = verify ] && exit 0

CONFIG_HOME="${CODEKAVACH_HOME:-${XDG_CONFIG_HOME:-${HOME}/.config}/codekavach}"
DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}/codekavach"
IMAGE_FILE="$(find image -maxdepth 1 -name '*.tar.gz' -print -quit 2>/dev/null || true)"
if [ "${MODE}" = auto ]; then
    MODE="pip"
    if [ -n "${IMAGE_FILE}" ] && command -v docker >/dev/null; then MODE="docker"; fi
fi

if [ "${MODE}" = model ]; then
    # Refuse every weight file that is not GGUF or safetensors, or whose sha256 is not listed.
    case "${MODEL}" in
        *.gguf|*.GGUF|*.safetensors|*.SAFETENSORS) ;;
        *) echo "refused: ${MODEL}: only GGUF or safetensors weights are accepted" >&2; exit 1 ;;
    esac
    [ -f models/MODELS.json ] || { echo "refused: this bundle has no model checksum list" >&2; exit 1; }
    digest="$(sha256sum "${MODEL}" | cut -d' ' -f1)"
    if ! grep -Eq "\"sha256\"[[:space:]]*:[[:space:]]*\"${digest}\"" models/MODELS.json; then
        echo "refused: ${MODEL}: sha256 ${digest} is not in models/MODELS.json" >&2
        exit 1
    fi
    TARGET="${CODEKAVACH_MODELS_DIR:-${DATA_HOME}/models}"
    mkdir -p "${TARGET}"
    cp "${MODEL}" "${TARGET}/"
    echo "    ${MODEL} matches the checksum list; copied to ${TARGET}"
    exit 0
fi

if [ "${MODE}" = docker ]; then
    command -v docker >/dev/null || { echo "docker is not installed; use --pip" >&2; exit 1; }
    [ -n "${IMAGE_FILE}" ] || { echo "this bundle carries no image; use --pip" >&2; exit 1; }
    echo "==> loading the image"
    gunzip -c "${IMAGE_FILE}" | docker load
    TARGET="${CODEKAVACH_INSTALL_DIR:-${HOME}/codekavach}"
    mkdir -p "${TARGET}"
    cp compose/docker-compose.yml "${TARGET}/docker-compose.yml"
    if [ ! -f "${TARGET}/.env" ]; then
        cp compose/.env.example "${TARGET}/.env"
        chmod 0600 "${TARGET}/.env"
        # Air-gapped default: no remote provider key, a random vault passphrase.
        passphrase="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        sed -i "s/^CODEKAVACH_VAULT_PASSPHRASE=.*/CODEKAVACH_VAULT_PASSPHRASE=${passphrase}/" "${TARGET}/.env"
        if [ -f image/IMAGE ]; then echo "CODEKAVACH_IMAGE=$(cat image/IMAGE)" >> "${TARGET}/.env"; fi
    fi
    cat <<EOF

Installed. Next steps:
  cd ${TARGET}
  docker compose up -d --no-build                   # dashboard on http://127.0.0.1:8080
  docker compose logs codekavach                    # shows the first password of "admin", once
Offline providers: mock, replay, or a local Ollama model (compose profile airgapped); check a
weight file first with ${HERE}/install.sh --model FILE.
EOF
    exit 0
fi

PY="${PYTHON:-}"
if [ -z "${PY}" ]; then
    for candidate in python3.13 python3.12 python3; do
        if command -v "${candidate}" >/dev/null; then PY="${candidate}"; break; fi
    done
fi
[ -n "${PY}" ] || { echo "Python 3.12 or 3.13 is required" >&2; exit 1; }
read -r TAG ARCH < <("${PY}" -c '
import platform, sys
machine = platform.machine().lower()
print(f"cp{sys.version_info[0]}{sys.version_info[1]}", {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine))
')
WHEELS="$(find wheels -mindepth 1 -maxdepth 1 -type d -name "${TAG}-*_${ARCH}" -print -quit)"
if [ -z "${WHEELS}" ]; then
    echo "no wheel set for ${TAG} on ${ARCH}; this bundle has:" >&2
    find wheels -mindepth 1 -maxdepth 1 -type d -printf '  %f\n' >&2
    exit 1
fi
echo "==> creating ${PREFIX} with ${PY} from ${WHEELS}"
"${PY}" -m venv "${PREFIX}"
"${PREFIX}/bin/python" -m pip install --quiet --no-index --find-links "${WHEELS}" --require-hashes \
    -r wheels/requirements.txt
"${PREFIX}/bin/python" -m pip install --quiet --no-index --no-deps wheels/codekavach-*.whl

echo "==> configuring"
mkdir -p "${CONFIG_HOME}" && chmod 0700 "${CONFIG_HOME}"
# The rule packs are inside the wheel. An earlier installer copied them and named the copy in
# config.toml; the same pack loaded twice is refused, so that line goes.
if [ -f "${CONFIG_HOME}/config.toml" ] \
    && grep -Fqx "rule_paths = [\"${DATA_HOME}/rules/mit\"]" "${CONFIG_HOME}/config.toml"; then
    grep -Fvx "rule_paths = [\"${DATA_HOME}/rules/mit\"]" "${CONFIG_HOME}/config.toml" \
        > "${CONFIG_HOME}/config.toml.new"
    chmod 0600 "${CONFIG_HOME}/config.toml.new"
    mv "${CONFIG_HOME}/config.toml.new" "${CONFIG_HOME}/config.toml"
    echo "    ${CONFIG_HOME}/config.toml now uses the rule packs of the installed version"
fi
# The KavachBank fixture and its recorded answers, for the replay provider named below.
SAMPLE="${DATA_HOME}/kavachbank"
mkdir -p "${SAMPLE}" && cp -r fixtures/kavachbank/. "${SAMPLE}/"
if [ ! -e "${CONFIG_HOME}/config.toml" ]; then
    ( umask 077; printf '# Written by the air-gapped installer.\nprofile = "airgapped"\n\n[llm.providers.replay]\nkind = "replay"\ncassette_dir = "%s/cassettes"\n' "${SAMPLE}" > "${CONFIG_HOME}/config.toml" )
    echo "    ${CONFIG_HOME}/config.toml makes the airgapped profile the default"
elif ! grep -Eq '^[[:space:]]*profile[[:space:]]*=' "${CONFIG_HOME}/config.toml"; then
    echo "    ${CONFIG_HOME}/config.toml exists; add  profile = \"airgapped\"  to make it the default"
fi
if [ -f sca/snapshot.json ]; then
    MIRROR="${CODEKAVACH_SCA_MIRROR:-${DATA_HOME}/sca}"
    mkdir -p "${MIRROR}" && cp -r sca/. "${MIRROR}/"
    echo "    advisory mirror copied to ${MIRROR}"
fi
cat <<EOF

Installed ${PREFIX}/bin/codekavach. Next steps:
  export PATH=${PREFIX}/bin:\$PATH
  codekavach --offline doctor --category airgapped
  cp -r ${DATA_HOME}/kavachbank ~/kavachbank
  cd ~ && codekavach --offline scan kavachbank --provider replay --fail-on none
Without an OS keyring, keep the vault key on a passphrase:
  export CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE=passphrase
  export CODEKAVACH_PRIVACY__VAULT__PASSPHRASE=env:CODEKAVACH_VAULT_PASSPHRASE
  export CODEKAVACH_VAULT_PASSPHRASE='a long random string you keep'
EOF
