#!/usr/bin/env bash
# Entry point of the CodeKavach action. Inputs arrive as CK_* environment variables.
# Secrets (provider keys, GITHUB_TOKEN) are read by the CLI from the environment and never echoed.
#
# Python runs isolated (-I) everywhere: "python -" and "python -c" import from the working directory
# first, and that is the checkout under review, so a file json.py in a pull request would run with
# the secrets of the job and could write its own "passed".
#
# The gate must not open by accident: any step that does not work ends the script with exit 2 and
# without an "outcome" output, and the Gate step of action.yml lets only the outcome "passed" by.
set -Eeuo pipefail

fail() {
  echo "::error::$1"
  exit 2
}
trap 'fail "CodeKavach stopped unexpectedly (run.sh line $LINENO)."' ERR

py() { python -I -X utf8 "$@"; }

target="${CK_TARGET:-.}"
level="${CK_LEVEL:-L3}"
provider="${CK_PROVIDER:-none}"
fail_on="${CK_FAIL_ON:-high}"
sync_issues="${CK_SYNC_ISSUES:-false}"
base="${CK_BASE:-auto}"

case "$fail_on" in
  none | info | low | medium | high | critical) ;;
  *) fail "The input fail-on must be none, info, low, medium, high or critical." ;;
esac
case "$level" in
  L0 | L1 | L2 | L3 | L4) ;;
  *) fail "The input privacy-level must be L0, L1, L2, L3 or L4." ;;
esac
case "$sync_issues" in
  true | false) ;;
  *) fail "The input sync-issues must be true or false." ;;
esac
[[ "$base" =~ ^[A-Za-z0-9][A-Za-z0-9._/~^-]*$ ]] || fail "The input base must be auto, none or a git ref."
[[ "$provider" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || fail "The input provider is not a provider id."
[ -d "$target" ] || fail "The input target is not a directory of the checkout."
case "$target" in -*) target="./$target" ;; esac

out="${RUNNER_TEMP:-/tmp}/codekavach"
mkdir -p "$out"

# Refuse the pull-request-hijack pattern: pull_request_target runs with the base repository's
# secrets while the scanned code is attacker-controlled. A key in the environment is refused also
# when no provider is named, because it has no use here that would be worth the exposure.
if [ "${GITHUB_EVENT_NAME:-}" = "pull_request_target" ]; then
  key="$(py - <<'KEYS'
import os, re

SECRET = re.compile(
    r"_(API_KEY|AUTH_TOKEN|ACCESS_TOKEN|SECRET_ACCESS_KEY|SESSION_TOKEN|CLIENT_SECRET)$"
    r"|^(AWS_BEARER_TOKEN_BEDROCK|GOOGLE_APPLICATION_CREDENTIALS)$"
)
print(next((name for name in sorted(os.environ) if os.environ[name] and SECRET.search(name)), ""))
KEYS
)"
  if [ "$provider" != "none" ] || [ -n "$key" ]; then
    fail "Refusing to run on a pull_request_target trigger with an LLM provider or a provider key${key:+ ($key)}: secrets would be reachable from untrusted code. Analyse on pull_request with provider 'none' and publish from a workflow_run job (see action/examples/codekavach-pr.yml)."
  fi
fi

# The base of the change. The merge commit GitHub makes for a pull request has the current base as its
# first parent; for any other checkout the base is where the branch left it. That needs the history,
# and what cannot be resolved is never an empty pass: the scan is told a base it cannot find, says
# so, and counts every finding.
# A bare repository among the scanned files is refused: its history would be the author's own.
ck_git() { git --no-optional-locks -c safe.bareRepository=explicit -c core.fsmonitor=false -C "$target" "$@" 2> /dev/null; }
commit_of() { ck_git rev-parse --verify --quiet "$1^{commit}" || true; }
DEEPEN="Set fetch-depth: 0 at actions/checkout to have only the findings of the change count."
case "$base" in
  none) base="" ;;
  auto)
    base=""
    event_base="${CK_EVENT_BASE:-}"
    if [ -n "$event_base" ]; then
      [[ "$event_base" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || fail "The event names no usable base commit."
      head="$(commit_of HEAD)"
      if [[ "${GITHUB_REF:-}" =~ ^refs/pull/[0-9]+/merge$ ]] && [ -n "$head" ] \
        && [ "$head" = "${GITHUB_SHA:-}" ]; then
        base="$(commit_of 'HEAD^1')"
      else
        base="$(ck_git merge-base "$event_base" HEAD || true)"
      fi
      if [ -z "$base" ]; then
        base="$event_base"
        [ -n "$(commit_of "$base")" ] \
          || echo "::warning::The base of the change is not in this checkout, so every finding counts. $DEEPEN"
      elif [ "$base" = "$head" ]; then
        echo "::warning::The checkout holds nothing that its base does not have, so every finding counts. Check the ref of actions/checkout."
        base=""
      fi
    fi
    ;;
  *)
    [ -n "$(commit_of "$base")" ] \
      || echo "::warning::The input base names no commit of this checkout, so every finding counts. $DEEPEN"
    ;;
esac

# A hosted runner has no OS keyring, so the default vault key source is unavailable and the
# privacy-prepare stage (and with it every LLM review) would be skipped. Unless the workflow chose
# a key source, use a random passphrase for this job: the vault does not outlive the runner.
if [ -z "${CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE:-}" ]; then
  CK_RUN_VAULT_PASSPHRASE="$(py -c 'import secrets; print(secrets.token_hex(32))')"
  echo "::add-mask::$CK_RUN_VAULT_PASSPHRASE"
  export CK_RUN_VAULT_PASSPHRASE
  export CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE=passphrase
  export CODEKAVACH_PRIVACY__VAULT__PASSPHRASE=env:CK_RUN_VAULT_PASSPHRASE
fi

# The severity gate is applied below, after the results are written, so the scan itself ends with
# 0 or with an error.
args=(--json scan "$target" --privacy-level "$level" --fail-on none)
case "$provider" in
  none) args+=(--no-llm) ;;
  *) args+=(--provider "$provider") ;;
esac
[ -z "$base" ] || args+=(--diff-since "$base")
[ -z "${CK_MODEL:-}" ] || args+=(--model "$CK_MODEL")

# run_codekavach NAME FILE ARGS...: runs codekavach with its output in FILE. On failure prints the
# error of the JSON result, on one line, and ends the script.
run_codekavach() {
  local name="$1" into="$2" status=0
  shift 2
  codekavach "$@" > "$into" || status=$?
  [ "$status" -eq 0 ] && [ -s "$into" ] && return
  py - "$into" <<'ERRORS'
import json, sys

try:
    errors = json.load(open(sys.argv[1], encoding="utf-8")).get("errors", [])
except ValueError:
    errors = []  # no JSON result: the message is on stderr, which the log shows already
for error in errors:
    text = " ".join(str(error.get(name) or "") for name in ("code", "message", "hint"))
    print("codekavach: " + " ".join(text.split()))
ERRORS
  fail "CodeKavach: $name failed with exit code $status."
}

# The scan says it too, but in the JSON result, which is read after the code was sent.
case "$level:$provider" in
  L1:none | L1:mock | L1:replay | L1:ollama) ;; # nothing leaves the runner
  L1:*) echo "::warning::At L1 your code is sent with its own names, comments and text, and a business term is hidden only when it is listed or was recognised: expect every other business term to reach the provider." ;;
esac

run_codekavach "the scan" "$out/scan.json" "${args[@]}"
scan_id="$(py -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["data"]["scan_id"])' "$out/scan.json")"
run_codekavach "reading the findings" "$out/findings.json" --json findings "$target" --scan "$scan_id"
run_codekavach "writing the SARIF file" "$out/codekavach.sarif" findings "$target" --scan "$scan_id" --format sarif

py - "$out/findings.json" "$fail_on" "$out/scan.json" <<'PY'
import json, os, re, sys
from pathlib import Path


def cell(value):
    """Untrusted text as one literal table cell: no HTML, links, images, mentions or breaks."""
    value = re.sub(r"[\r\n]+", " ", str(value)).replace("\\", "\\\\").replace("|", "\\|")
    value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    value = re.sub(r"([\[\]!*_~])", r"\\\1", value.replace("`", "'"))
    return re.sub(r"@(?=\w)", "@​", value)


def code(value):
    """Untrusted text inside a one-backtick code span in a table cell."""
    return re.sub(r"[\r\n]+", " ", str(value)).replace("`", "'").replace("|", "\\|")


# UTF-8 throughout: a runner's locale encoding (cp1252 on Windows) cannot hold every title.
data = json.load(open(sys.argv[1], encoding="utf-8"))["data"]
order = ["info", "low", "medium", "high", "critical"]
live = [f for f in data["findings"] if f["status"] in ("open", "confirmed")]
# What the base has too is listed, not counted; a state that is not known counts.
counted = [f for f in live if f.get("change") != "existing"]
sev = [f["severity"] for f in counted]
top = max(sev, key=order.index) if sev else "none"
gate = sys.argv[2]
failed = bool(sev) and gate != "none" and order.index(top) >= order.index(gate)
envelope = json.load(open(sys.argv[3], encoding="utf-8"))
scan = envelope["data"]
# A stage that failed looked for nothing: the scan may be green only because it saw less.
degraded = [str(stage) for stage in scan["degraded_stages"]]
# What limits the result: code that was not read, a base that was not analysed, a skipped review.
limits = [
    " ".join(str(item.get("message") or "").split())
    for item in envelope.get("warnings") or []
    if item.get("code") != "stage_degraded"  # said by name above the findings
]
reports = [path for path in scan["report_files"] if Path(path).suffix == ".html"]
lines = {
    "scan-id": data["scan_id"],
    "findings-count": str(len(data["findings"])),
    "counted-findings": str(len(counted)),
    "highest-severity": top,
    "sarif-path": os.path.join(os.path.dirname(sys.argv[1]), "codekavach.sarif"),
    "report-path": reports[0] if reports else "",
    "complete": "false" if degraded else "true",
    "outcome": "failed" if failed else "incomplete" if degraded else "passed",
}
if any(mark in value for value in lines.values() for mark in "\r\n"):
    sys.exit("a result contains a line break")  # it could forge another output
with open(os.environ.get("GITHUB_OUTPUT", os.devnull), "a", encoding="utf-8") as handle:
    for key, value in lines.items():
        handle.write(f"{key}={value}\n")
change, settled = data.get("change"), data.get("suppressed_and_known") or {}


def table(findings):
    """The most severe fifty of ``findings`` with their location."""
    rows = ["| Severity | Finding | Location |", "|---|---|---|"]
    for f in sorted(findings, key=lambda f: -order.index(f["severity"]))[:50]:
        loc = f["locations"][0]
        where = code(f"{loc['path']}:{loc['start_line']}")
        rows.append(f"| {cell(f['severity'])} | {cell(f['title'])} | `{where}` |")
    more = [f"\n{len(findings) - 50} more are in the report."] if len(findings) > 50 else []
    return "\n".join(rows + more) + "\n\n"


def groups():
    """The open findings, in a change scan by what the change did."""
    # A suppression or the baseline settles a finding; the rest that is not open was closed.
    rest = [f for f in data["findings"] if f not in live and f["status"] != "suppressed"]
    closed = [("Closed by a reviewer (these do not count)", rest)] if rest else []
    if not change or change.get("files_only"):
        return [("Findings", live), *closed]
    titles = {
        "introduced": "Introduced by this change",
        "exposed": "Exposed by this change in code it did not touch",
        None: "Not compared with the base (these count)",
        "existing": "Existed before this change (these do not count)",
    }
    by_state = {state: [] for state in titles}
    for f in live:
        state = f.get("change")
        by_state[state if state in titles else None].append(f)
    return [*((titles[state], found) for state, found in by_state.items()), *closed]


def decisions():
    """The suppressed and known findings: who, why and until when, and what has no effect."""
    rows, problems = settled.get("rows") or [], settled.get("problems") or []
    if not (rows or problems or settled.get("summary")):
        return ""
    text = "### Suppressed and known findings\n\n"
    text += "".join(f"{cell(line)}\n\n" for line in settled.get("summary") or [])
    if rows:
        text += "| Severity | Finding | Decision | Why | Approved by | Until |\n"
        text += "|---|---|---|---|---|---|\n"
    for r in rows[:50]:
        why = r["why"] if len(r["why"]) <= 300 else r["why"][:300] + "..."
        if r["decision"].get("reason"):
            why += f" (no effect because: {r['decision']['reason']})"
        text += (
            f"| {cell(r['severity'])} | {cell(r['title'])} `{code(r['location'])}` "
            f"| {cell(r['label'])} | {cell(why)} | {cell(r['who'])} | {cell(r['until'])} |\n"
        )
    if len(rows) > 50:
        text += f"\n{len(rows) - 50} more are in the report.\n"
    return text + "\n" + "".join(f"- {cell(line)}\n" for line in problems[:50]) + "\n"


summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as handle:
        handle.write("## CodeKavach security review\n\n")
        handle.write(f"{len(data['findings'])} finding(s), {len(counted)} of them count; ")
        handle.write(f"highest severity of those: **{top}**.\n\n")
        if change:
            handle.write(f"{cell(change['summary'])}\n\n")
        if degraded:
            names = ", ".join(code(stage) for stage in degraded)
            handle.write(f"**The scan is incomplete.** Failed stages: `{names}`.\n\n")
        if limits:
            handle.write("### Limits of this scan\n\n")
            handle.write("".join(f"- {cell(line)}\n" for line in limits) + "\n")
        for title, found in groups():
            if found or change:
                handle.write(f"### {title}: {len(found)}\n\n" + (table(found) if found else ""))
        handle.write(decisions())
print(
    f"{len(data['findings'])} findings, {len(counted)} count, highest of those {top}, "
    f"gate {gate}: {lines['outcome']}"
)
for line in limits:
    print(f"codekavach: {line}")
if degraded:
    print(f"::error::The scan is incomplete: {', '.join(degraded)} failed.")
PY

if [ "$sync_issues" = "true" ]; then
  # The input is the operator's decision to write, so it switches the integration on for this run
  # and applies the sync. An organisation policy that forbids GitHub still wins.
  CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED="${CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED:-true}" \
    codekavach sync github "$target" --scan "$scan_id" --repo "${GITHUB_REPOSITORY:?}" \
    --issues --apply \
    || fail "The issue sync failed; the scan and its results stand."
fi
