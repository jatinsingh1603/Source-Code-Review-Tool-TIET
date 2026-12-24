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
base="${CK_BASE:-auto}"

case "$fail_on" in
  none | info | low | medium | high | critical) ;;
  *) fail "The input fail-on must be none, info, low, medium, high or critical." ;;
esac
case "$level" in
  L0 | L1 | L2 | L3 | L4) ;;
  *) fail "The input privacy-level must be L0, L1, L2, L3 or L4." ;;
esac
sync_issues="${CK_SYNC_ISSUES:-false}"
comment="${CK_COMMENT:-false}"
checks="${CK_CHECKS:-false}"
offline="${CK_OFFLINE:-false}"
upload="${CK_UPLOAD_SARIF:-false}"
for input in "sync-issues:$sync_issues" "comment:$comment" "checks:$checks" "offline:$offline" \
  "upload-sarif:$upload"; do
  case "${input#*:}" in
    true | false) ;;
    *) fail "The input ${input%%:*} must be true or false." ;;
  esac
done
[[ "${CK_MAX_ISSUES:-1}" =~ ^[1-9][0-9]{0,3}$ ]] || fail "The input max-issues must be a number from 1."
[[ "${CK_ENGINES:-native}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*([[:space:]]*,[[:space:]]*[A-Za-z0-9][A-Za-z0-9_.-]*)*$ ]] \
  || fail "The input engines must be engine names separated by commas."
[ -z "${CK_CONFIG:-}" ] || [ -f "$CK_CONFIG" ] || fail "The input config is not a file."
if [ -n "${CK_BOARD:-}${CK_MAX_ISSUES:-}" ] && [ "$sync_issues" = "false" ]; then
  fail "The inputs board and max-issues have an effect only with sync-issues: true."
fi
if [ "$offline" = "true" ] && [[ "$sync_issues$comment$checks$upload${CK_PUBLISH:-}" != falsefalsefalsefalse ]]; then
  fail "With offline: true nothing can be sent to GitHub: leave out sync-issues, comment, checks, upload-sarif and publish-report."
fi
[[ "$base" =~ ^[A-Za-z0-9][A-Za-z0-9._/~^-]*$ ]] || fail "The input base must be auto, none or a git ref."
[[ "$provider" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || fail "The input provider is not a provider id."
[ -d "$target" ] || fail "The input target is not a directory of the checkout."
case "$target" in -*) target="./$target" ;; esac

# For every command below, so that all of them read the same configuration.
[ -z "${CK_CONFIG:-}" ] || export CODEKAVACH_CONFIG="$CK_CONFIG"
[ -z "${CK_PROFILE:-}" ] || export CODEKAVACH_PROFILE="$CK_PROFILE"

out="${RUNNER_TEMP:-/tmp}/codekavach"
results="$out"
case "${CK_OUTPUT_DIR:-}" in
  "") ;;
  /* | [A-Za-z]:*) results="$CK_OUTPUT_DIR" ;;
  *) results="$PWD/$CK_OUTPUT_DIR" ;;
esac
mkdir -p "$out" "$results"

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

# gate_not_met STATUS FILE: whether a scan that ended with STATUS finished and only its gate failed.
gate_not_met() {
  py - "$@" <<'GATE'
import json, sys

try:
    data = json.load(open(sys.argv[2], encoding="utf-8")).get("data") or {}
except ValueError:
    data = {}
status = sys.argv[1]
threshold = data.get("threshold") or {}
unread = (threshold.get("unread") or {}).get("exceeded") is True
exceeded = status == "1" and (threshold.get("exceeded") is True or unread)
unmet = status == "3" and bool(data.get("failed_checks"))
sys.exit(0 if data.get("scan_id") and (exceeded or unmet) else 1)
GATE
}

# run_codekavach NAME FILE ARGS...: runs codekavach with its output in FILE. On failure prints the
# error of the JSON result, on one line, and ends the script.
# The scan itself also ends with 1 or 3 when its gate is not met; then the result is whole, and the
# gate is applied below from it.
run_codekavach() {
  local name="$1" into="$2" status=0
  shift 2
  codekavach "$@" > "$into" || status=$?
  [ "$status" -eq 0 ] && [ -s "$into" ] && return
  [ "$name" = "the scan" ] && gate_not_met "$status" "$into" && return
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

# github NAME FILE ARGS...: a command that writes to GitHub. The input is the operator's decision to
# write, so it switches the integration on for this run. An organisation policy that forbids GitHub
# still wins. What it did not do is said as a warning.
github() {
  local file="$2"
  CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED="${CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED:-true}" \
    run_codekavach "$1" "$file" --json sync "${@:3}" --repo "${GITHUB_REPOSITORY:?}" --apply
  py - "$file" "$1" <<'SAID'
import json, sys

data = json.load(open(sys.argv[1], encoding="utf-8"))["data"]
status = str(data.get("status"))
print(f"codekavach: {sys.argv[2]}: {status}")
if status != "complete":
    for note in data.get("notes") or [status]:
        print("::warning::" + " ".join(str(note).replace("%", "%25").split()))
SAID
}

# A workflow_run job publishes what the run of the pull request wrote. The file may come from a
# stranger, so the commit it must be about is the one GitHub names, and nothing else is run on it.
if [ -n "${CK_PUBLISH:-}" ]; then
  [ "${GITHUB_EVENT_NAME:-}" = "workflow_run" ] || fail "The input publish-report is for a workflow that runs on workflow_run."
  [[ "${CK_HEAD:-}" =~ ^[0-9a-f]{40}$ ]] || fail "The event names no usable commit."
  want=--no-checks
  [ "$checks" = "false" ] || want=--checks
  github "publishing the report" "$out/published.json" pull-request --from "$CK_PUBLISH" --commit "$CK_HEAD" "$want"
  echo "outcome=passed" >> "${GITHUB_OUTPUT:-/dev/null}"
  exit 0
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

# The scan ends with 1 when its gate fails. Its result is complete in that case and is read like any
# other; the outcome of the job is decided below, after the results are written. The scan records the
# threshold, so that the check run and the comment on the pull request state the same gate.
args=(--json)
[ "$offline" = "false" ] || args+=(--offline)
args+=(scan "$target" --privacy-level "$level" --fail-on "$fail_on")
case "$provider" in
  none) args+=(--no-llm) ;;
  *) args+=(--provider "$provider") ;;
esac
[ -z "$base" ] || args+=(--diff-since "$base")
[ -z "${CK_MODEL:-}" ] || args+=(--model "$CK_MODEL")
[ -z "${CK_OUTPUT_DIR:-}" ] || args+=(--output-dir "$results")
if [ -n "${CK_ENGINES:-}" ]; then
  IFS=, read -r -a engines <<< "${CK_ENGINES//[[:space:]]/}"
  for engine in "${engines[@]}"; do args+=(--engine "$engine"); done
fi

# The scan says it too, but in the JSON result, which is read after the code was sent.
case "$level:$provider" in
  L1:none | L1:mock | L1:replay | L1:ollama) ;; # nothing leaves the runner
  L1:*) echo "::warning::At L1 your code is sent with its own names, comments and text, and a business term is hidden only when it is listed or was recognised: expect every other business term to reach the provider." ;;
esac

run_codekavach "the scan" "$out/scan.json" "${args[@]}"
scan_id="$(py -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["data"]["scan_id"])' "$out/scan.json")"
run_codekavach "reading the findings" "$out/findings.json" --json findings "$target" --scan "$scan_id"
run_codekavach "writing the SARIF file" "$results/codekavach.sarif" findings "$target" --scan "$scan_id" --format sarif

# In a pull request also the report that a workflow_run job can publish (input publish-report).
pull_report=""
if [[ "${CK_PULL:-}" =~ ^[0-9]+$ ]] && [[ "${CK_HEAD:-}" =~ ^[0-9a-f]{40}$ ]]; then
  pull_report="$results/pull-request.json"
  run_codekavach "writing the report for the pull request" "$out/exported.json" \
    --json sync pull-request "$target" --scan "$scan_id" --repo "${GITHUB_REPOSITORY:?}" \
    --pull "$CK_PULL" --commit "$CK_HEAD" --export "$pull_report"
fi

py - "$out/findings.json" "$fail_on" "$out/scan.json" "$results/codekavach.sarif" "$pull_report" <<'PY'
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


def fails(finding):
    """Whether it fails the gate: by a gate rule or a team decision, else by its severity."""
    ruled = finding.get("gate")
    if ruled:
        return ruled["mode"] == "block"
    return gate != "none" and order.index(finding["severity"]) >= order.index(gate)


envelope = json.load(open(sys.argv[3], encoding="utf-8"))
scan = envelope["data"]
# What [gate] asks of the egress ledger of this scan and what it does not meet.
unmet = [" ".join(str(item["message"]).split()) for item in scan.get("failed_checks") or []]
failed = bool(unmet) or any(fails(f) for f in counted)
# A stage that failed looked for nothing: the scan may be green only because it saw less.
degraded = [str(stage) for stage in scan["degraded_stages"]]
# A change can hide a file from the scan: a NUL character, padding over the size limit. Unless the
# base (or the operator) set scan.fail_on_unread, such a file fails the job; fail-on none does not.
unread = scan["threshold"]["unread"]
hidden = unread["files"] if unread["fail"] or (unread["fail"] is None and gate != "none") else 0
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
    "sarif-path": sys.argv[4],
    "pull-request-report": sys.argv[5],
    "report-path": reports[0] if reports else "",
    "complete": "false" if degraded else "true",
    "unread-files": str(unread["files"]),
    "outcome": "failed" if failed or hidden else "incomplete" if degraded else "passed",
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


def ruled():
    """How many findings a gate rule or a team decision is about, and what they do."""
    modes = [f["gate"]["mode"] for f in counted if f.get("gate")]
    if not modes:
        return ""
    lowered = sum(bool(f["gate"].get("before")) for f in counted if f.get("gate"))
    said = f"{modes.count('block')} fail the gate, {modes.count('comment')} are commented on and "
    said += f"{modes.count('monitor')} are monitored only"
    more = f" {lowered} are one step milder because of a team decision." if lowered else ""
    return f"By gate rules and team decisions: {said}.{more}\n\n"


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
        if hidden:
            handle.write(
                f"**The job fails because of {hidden} source file(s) of this change that could "
                "not be read or parsed.** Nothing was looked for in them. Make them readable, or "
                "review them and set `scan.fail_on_unread = false` in the `codekavach.toml` of "
                "the base branch.\n\n"
            )
        for line in unmet:
            handle.write(f"**The gate is not met:** {cell(line)}.\n\n")
        if limits:
            handle.write("### Limits of this scan\n\n")
            handle.write("".join(f"- {cell(line)}\n" for line in limits) + "\n")
        handle.write(ruled())
        for title, found in groups():
            if found or change:
                handle.write(f"### {title}: {len(found)}\n\n" + (table(found) if found else ""))
        handle.write(decisions())
print(
    f"{len(data['findings'])} findings, {len(counted)} count, highest of those {top}, "
    f"gate {gate}: {lines['outcome']}"
)
for line in unmet:
    print(f"::error::The gate is not met: {line.replace('%', '%25')}.")
for line in limits:
    print(f"codekavach: {line}")
if hidden:
    print(f"::error::{hidden} source file(s) of this change could not be read or parsed.")
if degraded:
    print(f"::error::The scan is incomplete: {', '.join(degraded)} failed.")
PY

# The token of a pull request from a fork can write nothing, whatever the workflow asks for.
if [ -n "$pull_report" ] && [ "$comment$checks" != falsefalse ] \
  && [ "${CK_HEAD_REPO:-}" != "$GITHUB_REPOSITORY" ]; then
  echo "::notice::This pull request comes from a fork, so nothing is written to it here. A workflow_run job can publish the output pull-request-report (see action/examples/codekavach-publish.yml)."
  comment=false checks=false
fi
if [ "$comment" = "true" ] && [ -n "$pull_report" ]; then
  want=--no-checks
  [ "$checks" = "false" ] || want=--checks
  github "commenting on the pull request" "$out/commented.json" pull-request "$target" \
    --scan "$scan_id" --pull "$CK_PULL" --commit "$CK_HEAD" "$want"
elif [ "$checks" = "true" ]; then
  # In a pull request GitHub shows checks on its newest commit, not on the merge that was scanned.
  on=()
  [ -z "$pull_report" ] || on=(--commit "$CK_HEAD")
  github "creating the check run" "$out/checked.json" github "$target" --scan "$scan_id" \
    --checks --no-issues --no-sarif ${on[@]+"${on[@]}"}
fi

if [ "$sync_issues" = "true" ]; then
  issues=(--issues --no-checks --no-sarif)
  [ -z "${CK_BOARD:-}" ] || issues+=(--project "$CK_BOARD")
  [ -z "${CK_MAX_ISSUES:-}" ] || issues+=(--max-issues "$CK_MAX_ISSUES")
  github "the issue sync" "$out/issues.json" github "$target" --scan "$scan_id" "${issues[@]}"
fi
