"""SARIF 2.1.0 for GitHub code scanning, and its upload.

Owning epic: E34.

The document holds metadata and a masked message only. It respects the documented code scanning
caps (25,000 results per run; 10 MB gzipped) by keeping the most severe results first.
"""

import base64
import gzip
import json
from collections.abc import Sequence
from typing import Any, Final

from codekavach.core.models.paths import path_uri
from codekavach.integrations.github.findings import FindingView
from codekavach.integrations.github.transport import GitHubClient, GitHubError

MAX_RESULTS: Final = 25_000
_LEVEL: Final = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SCORE: Final = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def build_sarif(
    findings: Sequence[FindingView], *, version: str = "0", category: str | None = None
) -> dict[str, Any]:
    """A SARIF 2.1.0 log with one run for ``findings`` (open ones only).

    A monitored finding is left out: code scanning would show it at the pull request.

    Code scanning treats an upload as the whole result of its ``category`` and closes the alerts
    the upload does not repeat, so each scanned directory needs a category of its own.
    """
    active = sorted((f for f in findings if f.announced), key=lambda f: -f.rank)[:MAX_RESULTS]
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in active:
        rule_id = finding.rule_id or (finding.cwe[0] if finding.cwe else "codekavach.finding")
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation or finding.title},
                "properties": {
                    "tags": ["security", *finding.cwe, *finding.owasp],
                    "security-severity": _SCORE.get(finding.severity, "1.0"),
                },
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVEL.get(finding.severity, "note"),
                "message": {"text": finding.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": path_uri(finding.path or "unknown")},
                            "region": {
                                "startLine": finding.start_line,
                                "endLine": max(finding.start_line, finding.end_line),
                            },
                        }
                    }
                ],
                "partialFingerprints": {"codekavach/v1": finding.fingerprint},
                "properties": {"severity": finding.severity, "confidence": finding.confidence},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeKavach",
                        "version": version,
                        "informationUri": "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                **({"automationDetails": {"id": f"{category}/"}} if category else {}),
            }
        ],
    }


# GitHub code scanning limits: results kept per run, and the gzipped upload size.
MAX_RESULTS_PER_RUN: Final = 25_000
MAX_GZIP_BYTES: Final = 10 * 1024 * 1024


def cap_results(sarif: dict[str, Any], limit: int = MAX_RESULTS_PER_RUN) -> dict[str, Any]:
    """``sarif`` with each run cut to ``limit`` results (most severe first) and a note saying so.

    Results are assumed ordered by the builder (most severe first); the note goes into the run's
    ``invocations`` as a tool execution notification, which code scanning shows.
    """
    runs = []
    for run in sarif.get("runs", []):
        results = run.get("results", [])
        if len(results) <= limit:
            runs.append(run)
            continue
        note = {
            "level": "warning",
            "message": {
                "text": f"{len(results) - limit} of {len(results)} results were left out: "
                f"code scanning keeps at most {limit} per run; the full list is in the report."
            },
        }
        invocation = {"executionSuccessful": True, "toolExecutionNotifications": [note]}
        runs.append({**run, "results": results[:limit], "invocations": [invocation]})
    return {**sarif, "runs": runs}


def upload_sarif(
    client: GitHubClient, repo: str, sarif: dict[str, Any], *, commit_sha: str, ref: str
) -> dict[str, Any]:
    """Upload ``sarif`` to code scanning and return GitHub's answer (id, url).

    Raises:
        GitHubError: ``gh_validation_failed`` when the gzipped log is over 10 MB (checked before
            any request), ``gh_feature_unavailable`` when code scanning is not enabled (403).
    """
    packed = gzip.compress(json.dumps(cap_results(sarif)).encode(), mtime=0)
    if len(packed) > MAX_GZIP_BYTES:
        raise GitHubError(
            f"the SARIF log is {len(packed)} bytes gzipped; code scanning accepts at most "
            f"{MAX_GZIP_BYTES}",
            code="gh_validation_failed",
        )
    payload = base64.b64encode(packed).decode()
    body = {"commit_sha": commit_sha, "ref": ref, "sarif": payload, "tool_name": "CodeKavach"}
    try:
        response = client.request("POST", f"/repos/{repo}/code-scanning/sarifs", json=body)
    except GitHubError as error:
        if error.status == 403:
            raise GitHubError(
                "code scanning is not available for this repository",
                status=403,
                code="gh_feature_unavailable",
            ) from None
        raise
    answer: dict[str, Any] = response.json()
    return answer
