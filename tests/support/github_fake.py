"""An in-memory GitHub for the issue and board sync tests (httpx MockTransport; no network).

It answers the requests the E34 sync makes: the repository read, issues and their comments,
labels, sub-issues, draft security advisories, the issue search, and the Projects v2 GraphQL
operations, check runs and SARIF uploads, and the conversation on one pull request
(``FakePullRequest``). Every request is logged as ``(method, path)``; GraphQL
calls log their operation (``graphql:addProjectV2ItemById`` and so on). ``fail_after`` makes the
next writes answer with a persistent rate limit, which is how an interrupted run is simulated.
"""

import base64
import gzip
import json
import re
from typing import Any

import httpx

from codekavach.integrations.github.transport import GitHubClient

_OPERATION = re.compile(
    r"(addProjectV2ItemById|updateProjectV2ItemFieldValue|createProjectV2Field)"
)


class FakePullRequest:
    """Pull request ``number`` as GitHub keeps it: files, review threads and its own comments.

    ``patches`` maps a changed file to its patch. A comment on a line that no patch shows gets 422,
    as does one on a path in ``refuses``, and a review with one such comment is refused whole.
    """

    def __init__(self, head: str, patches: dict[str, str], *, number: int = 7) -> None:
        self.number = number
        self.head = head
        self.patches = patches
        self.refuses: set[str] = set()
        self.can_resolve = True
        self.state = "open"
        self.base = "b" * 40
        self.fork = False
        self.threads: list[dict[str, Any]] = []
        self.comments: list[dict[str, Any]] = []
        self._next = 100

    def post(self, body: str, *, path: str = "", mine: bool = True) -> dict[str, Any]:
        """Add a thread on ``path``, or a comment on the pull request itself."""
        self._next += 1
        comment = {"fullDatabaseId": str(self._next), "body": body, "viewerDidAuthor": mine}
        if path:
            self.threads.append(
                {"id": f"T_{self._next}", "path": path, "isResolved": False, "said": [comment]}
            )
        else:
            self.comments.append(comment)
        return comment

    def _takes(self, comment: dict[str, Any]) -> bool:
        from codekavach.integrations.github.pull_request import new_side  # noqa: PLC0415

        shown = new_side(self.patches.get(comment["path"], ""))
        start = comment.get("start_line", comment["line"])
        return comment["path"] not in self.refuses and {start, comment["line"]} <= set(shown)

    def _add(self, comment: dict[str, Any]) -> None:
        self.post(comment["body"], path=comment["path"])
        self.threads[-1] |= {"line": comment["line"], "start": comment.get("start_line")}

    def rest(  # noqa: PLR0911 - one answer per call
        self, method: str, path: str, body: dict[str, Any]
    ) -> httpx.Response | None:
        """The answer to a REST call about this pull request, else ``None``."""
        base = f"/repos/o/r/pulls/{self.number}"
        if (method, path) == ("GET", base):
            home = {"full_name": "o/r"}
            head = {"sha": self.head, "repo": {"full_name": "other/r"} if self.fork else home}
            data = {"number": self.number, "state": self.state, "head": head,
                    "base": {"sha": self.base, "repo": home}}  # fmt: skip
            return httpx.Response(200, json=data)
        if (method, path) == ("GET", f"/repos/o/r/compare/{self.base}...{self.head}"):
            return httpx.Response(200, json={"merge_base_commit": {"sha": self.base}})
        if (method, path) == ("GET", f"{base}/files"):
            files = [{"filename": name, "patch": patch} for name, patch in self.patches.items()]
            return httpx.Response(200, json=files)
        if (method, path) == ("POST", f"{base}/reviews"):
            assert body["event"] == "COMMENT" and body["commit_id"] == self.head
            if not all(self._takes(comment) for comment in body["comments"]):
                return httpx.Response(422, json={"message": "Unprocessable Entity"})
            for comment in body["comments"]:
                self._add(comment)
            return httpx.Response(200, json={"id": 1})
        if (method, path) == ("POST", f"{base}/comments"):
            if not self._takes(body):
                return httpx.Response(422, json={"message": "Validation Failed"})
            self._add(body)
            return httpx.Response(201, json={"id": self._next})
        if (method, path) == ("POST", f"/repos/o/r/issues/{self.number}/comments"):
            self.post(body["body"])
            return httpx.Response(201, json={"id": self._next})
        return self._existing(method, path, body)

    def _existing(self, method: str, path: str, body: dict[str, Any]) -> httpx.Response | None:
        reply = re.fullmatch(rf"/repos/o/r/pulls/{self.number}/comments/(\d+)/replies", path)
        if method == "POST" and reply:
            for thread in self.threads:
                if thread["said"][0]["fullDatabaseId"] == reply[1]:
                    thread["said"].append({**thread["said"][0], **body, "viewerDidAuthor": True})
                    return httpx.Response(201, json={})
        edit = re.fullmatch(r"/repos/o/r/(?:pulls|issues)/comments/(\d+)", path)
        if method == "PATCH" and edit:
            for comment in [*self.comments, *(t["said"][0] for t in self.threads)]:
                if comment["fullDatabaseId"] == edit[1]:
                    assert comment["viewerDidAuthor"], "a comment of someone else was changed"
                    comment["body"] = body["body"]
                    return httpx.Response(200, json={})
        return None

    def graphql(self, body: dict[str, Any]) -> tuple[str, httpx.Response] | None:
        """The operation and its answer when the query is about review threads or comments."""
        query, variables = body["query"], body.get("variables") or {}
        for operation, resolved in (
            ("unresolveReviewThread", False),
            ("resolveReviewThread", True),
        ):
            if f"{operation}(" in query:
                if not self.can_resolve:
                    error = {"type": "FORBIDDEN", "message": "Resource not accessible"}
                    return operation, httpx.Response(200, json={"errors": [error]})
                for thread in self.threads:
                    if thread["id"] == variables["thread"]:
                        thread["isResolved"] = resolved
                return operation, httpx.Response(200, json={"data": {operation: {}}})
        if "pullRequest(" not in query:
            return None
        # One node per page, so that every read is a paged one.
        at = int(variables["after"] or 0)
        if "reviewThreads(" in query:
            name, nodes = "reviewThreads", [
                {
                    **{key: thread[key] for key in ("id", "path", "isResolved")},
                    "first": {"nodes": thread["said"][:1]},
                    "last": {"nodes": thread["said"][-20:]},
                }
                for thread in self.threads
            ]  # fmt: skip
        else:
            name, nodes = "comments", self.comments
        info = {"hasNextPage": at + 1 < len(nodes), "endCursor": str(at + 1)}
        page = {name: {"pageInfo": info, "nodes": nodes[at : at + 1]}}
        data = {"data": {"repository": {"pullRequest": page}}}
        return name, httpx.Response(200, json=data)


class FakeGitHub:
    """One repository, one Projects v2 board and at most one pull request."""

    def __init__(
        self,
        *,
        visibility: str = "private",
        sub_issues: bool = True,
        advisories: bool = True,
        board_fields: list[dict[str, Any]] | None = None,
        can_create_fields: bool = True,
    ) -> None:
        self.visibility = visibility
        self.sub_issues_enabled = sub_issues
        self.advisories_enabled = advisories
        self.can_create_fields = can_create_fields
        self.issues: list[dict[str, Any]] = []
        self.comments: dict[int, list[str]] = {}
        self.labels: dict[str, str] = {}
        self.sub_issues: dict[int, list[int]] = {}
        self.advisories: list[dict[str, Any]] = []
        self.board_items: dict[str, dict[str, Any]] = {}
        self.board_fields: list[dict[str, Any]] = board_fields if board_fields is not None else []
        self.check_runs: list[dict[str, Any]] = []
        self.sarif_uploads: list[dict[str, Any]] = []
        self.pull: FakePullRequest | None = None
        # What a GitHub App asks for.
        self.branch_head: str | None = None  # the commit of main
        self.config_file: str | None = None  # .github/codekavach.yml
        self.tokens: list[dict[str, Any]] = []  # the scope of every installation token
        self.checks_down = 0  # so many check runs get a server error
        self.log: list[tuple[str, str]] = []
        self.writes_left: int | None = None

    # -- helpers ----------------------------------------------------------------------------
    def client(self, **kwargs: Any) -> GitHubClient:
        """A client wired to this fake."""
        return GitHubClient(
            "tok",
            transport=httpx.MockTransport(self),
            sleep=lambda _: None,
            max_retries=0,
            **kwargs,
        )

    def fail_after(self, writes: int) -> None:
        """Answer every write after ``writes`` more with a rate limit."""
        self.writes_left = writes

    def writes(self) -> list[tuple[str, str]]:
        """The logged writes (anything but GET)."""
        return [entry for entry in self.log if entry[0] != "GET"]

    def markers(self) -> set[str]:
        """The fingerprint markers of every issue."""
        from codekavach.integrations.github.render import parse_marker  # noqa: PLC0415

        return {m for i in self.issues if (m := parse_marker(i.get("body") or ""))}

    # -- transport --------------------------------------------------------------------------
    def __call__(self, request: httpx.Request) -> httpx.Response:  # noqa: PLR0911, PLR0912, PLR0915
        path = request.url.path
        body = json.loads(request.content) if request.content else {}
        if request.method != "GET" and path != "/graphql" and self.writes_left is not None:
            if self.writes_left <= 0:
                self.log.append(("LIMITED", path))
                return httpx.Response(
                    429, json={"message": "rate limited"}, headers={"retry-after": "1"}
                )
            self.writes_left -= 1
        if path == "/graphql":
            if self.pull is not None and (answer := self.pull.graphql(body)) is not None:
                operation, response = answer
                if operation in ("resolveReviewThread", "unresolveReviewThread"):
                    self.log.append(("POST", f"graphql:{operation}"))
                return response
            return self._graphql(body)
        self.log.append((request.method, path))
        headers = {"x-ratelimit-remaining": "4999", "x-ratelimit-reset": "1700000000"}
        if request.method == "GET" and path == "/repos/o/r":
            private = self.visibility != "public"
            return httpx.Response(
                200,
                json={"private": private, "visibility": self.visibility, "full_name": "o/r",
                      "default_branch": "main"},
                headers=headers,
            )  # fmt: skip
        if (for_app := self._app(request.method, path, body)) is not None:
            return for_app
        if self.pull is not None and (reply := self.pull.rest(request.method, path, body)):
            return reply
        if request.method == "GET" and path == "/repos/o/r/issues":
            label = request.url.params.get("labels")
            page = int(request.url.params.get("page", "1"))
            items = [i for i in self.issues if not label or label in i["labels"]]
            return httpx.Response(200, json=items if page == 1 else [], headers=headers)
        if request.method == "GET" and path.startswith("/repos/o/r/issues/"):
            number = int(path.rsplit("/", 1)[1])
            if 0 < number <= len(self.issues):
                return httpx.Response(200, json=self.issues[number - 1])
            return httpx.Response(404, json={"message": "Not Found"})
        if request.method == "GET" and path == "/search/issues":
            return httpx.Response(200, json={"items": list(self.issues)})
        if request.method == "POST" and path == "/repos/o/r/labels":
            if body["name"] in self.labels:
                return httpx.Response(422, json={"message": "already_exists"})
            self.labels[body["name"]] = body["color"]
            return httpx.Response(201, json=body)
        if request.method == "POST" and path == "/repos/o/r/issues":
            number = len(self.issues) + 1
            issue = {
                "number": number,
                "id": 1000 + number,
                "node_id": f"I_{number}",
                "state": "open",
                "html_url": f"https://github.example/o/r/issues/{number}",
                "title": body["title"],
                "body": body["body"],
                "labels": list(body.get("labels", [])),
            }
            self.issues.append(issue)
            return httpx.Response(201, json=issue)
        if request.method == "PATCH" and path.startswith("/repos/o/r/issues/"):
            issue = self.issues[int(path.rsplit("/", 1)[1]) - 1]
            issue.update({k: v for k, v in body.items() if k != "state_reason"})
            return httpx.Response(200, json=issue)
        match = re.fullmatch(r"/repos/o/r/issues/(\d+)/comments", path)
        if request.method == "POST" and match:
            self.comments.setdefault(int(match[1]), []).append(body["body"])
            return httpx.Response(201, json={})
        match = re.fullmatch(r"/repos/o/r/issues/(\d+)/sub_issues", path)
        if request.method == "POST" and match:
            if not self.sub_issues_enabled:
                return httpx.Response(404, json={"message": "Not Found"})
            self.sub_issues.setdefault(int(match[1]), []).append(body["sub_issue_id"])
            return httpx.Response(201, json={})
        if request.method == "POST" and path == "/repos/o/r/check-runs":
            self.check_runs.append(body)
            return httpx.Response(201, json={"id": len(self.check_runs)})
        if request.method == "POST" and path == "/repos/o/r/code-scanning/sarifs":
            log = json.loads(gzip.decompress(base64.b64decode(body["sarif"])))
            self.sarif_uploads.append({**body, "sarif": log})
            return httpx.Response(202, json={"id": f"sarif-{len(self.sarif_uploads)}"})
        if path.startswith("/repos/o/r/security-advisories"):
            if not self.advisories_enabled:
                return httpx.Response(403, json={"message": "Resource not accessible"})
            if request.method == "GET":
                return httpx.Response(200, json=self.advisories)
            if request.method == "POST":
                advisory = {"ghsa_id": f"GHSA-{len(self.advisories) + 1}", **body}
                self.advisories.append(advisory)
                return httpx.Response(201, json=advisory)
            ghsa = path.rsplit("/", 1)[1]
            for advisory in self.advisories:
                if advisory["ghsa_id"] == ghsa:
                    advisory.update(body)
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"message": "Not Found"})

    def _app(self, method: str, path: str, body: dict[str, Any]) -> httpx.Response | None:
        """The answers only a GitHub App asks for."""
        if method == "POST" and path == "/app/installations/9/access_tokens":
            self.tokens.append(body)
            token = {"token": f"ghs_{len(self.tokens)}", "expires_at": "2099-01-01T00:00:00Z"}
            return httpx.Response(201, json=token)
        if method == "GET" and path == "/installation/repositories":
            repositories = [{"full_name": "o/r"}, {"full_name": "o/old", "archived": True}]
            return httpx.Response(200, json={"total_count": 2, "repositories": repositories})
        if method == "GET" and path == "/repos/o/r/commits/heads/main" and self.branch_head:
            return httpx.Response(200, json={"sha": self.branch_head})
        if method == "GET" and path.endswith("/.github/codekavach.yml") and self.config_file:
            return httpx.Response(200, content=self.config_file.encode())
        if method == "POST" and path == "/repos/o/r/check-runs" and self.checks_down:
            self.checks_down -= 1
            return httpx.Response(502, json={"message": "Bad Gateway"})
        return None

    def _graphql(self, body: dict[str, Any]) -> httpx.Response:
        query, variables = body["query"], body.get("variables") or {}
        found = _OPERATION.search(query)
        operation = found.group(1) if found else "projectV2"
        self.log.append(("POST", f"graphql:{operation}"))
        if operation == "projectV2":
            kind = "organization" if "organization(" in query else "user"
            if kind == "user":
                return httpx.Response(200, json={"data": {"user": None}})
            project = {"id": "P_1", "fields": {"nodes": self.board_fields}}
            return httpx.Response(200, json={"data": {kind: {"projectV2": project}}})
        if operation == "createProjectV2Field":
            if not self.can_create_fields:
                return httpx.Response(200, json={"errors": [{"message": "forbidden"}]})
            name = variables["name"]
            node: dict[str, Any] = {"id": f"F_{name}", "name": name}
            if "ITERATION" in query:
                node["configuration"] = {"iterations": []}
            else:
                node["options"] = [
                    {"id": f"O_{name}_{o['name']}", "name": o["name"]} for o in variables["options"]
                ]
            self.board_fields.append(node)
            return httpx.Response(
                200, json={"data": {"createProjectV2Field": {"projectV2Field": node}}}
            )
        if operation == "addProjectV2ItemById":
            content = variables["content"]
            item = self.board_items.setdefault(content, {"id": f"PVTI_{content}", "values": {}})
            return httpx.Response(
                200, json={"data": {"addProjectV2ItemById": {"item": {"id": item["id"]}}}}
            )
        # updateProjectV2ItemFieldValue
        for item in self.board_items.values():
            if item["id"] == variables["item"]:
                item["values"][variables["field"]] = variables.get("option") or variables.get(
                    "iteration"
                )
        return httpx.Response(200, json={"data": {"updateProjectV2ItemFieldValue": {}}})


def finding(n: int, severity: str = "high", **extra: Any) -> dict[str, Any]:
    """A stored-finding dictionary with a stable fingerprint."""
    return {
        "id": f"find_{n}",
        "fingerprint": f"ckfp1:{n:032x}",
        "title": f"SQL query built from a request parameter ({n})",
        "severity": severity,
        "confidence": "high",
        "cwe": [89],
        "owasp": [{"id": "A03:2021"}],
        "status": "open",
        "rule_id": "py.sql-injection",
        "locations": [{"path": f"services/api/m{n}.py", "start_line": 88, "end_line": 96}],
        "evidence": {"snippet": "query = \"SELECT * FROM accounts WHERE id = '%s'\" % account_id"},
        "remediation": "Use a parameterised query.",
        **extra,
    }
