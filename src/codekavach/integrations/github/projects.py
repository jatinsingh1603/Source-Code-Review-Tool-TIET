"""Projects v2 synchronisation: board items with Status, Severity, CWE and Sprint.

Owning epic: E34.

GraphQL first, because it is the surface that can set field values. The flow resolves the
project by owner and number (organisation, then user), reads its fields once per run, creates a
missing ``Status``, ``Severity`` or ``CWE`` single-select field or ``Sprint`` iteration field when
the token allows it (otherwise the field is a skipped reason, never a failed run), adds each issue
(``addProjectV2ItemById`` is idempotent and returns the existing item), sets Status to ``Todo``
for an open finding and ``Done`` for a fixed one, sets Severity and CWE, and puts a new item into
the iteration whose date range contains today, which is what "each agile cycle" means in practice.

When the GraphQL endpoint cannot be reached with the token, items are still added through the
Projects REST items surface (``/orgs/{org}/projectsV2/{number}/items``), without field values,
after one logged downgrade line.
"""

import datetime as dt
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from codekavach.core.log import get_logger
from codekavach.integrations.github.transport import GitHubClient, GitHubError

_LOG = get_logger(__name__)

STATUS_OPTIONS: Final = ("Todo", "In Progress", "Done")
SEVERITY_OPTIONS: Final = ("Critical", "High", "Medium", "Low", "Info")
REQUIRED_SELECTS: Final = {"status": STATUS_OPTIONS, "severity": SEVERITY_OPTIONS, "cwe": ()}
_FIELD_NAMES: Final = {"status": "Status", "severity": "Severity", "cwe": "CWE", "sprint": "Sprint"}

_PROJECT_QUERY: Final = """
query($owner: String!, $number: Int!) {
  %s(login: $owner) {
    projectV2(number: $number) {
      id
      fields(first: 50) {
        nodes {
          ... on ProjectV2Field { id name dataType }
          ... on ProjectV2SingleSelectField { id name dataType options { id name } }
          ... on ProjectV2IterationField {
            id name dataType configuration { iterations { id startDate duration } }
          }
        }
      }
    }
  }
}"""
_ADD: Final = """
mutation($project: ID!, $content: ID!) {
  addProjectV2ItemById(input: {projectId: $project, contentId: $content}) { item { id } }
}"""
_SET_OPTION: Final = """
mutation($project: ID!, $item: ID!, $field: ID!, $option: String!) {
  updateProjectV2ItemFieldValue(input: {projectId: $project, itemId: $item, fieldId: $field,
    value: {singleSelectOptionId: $option}}) { projectV2Item { id } }
}"""
_SET_ITERATION: Final = """
mutation($project: ID!, $item: ID!, $field: ID!, $iteration: String!) {
  updateProjectV2ItemFieldValue(input: {projectId: $project, itemId: $item, fieldId: $field,
    value: {iterationId: $iteration}}) { projectV2Item { id } }
}"""
_CREATE_SELECT: Final = """
mutation($project: ID!, $name: String!, $options: [ProjectV2SingleSelectFieldOptionInput!]!) {
  createProjectV2Field(input: {projectId: $project, dataType: SINGLE_SELECT, name: $name,
    singleSelectOptions: $options}) {
    projectV2Field { ... on ProjectV2SingleSelectField { id name dataType options { id name } } }
  }
}"""
_CREATE_ITERATION: Final = """
mutation($project: ID!, $name: String!) {
  createProjectV2Field(input: {projectId: $project, dataType: ITERATION, name: $name}) {
    projectV2Field {
      ... on ProjectV2IterationField {
        id name dataType configuration { iterations { id startDate duration } }
      }
    }
  }
}"""


@dataclass
class Board:
    """One project's id and fields, cached for the run."""

    id: str
    owner: str
    number: int
    fields: dict[str, dict[str, Any]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)

    def option(self, name: str, value: str) -> tuple[str, str] | None:
        """``(field id, option id)`` of ``value`` in the single-select ``name`` (case-blind)."""
        node = self.fields.get(name)
        if not node:
            return None
        for option in node.get("options") or ():
            if str(option["name"]).lower() == value.lower():
                return str(node["id"]), str(option["id"])
        return None


def _fields(nodes: Sequence[Mapping[str, Any] | None]) -> dict[str, dict[str, Any]]:
    return {str(n["name"]).lower(): dict(n) for n in nodes if n and n.get("name")}


def load_board(client: GitHubClient, owner: str, number: int) -> Board:
    """The board and its fields; tries an organisation, then a user.

    Raises:
        GitHubError: the project is not found or not readable.
    """
    for kind in ("organization", "user"):
        try:
            data = client.graphql(_PROJECT_QUERY % kind, {"owner": owner, "number": number})
        except GitHubError:
            continue
        project = (data.get(kind) or {}).get("projectV2")
        if project:
            return Board(
                id=str(project["id"]),
                owner=owner,
                number=number,
                fields=_fields(project["fields"]["nodes"]),
            )
    raise GitHubError(f"project {number} of {owner} was not found or is not readable")


def ensure_fields(client: GitHubClient, board: Board, cwes: Sequence[str] = ()) -> None:
    """Create the missing fields; record ``board_field_missing`` where the token cannot."""
    for key, options in REQUIRED_SELECTS.items():
        if key in board.fields:
            continue
        wanted = options or tuple(dict.fromkeys(c.upper() for c in cwes)) or ("CWE-unknown",)
        try:
            data = client.graphql(
                _CREATE_SELECT,
                {
                    "project": board.id,
                    "name": _FIELD_NAMES[key],
                    "options": [{"name": o, "color": "GRAY", "description": ""} for o in wanted],
                },
            )
            board.fields[key] = dict(data["createProjectV2Field"]["projectV2Field"])
        except (GitHubError, KeyError, TypeError):
            board.skipped.append(f"board_field_missing:{_FIELD_NAMES[key]}")
    if "sprint" not in board.fields:
        try:
            data = client.graphql(_CREATE_ITERATION, {"project": board.id, "name": "Sprint"})
            board.fields["sprint"] = dict(data["createProjectV2Field"]["projectV2Field"])
        except (GitHubError, KeyError, TypeError):
            board.skipped.append("board_field_missing:Sprint")


def current_iteration(iterations: Sequence[Mapping[str, Any]], today: dt.date) -> str | None:
    """The iteration whose range ``[start, start + duration)`` contains ``today``."""
    for iteration in iterations:
        start = dt.date.fromisoformat(str(iteration["startDate"]))
        if start <= today < start + dt.timedelta(days=int(iteration["duration"])):
            return str(iteration["id"])
    return None


def _set(client: GitHubClient, board: Board, item_id: str, name: str, value: str) -> bool:
    picked = board.option(name, value)
    if picked is None:
        if name in board.fields:
            board.skipped.append(f"board_option_missing:{_FIELD_NAMES[name]}:{value}")
        return False
    client.graphql(
        _SET_OPTION,
        {"project": board.id, "item": item_id, "field": picked[0], "option": picked[1]},
    )
    return True


def _rest_fallback(
    client: GitHubClient, owner: str, number: int, items: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    _LOG.warning("github.projects_rest_fallback", extra={"reason": "graphql_unavailable"})
    added = 0
    for item in items:
        if not item.get("id"):
            continue
        client.request(
            "POST",
            f"/orgs/{owner}/projectsV2/{number}/items",
            json={"type": "Issue", "id": item["id"]},
        )
        added += 1
    return {"added": added, "fields_set": 0, "skipped": ["board_rest_fallback"]}


def sync_board(
    client: GitHubClient,
    owner: str,
    number: int,
    items: Sequence[Mapping[str, Any]],
    *,
    today: dt.date | None = None,
) -> dict[str, Any]:
    """Add each ``{node_id, severity, cwe, status}`` issue and set its fields.

    ``status`` is ``todo`` for an open finding and ``done`` for a fixed one; only a new (todo)
    item is placed into the current iteration, so a fixed item keeps its sprint.
    """
    today = today or dt.datetime.now(dt.UTC).date()
    try:
        board = load_board(client, owner, number)
    except GitHubError:
        return _rest_fallback(client, owner, number, items)
    ensure_fields(client, board, [c for i in items for c in i.get("cwe") or ()])
    sprint = board.fields.get("sprint")
    iteration = None
    if sprint:
        iteration = current_iteration(
            ((sprint.get("configuration") or {}).get("iterations")) or (), today
        )
        if iteration is None:
            board.skipped.append("board_no_current_iteration")
    added = fields_set = 0
    for item in items:
        if not item.get("node_id"):
            continue
        data = client.graphql(_ADD, {"project": board.id, "content": item["node_id"]})
        item_id = str(data["addProjectV2ItemById"]["item"]["id"])
        added += 1
        done = item.get("status") == "done"
        fields_set += _set(client, board, item_id, "status", "Done" if done else "Todo")
        if item.get("severity"):
            fields_set += _set(client, board, item_id, "severity", str(item["severity"]))
        for cwe in (item.get("cwe") or ())[:1]:
            fields_set += _set(client, board, item_id, "cwe", str(cwe))
        if iteration and sprint and not done:
            client.graphql(
                _SET_ITERATION,
                {
                    "project": board.id,
                    "item": item_id,
                    "field": sprint["id"],
                    "iteration": iteration,
                },
            )
            fields_set += 1
    return {
        "added": added,
        "fields_set": fields_set,
        "skipped": list(dict.fromkeys(board.skipped)),
    }
