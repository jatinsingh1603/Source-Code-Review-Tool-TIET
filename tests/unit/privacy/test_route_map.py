"""The table of a router: which routers, and that only the closed vocabulary fits (E17)."""

import json

import pytest

from codekavach.config.models.llm import LLMSettings
from codekavach.core.models.access import AccessMap, AskedRoutes, Endpoint, RouteGuard
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.location import Location
from codekavach.llm.schema.tasks import AuthzMapEntry
from codekavach.privacy import route_map


def endpoint(name: str, group: str = "g", **changes: object) -> Endpoint:
    fields: dict[str, object] = {
        "method": "GET",
        "path": f"/{name}",
        "handler": f"app.{name}",
        "location": Location(path=f"{group}.py", start_line=1, end_line=1),
        "framework": "flask",
        "group": group,
        "changes_state": False,
        "protection": "unguarded",
        "ownership": "not_applicable",
        "files": (f"{group}.py",),
    }
    return Endpoint.model_validate({**fields, **changes})


def planned(*endpoints: Endpoint, limit: int = 9, withheld: str = "") -> list[AskedRoutes]:
    return route_map.plan_route_maps(
        AccessMap(endpoints=endpoints), limit=limit, allowed=lambda paths: withheld not in paths
    )


def test_only_routers_with_an_unclear_route_are_chosen_and_the_most_exposed_first() -> None:
    found = planned(
        endpoint("a", "reads"),
        endpoint("b", "reads", protection="unverified"),
        endpoint("c", "settled", protection="guarded"),
        endpoint("d", "settled", protection="public"),
        endpoint("e", "writes", method="POST", changes_state=True),
        endpoint("f", "writes", protection="guarded"),
    )
    assert [(each.endpoints[0].group, each.routes, each.guarded) for each in found] == [
        ("writes", 2, 1),
        ("reads", 2, 0),
    ]
    assert planned(endpoint("a"), limit=0) == []


def test_one_withheld_file_takes_the_whole_router_out() -> None:
    guard = endpoint("b", protection="guarded", files=("g.py", "secret/gate.py"))
    assert planned(endpoint("a"), guard, withheld="secret/gate.py") == []
    assert len(planned(endpoint("a"), guard)) == 1
    assert planned(endpoint("a", files=())) == []  # nothing policy could speak for


def test_in_a_change_scan_only_routes_read_from_a_changed_file_are_asked_about() -> None:
    found = route_map.plan_route_maps(
        AccessMap(
            endpoints=(
                endpoint("a", files=("g.py", "guards.py")),
                endpoint("b"),
                endpoint("c", "other"),
            )
        ),
        limit=9,
        allowed=lambda _: True,
        changed={"guards.py"},
    )
    assert [[row.path for row in each.endpoints] for each in found] == [["/a"]]
    assert (found[0].routes, found[0].files) == (2, ("g.py", "guards.py"))


def test_the_table_holds_stand_ins_and_fixed_words_only() -> None:
    gate = RouteGuard(name="corp.vault_gate", kind="decorator", status="unverified", seen=True)
    rows = [
        endpoint("a", guards=(gate,), handler="shared", parameters=("iban",), ownership="missing"),
        endpoint("b", guards=(gate,), handler="shared", method="PROPFIND", framework="custom"),
    ]
    payload = route_map.route_map_payload(planned(*rows)[0])
    text = payload.text.expose()
    assert payload.level is PrivacyLevel.L4 and payload.slice_id is None
    head, *lines = [json.loads(line) for line in text.splitlines()]
    first, second = (AuthzMapEntry.model_validate(line) for line in lines)
    assert head["framework"] == "other"
    assert first.guards == second.guards == ("guard_1:decorator:never_refuses",)
    assert first.handler == second.handler == "handler_1"
    assert (first.resource_param, first.owner_check, second.method) == (
        "param_1",
        "not_found",
        "ANY",
    )
    assert not {word for word in ("corp", "gate", "iban", "shared", "PROPFIND") if word in text}


def test_a_line_that_leaves_the_grammar_is_never_built(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = planned(endpoint("a"))[0]
    monkeypatch.setattr(route_map, "_lines", lambda _: ["{}", '{"route":"/accounts"}'])
    with pytest.raises(route_map.RouteMapError):
        route_map.route_map_payload(asked)
    shape = route_map._ROW
    row = (
        '{"route":"route_1","method":"GET","handler":"handler_1","guards":[],'
        '"resource_param":null,"owner_check":"no_record","cited_lines":[2]}'
    )
    assert shape.fullmatch(row)
    for own in ("handler_1", "route_1"):
        assert not shape.fullmatch(row.replace(own, "transfer_funds"))


def test_a_long_router_is_cut() -> None:
    many = [endpoint(f"r{number}") for number in range(route_map.MAX_ROWS + 5)]
    (asked,) = planned(*many)
    assert (len(asked.endpoints), asked.routes) == (route_map.MAX_ROWS, route_map.MAX_ROWS + 5)


@pytest.mark.parametrize(
    ("changes", "reviewed", "room"),
    [
        ({}, 0, 10),
        ({"authz_groups": 3}, 0, 3),
        ({"task_shares": {"authz": 0.01}}, 0, 5),
        ({}, 496, 4),
        ({}, 501, 0),
    ],
)
def test_the_room_for_routers(changes: dict[str, object], reviewed: int, room: int) -> None:
    settings = LLMSettings.model_validate({"tasks": ["triage", "authz"], **changes})
    assert settings.authz_room(reviewed) == room


def test_the_question_is_off_by_default_and_for_a_review_on_demand() -> None:
    on = LLMSettings.model_validate({"tasks": ["authz"]})
    assert on.asks_about_routes and not LLMSettings().asks_about_routes
    for off in ({"review_only": ["x"]}, {"enabled": False}, {"authz_groups": 0}):
        assert not LLMSettings.model_validate({"tasks": ["authz"], **off}).asks_about_routes
