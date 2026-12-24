"""What the model said about unclear routes, back in the names of the project (E17).

Owning epic: E17. The model saw a table of stand-ins, so its answer names rows, and the record of
that table (``AskedRoutes``) says which route each row was: no vault is needed. A row the table did
not have is dropped and counted.

An answer proves nothing by itself. Each suspicion is compared with what the access-control
analysis found in the code and is called confirmed only when the analysis found the same: no guard
at all, or a guard candidate whose code was read and never refuses; and for the record a request
names, a lookup whose record nothing compares with the caller. Everything else stays an unverified
suggestion.
"""

from codekavach.core.models.access import AskedRoutes, Endpoint, RouteAnswer
from codekavach.core.models.finding import ModelDiscovery
from codekavach.core.models.verdict import Verification
from codekavach.privacy.route_map import route_token


def restore_routes(answer: RouteAnswer, asked: AskedRoutes) -> tuple[list[ModelDiscovery], int]:
    """The suggestions of ``answer`` about real routes, and how many named no row of the table."""
    rows = {route_token(number): item for number, item in enumerate(asked.endpoints)}
    found: list[ModelDiscovery] = []
    unknown = 0
    seq = answer.provenance.ledger_seq
    for item in answer.suggestions:
        endpoint = rows.get(item.route_token)
        if endpoint is None:
            unknown += 1
            continue
        said = {"reason": f"Model confidence: {item.confidence.value}.", "ledger_seq": seq}
        if item.missing_guard:
            text = "reaches its handler without a check of the caller"
            found.append(_issue(endpoint, 862, text, same=_unguarded(endpoint)).evolve(**said))
        if item.broken_object_level:
            text = "uses a record without comparing its owner with the caller"
            same = endpoint.ownership == "missing"
            found.append(_issue(endpoint, 639, text, same=same).evolve(**said))
    return found, unknown


def _unguarded(endpoint: Endpoint) -> bool:
    """Whether the analysis found no guard, or only some whose code it read and never refuses."""
    return endpoint.protection == "unguarded" or (
        endpoint.protection == "unverified" and all(guard.seen for guard in endpoint.guards)
    )


def _issue(endpoint: Endpoint, cwe: int, text: str, *, same: bool) -> ModelDiscovery:
    route = f"{endpoint.method} {endpoint.path}"
    room = 120 - len(text) - 1
    shown = route if len(route) <= room else f"{route[: room - 3]}..."
    verification: Verification = "confirmed" if same else "not_confirmed"
    return ModelDiscovery(
        title=f"{shown} {text}",
        cwe=cwe,
        location=endpoint.location,
        task="authz",
        verification=verification,
    )


__all__ = ["restore_routes"]
