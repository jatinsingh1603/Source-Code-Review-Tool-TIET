"""Optional online advisory lookup through the OSV batch API (E19-02).

Off by default (restricted setting ``sca.online_lookup``). The only input is
``public_components``: internal components and components with no resolved version are dropped
before any request is built, and each package URL is rebuilt from ecosystem, name and version so
that no qualifier (such as a private ``repository_url``) leaves the machine. Queries are batched
(``/v1/querybatch``) rather than sent per package, then each returned advisory is fetched by
identifier (``/v1/vulns/<id>``). Every request goes through the allow-listed transport of
``codekavach.analysis.sca.mirror`` (ADR-0003 exception for the SCA path).

Advisory data is untrusted: identifiers are checked against a strict pattern, deduplicated and
capped in number, responses are size-capped and shape-checked, and nothing is ever interpolated
into a shell. The records returned are OSV-schema dicts for ``advisories.Mirror.add``, so range
evaluation stays with the native ``advisories.match``. A transport failure raises
``OnlineLookupError`` and the caller degrades to the local mirror.

Owning epic: E19.
"""

import json
import re
from collections.abc import Iterable, Iterator
from typing import Any, Final, Protocol

from codekavach.analysis.sca.mirror import ONLINE_HOST, default_transport
from codekavach.analysis.sca.model import ECOSYSTEMS, Dependency, make_purl
from codekavach.core.log import get_logger

__all__ = [
    "MAX_ADVISORIES",
    "MAX_RECORD_BYTES",
    "ONLINE_HOST",
    "QUERYBATCH_URL",
    "VULN_URL",
    "OnlineLookupError",
    "Transport",
    "lookup",
    "public_components",
]

QUERYBATCH_URL: Final = f"https://{ONLINE_HOST}/v1/querybatch"
VULN_URL: Final = f"https://{ONLINE_HOST}/v1/vulns/"
MAX_BATCH: Final = 1000
MAX_ADVISORIES: Final = 2000
MAX_RECORD_BYTES: Final = 1024 * 1024
_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")

_log = get_logger("codekavach.analysis.sca.online")


class Transport(Protocol):
    """Sends one request and returns the response body; raises on any failure."""

    def __call__(self, method: str, url: str, body: bytes | None, /) -> bytes:
        """``method`` is GET or POST; ``body`` is JSON bytes for a POST, otherwise ``None``."""
        ...


class OnlineLookupError(RuntimeError):
    """The online lookup could not complete; the caller falls back to the local mirror."""


def public_components(deps: Iterable[Dependency]) -> Iterator[Dependency]:
    """The components the online path may name: not internal, pinned, in a known ecosystem."""
    for dep in deps:
        if not dep.is_internal and dep.version and dep.ecosystem in ECOSYSTEMS:
            yield dep


def _valid_id(value: object) -> str | None:
    return value if isinstance(value, str) and _ID.fullmatch(value) else None


def _send(transport: Transport, method: str, url: str, body: bytes | None) -> bytes:
    try:
        return transport(method, url, body)
    except Exception as error:  # every transport failure degrades the same way
        raise OnlineLookupError(f"online advisory lookup failed: {type(error).__name__}") from error


def _ids_from_batch(raw: bytes, expected: int) -> list[str]:
    try:
        data = json.loads(raw)
    except ValueError as error:
        raise OnlineLookupError("online advisory lookup returned malformed JSON") from error
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list) or len(results) > expected:
        raise OnlineLookupError("online advisory lookup returned an unexpected shape")
    ids: list[str] = []
    for result in results:
        vulns = result.get("vulns") if isinstance(result, dict) else None
        for vuln in vulns if isinstance(vulns, list) else ():
            ident = _valid_id(vuln.get("id")) if isinstance(vuln, dict) else None
            if ident is None:
                _log.warning("sca_online_id_dropped")
                continue
            ids.append(ident)
    return ids


def _affected_ok(affected: object) -> bool:
    """Whether one ``affected`` entry has the shape ``advisories.match`` reads; normalises it."""
    if not isinstance(affected, dict) or not isinstance(affected.get("package") or {}, dict):
        return False
    ranges, versions = affected.get("ranges") or [], affected.get("versions") or []
    if not isinstance(versions, list) or not all(isinstance(v, str) for v in versions):
        return False
    if not isinstance(ranges, list):
        return False
    for rng in ranges:
        events = rng.get("events") or [] if isinstance(rng, dict) else None
        if not isinstance(events, list) or not all(
            isinstance(e, dict) and all(isinstance(v, str) for v in e.values()) for e in events
        ):
            return False
        rng["events"] = events
    affected["package"] = affected.get("package") or {}
    affected["ranges"], affected["versions"] = ranges, versions
    return True


def _record(raw: bytes, ident: str) -> dict[str, Any] | None:
    if len(raw) > MAX_RECORD_BYTES:
        return None
    try:
        record = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(record, dict) or record.get("id") != ident:
        return None
    affected = record.get("affected", [])
    if not isinstance(affected, list) or not all(_affected_ok(a) for a in affected):
        return None
    aliases = record.get("aliases", [])
    record["aliases"] = [a for a in aliases if _valid_id(a)] if isinstance(aliases, list) else []
    for key in ("references", "severity"):
        if not isinstance(record.get(key, []), list):
            record[key] = []
    return record


def lookup(
    deps: Iterable[Dependency],
    *,
    transport: Transport | None = None,
    batch_size: int = MAX_BATCH,
) -> list[dict[str, Any]]:
    """OSV records for the public components of ``deps``, fetched in batches.

    Only ``public_components`` reaches a request. Raises ``OnlineLookupError`` when a request
    fails or the batch response is malformed; individual malformed advisories are dropped.
    """
    if not 1 <= batch_size <= MAX_BATCH:
        raise ValueError(f"batch_size must be between 1 and {MAX_BATCH}")
    send = transport or default_transport()
    purls = list(
        dict.fromkeys(make_purl(d.ecosystem, d.name, d.version) for d in public_components(deps))
    )
    ids: dict[str, None] = {}
    for start in range(0, len(purls), batch_size):
        chunk = purls[start : start + batch_size]
        body = json.dumps(
            {"queries": [{"package": {"purl": purl}} for purl in chunk]}, separators=(",", ":")
        ).encode()
        for ident in _ids_from_batch(_send(send, "POST", QUERYBATCH_URL, body), len(chunk)):
            ids.setdefault(ident)
    if len(ids) > MAX_ADVISORIES:
        _log.warning("sca_online_advisories_capped", found=len(ids), kept=MAX_ADVISORIES)
    records: list[dict[str, Any]] = []
    for ident in list(ids)[:MAX_ADVISORIES]:
        record = _record(_send(send, "GET", VULN_URL + ident, None), ident)
        if record is None:
            _log.warning("sca_online_record_dropped")
            continue
        records.append(record)
    _log.info("sca_online_lookup", components=len(purls), advisories=len(records))
    return records
