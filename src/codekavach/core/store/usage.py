"""What the model review of one scan used, kept with the scan (E22-03).

Owning epic: E22. It lives here because ``codekavach.llm`` reads no files (invariant I2). The file
holds counts, a provider id, reason codes and notices, never a payload or a response.
"""

import json
import math
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Final

from codekavach.core.notices import ANSWERS_REUSED, Notice
from codekavach.core.store.layout import StateLayout, atomic_write_bytes

USAGE_FILE: Final = "llm-usage.json"
PACE_FILE: Final = "llm-pace.json"  # seconds per request, by "<provider> <model>"
TOKENS_FILE: Final = "llm-tokens.json"  # reported per estimated input token, by the same key


def usage_path(state_dir: Path, scan_id: str) -> Path:
    """Where the usage of ``scan_id`` is kept."""
    return StateLayout(state_dir).scan_dir(scan_id) / USAGE_FILE


def read_usage(state_dir: Path, scan_id: str) -> dict[str, Any]:
    """The usage recorded for ``scan_id``; empty when there is none that can be read."""
    try:
        document = json.loads(usage_path(state_dir, scan_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return document if isinstance(document, dict) else {}


def reused_answers(state_dir: Path, scan_id: str) -> int:
    """How many answers of ``scan_id`` came from the response cache instead of a provider."""
    return asked_in_all(read_usage(state_dir, scan_id))[0]


def asked_in_all(usage: Mapping[str, Any]) -> tuple[int, int]:
    """``(answers reused, requests sent)`` of every model a scan asked.

    The figures of the client's own model and of each further judge stand beside those of the
    provider the scan chose. When only the client's own model was asked, they are the same ones.
    """
    beside = [*(judges if isinstance(judges := usage.get("judges"), list) else ())]
    own = usage.get("on_site")
    if isinstance(own, dict) and own.get("provider") != usage.get("provider"):
        beside.append(own)
    asked = [usage, *(each for each in beside if isinstance(each, dict))]

    def total(name: str) -> int:
        counts = (each.get(name) for each in asked)
        return sum(n for n in counts if isinstance(n, int) and not isinstance(n, bool) and n > 0)

    return total("cache_hits"), total("requests")


def reused_rows(state_dir: Path, scan_id: str) -> tuple[tuple[str, str], ...]:
    """That count as a disclosure figure of the attestation; empty when there is none."""
    count = reused_answers(state_dir, scan_id)
    return ((ANSWERS_REUSED, str(count)),) if count else ()


def write_usage(state_dir: Path, scan_id: str, usage: dict[str, Any]) -> None:
    """Add ``usage`` to what is recorded for ``scan_id``; a key given again is replaced."""
    target = usage_path(state_dir, scan_id)
    target.parent.mkdir(parents=True, exist_ok=True)
    document = {**read_usage(state_dir, scan_id), **usage}
    atomic_write_bytes(target, json.dumps(document, sort_keys=True).encode("utf-8"))


def read_notices(state_dir: Path, scan_id: str) -> tuple[Notice, ...]:
    """The notices recorded for ``scan_id``, in the order they were added."""
    return notices_of(read_usage(state_dir, scan_id))


def notices_of(usage: dict[str, Any]) -> tuple[Notice, ...]:
    """The notices in a usage document; anything malformed is left out."""
    entries = usage.get("notices")
    return tuple(
        Notice(entry["code"], entry["message"])
        for entry in (entries if isinstance(entries, list) else ())
        if isinstance(entry, dict)
        and isinstance(entry.get("code"), str)
        and isinstance(entry.get("message"), str)
    )


def add_notices(
    state_dir: Path, scan_id: str, notices: Iterable[Notice], *, beside: bool = False
) -> None:
    """Add ``notices`` to those recorded for ``scan_id``, each code once.

    A code that is recorded keeps its text. With ``beside`` the new text is put behind it, unless
    it is there already: the same thing happened with another model of the scan, and the reader has
    to know which ones.
    """
    known = {notice.code: notice for notice in read_notices(state_dir, scan_id)}
    found = dict(known)
    for notice in notices:
        earlier = found.setdefault(notice.code, notice)
        if beside and notice.message not in earlier.message:
            found[notice.code] = Notice(notice.code, f"{earlier.message} {notice.message}")
    if found != known:
        entries = [{"code": item.code, "message": item.message} for item in found.values()]
        write_usage(state_dir, scan_id, {"notices": entries})


def replace_notice(state_dir: Path, scan_id: str, code: str, notice: Notice | None) -> None:
    """Record ``notice`` instead of an earlier one with ``code``; ``None`` only removes that one.

    For a notice that counts something: a scan that is resumed counts again.
    """
    known = read_notices(state_dir, scan_id)
    kept = [item for item in known if item.code != code]
    found = [*kept, *([] if notice is None else [notice])]
    if found != list(known):
        entries = [{"code": item.code, "message": item.message} for item in found]
        write_usage(state_dir, scan_id, {"notices": entries})


REVIEW: Final = "review"


def write_review(
    state_dir: Path,
    scan_id: str,
    code_findings: int,
    not_reviewed: Mapping[str, int],
    *,
    by_model: bool,
) -> None:
    """Record how many code findings the model gave an answer about, and why not for the rest.

    ``by_model`` is false for the mock and replay providers, whose answers no model gave.
    """
    left = sum(not_reviewed.values())
    status = "none" if left == code_findings else "partial" if left else "complete"
    review = {
        "status": status if code_findings else "nothing_to_review",
        "by_model": by_model,
        "code_findings": code_findings,
        "not_reviewed": left,
        "reasons": dict(sorted(not_reviewed.items())),
    }
    write_usage(state_dir, scan_id, {REVIEW: review})


def _measured(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return document if isinstance(document, dict) else {}


def _read_measure(path: Path, provider: str, model: str) -> float | None:
    value = _measured(path).get(f"{provider} {model}")
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if math.isfinite(value) and value > 0 else None


def _record_measure(path: Path, provider: str, model: str, value: float) -> None:
    document = {**_measured(path), f"{provider} {model}": round(max(value, 0.001), 3)}
    atomic_write_bytes(path, json.dumps(document, sort_keys=True).encode("utf-8"))


def read_pace(state_dir: Path, provider: str, model: str) -> float | None:
    """How many seconds a request took in the last scan with this provider and model, if known."""
    return _read_measure(state_dir / PACE_FILE, provider, model)


def record_pace(state_dir: Path, provider: str, model: str, seconds: float) -> None:
    """Keep the measured seconds per request of a scan for the estimate of the next one."""
    _record_measure(state_dir / PACE_FILE, provider, model, seconds)


def read_token_ratio(state_dir: Path, provider: str, model: str) -> float | None:
    """The input tokens this model reported for each one estimated from the size, if known."""
    return _read_measure(state_dir / TOKENS_FILE, provider, model)


def record_token_ratio(state_dir: Path, provider: str, model: str, ratio: float) -> None:
    """Keep how a model counted the input of a scan for the estimate of the next one."""
    _record_measure(state_dir / TOKENS_FILE, provider, model, ratio)


def share_pace(source: Path, target: Path) -> None:
    """Add what the state directory ``source`` measured to ``target``.

    The server gives every scan a state directory of its own and carries the pace and the token
    count from one to the next.
    """
    for name in (PACE_FILE, TOKENS_FILE):
        if measured := _measured(source / name):
            document = json.dumps({**_measured(target / name), **measured}, sort_keys=True)
            atomic_write_bytes(target / name, document.encode("utf-8"))
