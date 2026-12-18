"""``codekavach sca update``: refresh the advisory mirror (E19-01).

This module is the one allow-listed, non-LLM outbound path of the SCA feature (ADR-0003
exception, recorded in ``docs/adr/``): it fetches public vulnerability data only, sends nothing
about the project (no package names, no versions), refuses any host outside ``ALLOWED_HOSTS`` and
any non-HTTPS URL, follows redirects only to allow-listed hosts, and never runs when
``offline`` is set. Nothing here imports a provider or the LLM layer.

The same exception covers the optional online advisory lookup of E19-02
(``codekavach.analysis.sca.online``, setting ``sca.online_lookup``, off by default):
``online_request`` sends a batched OSV query to ``ONLINE_HOST`` only, HTTPS only, follows
redirects only within ``ONLINE_HOSTS``, and caps time and response size. Its request bodies are
built solely from ``online.public_components``, so no internal component name is sent. The update
path keeps its own allow-list; neither list admits the other's hosts.

Owning epic: E19.
"""

import hashlib
import json
import urllib.request  # I1 exception: see the module docstring and pyproject per-file ignores
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlparse

from codekavach.analysis.sca.advisories import (
    default_mirror_dir,
    load_mirror,
    normalise_name,
)

OSV_BASE: Final = "https://osv-vulnerabilities.storage.googleapis.com"
KEV_URL: Final = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_URL: Final = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
ALLOWED_HOSTS: Final = frozenset(
    {
        "osv-vulnerabilities.storage.googleapis.com",
        "www.cisa.gov",
        "epss.empiricalsecurity.com",
    }
)
# The online lookup (E19-02) has its own list, so the update path cannot reach the query API and
# the lookup cannot reach the snapshot buckets.
ONLINE_HOST: Final = "api.osv.dev"
ONLINE_HOSTS: Final = frozenset({ONLINE_HOST})
ONLINE_METHODS: Final = frozenset({"GET", "POST"})
ONLINE_TIMEOUT: Final = 30
ONLINE_MAX_BYTES: Final = 16 * 1024 * 1024
DEFAULT_ECOSYSTEMS: Final = ("PyPI", "npm", "Maven", "Go", "RubyGems", "Packagist", "crates.io")
MAX_BYTES: Final = 600 * 1024 * 1024
TIMEOUT: Final = 120
MANIFEST: Final = "snapshot.json"
# Attribution and terms of each source, kept with the data they cover.
NOTICES: Final = {
    "osv": "OSV.dev vulnerability data; each advisory keeps the licence of its source database "
    "(for example GitHub Advisory Database, CC-BY-4.0). https://google.github.io/osv.dev/",
    "kev": "CISA Known Exploited Vulnerabilities Catalog, CC0 1.0. "
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    "epss": "EPSS scores by FIRST.org. https://www.first.org/epss/",
}


class OfflineError(RuntimeError):
    """An update was requested while ``--offline`` is in force."""


def _check_url(url: str, hosts: frozenset[str] = ALLOWED_HOSTS) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in hosts:
        raise ValueError(
            f"refusing to fetch from a host that is not allow-listed: {parsed.hostname}"
        )


class _AllowListRedirects(urllib.request.HTTPRedirectHandler):
    hosts: frozenset[str] = ALLOWED_HOSTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        _check_url(newurl, self.hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _OnlineRedirects(_AllowListRedirects):
    hosts = ONLINE_HOSTS


def online_request(method: str, url: str, body: bytes | None) -> bytes:
    """One request of the online lookup to ``ONLINE_HOST``; refused before connecting otherwise.

    Only GET and POST, only HTTPS, only ``ONLINE_HOSTS`` (redirects included), a timeout of
    ``ONLINE_TIMEOUT`` seconds and at most ``ONLINE_MAX_BYTES`` of response.
    """
    if method not in ONLINE_METHODS:
        raise ValueError(f"refusing HTTP method {method!r} on the online lookup path")
    _check_url(url, ONLINE_HOSTS)
    opener = urllib.request.build_opener(_OnlineRedirects)
    headers = {"User-Agent": "codekavach-sca-online", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310
    with opener.open(request, timeout=ONLINE_TIMEOUT) as response:
        data: bytes = response.read(ONLINE_MAX_BYTES + 1)
    if len(data) > ONLINE_MAX_BYTES:
        raise ValueError("online lookup response exceeds the size limit")
    return data


def default_transport() -> Callable[[str, str, bytes | None], bytes]:
    """The allow-listed transport of the online lookup (``online_request``)."""
    return online_request


def _fetch(url: str, dest: Path) -> int:
    _check_url(url)
    opener = urllib.request.build_opener(_AllowListRedirects)
    request = urllib.request.Request(url, headers={"User-Agent": "codekavach-sca-update"})  # noqa: S310
    tmp = dest.with_suffix(dest.suffix + ".part")
    size = 0
    try:
        with opener.open(request, timeout=TIMEOUT) as response, tmp.open("wb") as out:
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > MAX_BYTES:
                    raise ValueError("download exceeds the size limit")
                out.write(chunk)
        tmp.replace(dest)
    finally:
        tmp.unlink(missing_ok=True)  # an interrupted download leaves the previous file only
    return size


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _read_manifest(directory: Path) -> dict[str, Any]:
    try:
        value = json.loads((directory / MANIFEST).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _record(directory: Path, name: str, url: str, dest: Path, size: int) -> None:
    """Add one fetched source to the manifest, keeping the entries of earlier updates."""
    manifest = _read_manifest(directory)
    today = datetime.now(UTC).date().isoformat()
    files = dict(manifest.get("files", {}))
    files[name] = {
        "path": dest.relative_to(directory).as_posix(),
        "url": url,
        "date": today,
        "bytes": size,
        "sha256": _digest(dest),
        "notice": NOTICES[name.partition(":")[0]],
    }
    value = {"date": today, "sources": sorted(files), "files": files}
    tmp = directory / f"{MANIFEST}.part"
    tmp.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    tmp.replace(directory / MANIFEST)


@dataclass(frozen=True)
class SourceStatus:
    """One mirrored source: when it was fetched and whether it is still what was fetched."""

    source: str
    date: str | None
    age_days: int | None
    stale: bool
    intact: bool
    notice: str


def mirror_status(
    directory: Path, max_age_days: int, today: date | None = None
) -> list[SourceStatus]:
    """The state of every source named in the manifest; empty when nothing was mirrored."""
    now = today or datetime.now(UTC).date()
    rows = []
    for name, entry in sorted(_read_manifest(directory).get("files", {}).items()):
        try:
            age: int | None = (now - date.fromisoformat(entry["date"])).days
        except (KeyError, TypeError, ValueError):
            age = None
        file = directory / str(entry.get("path", ""))
        intact = file.is_file() and _digest(file) == entry.get("sha256")
        rows.append(
            SourceStatus(
                source=name,
                date=entry.get("date"),
                age_days=age,
                stale=age is None or age > max_age_days,
                intact=intact,
                notice=str(entry.get("notice", "")),
            )
        )
    return rows


@dataclass(frozen=True)
class UpdateResult:
    """What one update fetched."""

    fetched: dict[str, int]
    failed: dict[str, str]
    directory: Path


def update_mirror(
    directory: Path,
    ecosystems: tuple[str, ...] = DEFAULT_ECOSYSTEMS,
    *,
    offline: bool = False,
    kev: bool = True,
    epss: bool = True,
) -> UpdateResult:
    """Download OSV snapshots, the KEV catalogue and the EPSS scores into ``directory``."""
    if offline:
        raise OfflineError("sca update opens a connection; it is refused with --offline")
    (directory / "osv").mkdir(parents=True, exist_ok=True)
    jobs: dict[str, tuple[str, Path]] = {
        f"osv:{eco}": (f"{OSV_BASE}/{eco}/all.zip", directory / "osv" / f"{eco}.zip")
        for eco in ecosystems
    }
    if kev:
        jobs["kev"] = (KEV_URL, directory / "kev.json")
    if epss:
        jobs["epss"] = (EPSS_URL, directory / "epss.csv.gz")
    fetched: dict[str, int] = {}
    failed: dict[str, str] = {}
    for name, (url, dest) in jobs.items():
        try:
            fetched[name] = _fetch(url, dest)
        except Exception as error:  # noqa: BLE001 - one source failing must not lose the rest
            failed[name] = type(error).__name__
        else:
            # Written after each file, so an interrupted update still describes what is on disk.
            _record(directory, name, url, dest, fetched[name])
    return UpdateResult(fetched, failed, directory)


def load_advisories(
    ecosystem: str, name: str, directory: Path | None = None
) -> list[dict[str, Any]]:
    """The mirrored OSV records that name ``name`` in ``ecosystem``; empty when there are none."""
    key = (ecosystem, normalise_name(ecosystem, name))
    loaded = load_mirror(directory or default_mirror_dir(), {key})
    return list(loaded.index.get(key, ()))
