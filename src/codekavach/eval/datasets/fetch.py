"""Download an evaluation corpus archive: the ADR-0003 exception for dataset fetching.

Owning epic: E36. Exception record: docs/adr/ADR-0003-exception-dataset-fetch.md.

``DatasetFetcher.fetch(artefact, dest)`` is the only outbound path of the evaluation package, and
it only pulls. It refuses before connecting when ``eval.allow_download`` is false or
``eval.offline_only`` is true, when the URL is not HTTPS, or when its host is not in
``eval.download_hosts``; a redirect to any other host is refused too. The response is streamed to
a temporary file next to ``dest``, capped at the artefact's declared size, and its SHA-256 is
checked before the file is moved into place: a mismatch deletes the partial file and leaves
``dest`` untouched. Nothing from a scan, the vault or the ledger reaches this module, and no
request carries anything but the fixed archive URL.

It uses the standard-library ``urllib.request`` (the lint ban TID251 is lifted for this one file),
like the advisory mirror of E19.
"""

import hashlib
import urllib.request  # I1 exception: see the module docstring and pyproject per-file ignores
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlparse

from codekavach.core.log import get_logger
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.datasets.registry import DatasetArtefact

_log = get_logger(__name__)
TIMEOUT: Final = 60
CHUNK: Final = 1 << 20
USER_AGENT: Final = "codekavach-eval-datasets"


class FetchRefusedError(DatasetError):
    """The download was refused before or during the connection."""


Opener = Callable[[str, frozenset[str]], Any]


def check_url(url: str, hosts: Iterable[str]) -> None:
    """Refuse a non-HTTPS URL or a host outside ``hosts``.

    Raises:
        FetchRefusedError: the URL may not be fetched.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise FetchRefusedError(f"refusing a non-HTTPS download: {parsed.scheme or 'no'} scheme")
    host = (parsed.hostname or "").lower()
    if host not in {h.lower() for h in hosts}:
        raise FetchRefusedError(
            f"refusing to download from a host not in eval.download_hosts: {host}"
        )


def _redirects(hosts: frozenset[str]) -> type[urllib.request.HTTPRedirectHandler]:
    class AllowListRedirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]  # noqa: PLR0917
            check_url(newurl, hosts)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return AllowListRedirects


def urllib_open(url: str, hosts: frozenset[str]) -> Any:
    """Open ``url`` with redirects confined to ``hosts``."""
    opener = urllib.request.build_opener(_redirects(hosts))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    return opener.open(request, timeout=TIMEOUT)


class DatasetFetcher:
    """Pulls registered archives from allow-listed hosts."""

    def __init__(
        self,
        *,
        allow_download: bool,
        offline_only: bool,
        hosts: Iterable[str],
        opener: Opener | None = None,
    ) -> None:
        self._allow = allow_download
        self._offline = offline_only
        self._hosts = frozenset(h.lower() for h in hosts)
        self._open = opener or urllib_open

    @classmethod
    def from_settings(cls, settings: Any, *, opener: Opener | None = None) -> "DatasetFetcher":
        """A fetcher configured by the ``[eval]`` section."""
        return cls(
            allow_download=settings.eval.allow_download,
            offline_only=settings.eval.offline_only,
            hosts=settings.eval.download_hosts,
            opener=opener,
        )

    def fetch(self, artefact: DatasetArtefact, dest: Path) -> Path:
        """Download ``artefact`` to ``dest`` after every check; returns ``dest``.

        Raises:
            FetchRefusedError: downloads are disabled, the host is not allowed, the response is
                larger than declared, or the checksum does not match.
        """
        if not self._allow:
            raise FetchRefusedError("eval.allow_download is false: nothing is downloaded")
        if self._offline:
            raise FetchRefusedError("eval.offline_only is true: nothing is downloaded")
        check_url(artefact.url, self._hosts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        partial = dest.with_name(f".{dest.name}.part")
        digest = hashlib.sha256()
        size = 0
        try:
            with self._open(artefact.url, self._hosts) as response, partial.open("wb") as out:
                while chunk := response.read(CHUNK):
                    size += len(chunk)
                    if artefact.size_bytes and size > artefact.size_bytes:
                        raise FetchRefusedError("the download is larger than the registry declares")
                    digest.update(chunk)
                    out.write(chunk)
            if digest.hexdigest() != artefact.sha256:
                raise FetchRefusedError(
                    f"{artefact.filename} does not match its pinned checksum; it was discarded"
                )
            partial.replace(dest)
        finally:
            partial.unlink(missing_ok=True)
        _log.info("eval_dataset_fetched", artefact=artefact.filename, size=size)
        return dest
