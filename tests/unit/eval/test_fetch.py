"""The dataset fetcher: refusals before any connection, redirects, size and checksum (E36-01)."""

import hashlib
import io
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from codekavach.eval.datasets.fetch import DatasetFetcher, FetchRefusedError, _redirects, check_url
from codekavach.eval.datasets.registry import DatasetArtefact

BODY = b"archive bytes"
ARTEFACT = DatasetArtefact(
    url="https://data.example.org/corpus.zip",
    sha256=hashlib.sha256(BODY).hexdigest(),
    size_bytes=len(BODY),
)


class Recorder:
    def __init__(self, body: bytes = BODY) -> None:
        self.body = body
        self.calls: list[str] = []

    def __call__(self, url: str, hosts: frozenset[str]) -> Any:
        self.calls.append(url)
        return io.BytesIO(self.body)


def fetcher(opener: Recorder, **overrides: Any) -> DatasetFetcher:
    options = {"allow_download": True, "offline_only": False, "hosts": ["data.example.org"]}
    return DatasetFetcher(**{**options, **overrides}, opener=opener)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"allow_download": False}, "eval.allow_download is false"),
        ({"offline_only": True}, "eval.offline_only is true"),
        ({"hosts": []}, "not in eval.download_hosts"),
    ],
)
def test_a_refused_download_opens_no_connection(
    tmp_path: Path, overrides: dict[str, Any], message: str
) -> None:
    opener = Recorder()
    with pytest.raises(FetchRefusedError, match=message):
        fetcher(opener, **overrides).fetch(ARTEFACT, tmp_path / "corpus.zip")
    assert opener.calls == [] and not (tmp_path / "corpus.zip").exists()


def test_a_plain_http_url_is_refused() -> None:
    with pytest.raises(FetchRefusedError, match="non-HTTPS"):
        check_url("http://data.example.org/x.zip", ["data.example.org"])


def test_a_redirect_to_a_foreign_host_is_refused() -> None:
    handler = _redirects(frozenset({"data.example.org"}))()
    request = urllib.request.Request("https://data.example.org/x.zip")
    with pytest.raises(FetchRefusedError, match=r"evil\.example"):
        redirect: Any = handler.redirect_request
        redirect(request, None, 302, "Found", {}, "https://evil.example/x.zip")


def test_a_checksum_mismatch_is_discarded_and_nothing_is_kept(tmp_path: Path) -> None:
    with pytest.raises(FetchRefusedError, match="checksum"):
        fetcher(Recorder(b"tampered body")).fetch(ARTEFACT, tmp_path / "corpus.zip")
    assert list(tmp_path.iterdir()) == []


def test_a_body_larger_than_declared_is_refused(tmp_path: Path) -> None:
    with pytest.raises(FetchRefusedError, match="larger"):
        fetcher(Recorder(BODY * 4)).fetch(ARTEFACT, tmp_path / "corpus.zip")
    assert list(tmp_path.iterdir()) == []


def test_a_verified_download_is_moved_into_place(tmp_path: Path) -> None:
    dest = fetcher(Recorder()).fetch(ARTEFACT, tmp_path / "d" / "corpus.zip")
    assert dest.read_bytes() == BODY
    assert [p.name for p in dest.parent.iterdir()] == ["corpus.zip"]
