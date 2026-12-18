"""Online advisory lookup: input filter, batching and the allow-listed transport (E19-02)."""

import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from codekavach.analysis.sca import mirror, online
from codekavach.analysis.sca.advisories import Mirror, match
from codekavach.analysis.sca.model import Dependency, make_purl
from tests.support.no_network import NetworkAttempts

INTERNAL = ("@acme/billing", "acme-internal-ledger")


def _dep(name: str, version: str, eco: str, *, internal: bool = False) -> Dependency:
    return Dependency(
        purl=make_purl(eco, name, version),
        name=name,
        version=version,
        ecosystem=eco,
        resolved_from="lock",
        is_internal=internal,
    )


def _advisory(ident: str, name: str = "lodash", eco: str = "npm") -> dict[str, Any]:
    return {
        "id": ident,
        "aliases": ["CVE-2020-8203", "not a valid id\n"],
        "summary": "Prototype pollution",
        "affected": [
            {
                "package": {"ecosystem": eco, "name": name},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}
                ],
            }
        ],
    }


@dataclass
class _Recorder:
    """A fake transport: records every request and answers like the OSV API."""

    vulns: dict[str, list[str]] = field(default_factory=dict)
    records: dict[str, bytes] = field(default_factory=dict)
    requests: list[tuple[str, str, bytes | None]] = field(default_factory=list)
    fail: bool = False

    def __call__(self, method: str, url: str, body: bytes | None) -> bytes:
        self.requests.append((method, url, body))
        if self.fail:
            raise OSError("connection reset")
        if method == "POST":
            queries = json.loads(body or b"{}")["queries"]
            results = [
                {"vulns": [{"id": i} for i in self.vulns.get(q["package"]["purl"], [])]}
                for q in queries
            ]
            return json.dumps({"results": results}).encode()
        return self.records[url.rsplit("/", 1)[1]]

    @property
    def posts(self) -> list[bytes]:
        return [body or b"" for method, _, body in self.requests if method == "POST"]


def _mixed() -> list[Dependency]:
    return [
        _dep("lodash", "4.17.15", "npm"),
        _dep("@acme/billing", "1.2.3", "npm", internal=True),
        _dep("acme-internal-ledger", "0.9.0", "PyPI", internal=True),
        _dep("requests", "", "PyPI"),
        _dep("Django", "4.2.0", "PyPI"),
    ]


def test_public_components_drops_internal_and_unpinned() -> None:
    names = [d.name for d in online.public_components(_mixed())]
    assert names == ["lodash", "Django"]


def test_no_internal_name_appears_in_any_recorded_request() -> None:
    transport = _Recorder(
        vulns={make_purl("npm", "lodash", "4.17.15"): ["GHSA-p6mc-m468-83gw"]},
        records={"GHSA-p6mc-m468-83gw": json.dumps(_advisory("GHSA-p6mc-m468-83gw")).encode()},
    )
    online.lookup(_mixed(), transport=transport)
    assert transport.requests
    for method, url, body in transport.requests:
        blob = (method + url).encode() + (body or b"")
        for name in (*INTERNAL, "acme", "billing", "ledger"):
            assert name.encode() not in blob.lower()
        assert url.startswith(f"https://{online.ONLINE_HOST}/")
    sent = json.loads(transport.posts[0])["queries"]
    assert [q["package"]["purl"] for q in sent] == [
        "pkg:npm/lodash@4.17.15",
        "pkg:pypi/django@4.2.0",
    ]


def test_package_url_qualifiers_never_leave_the_machine() -> None:
    dep = _dep("lodash", "4.17.15", "npm").model_copy(
        update={"purl": "pkg:npm/lodash@4.17.15?repository_url=https://npm.acme.internal"}
    )
    transport = _Recorder()
    online.lookup([dep], transport=transport)
    assert b"acme" not in transport.posts[0]


def test_queries_are_batched() -> None:
    deps = [_dep(f"pkg{i}", "1.0.0", "npm") for i in range(2500)]
    transport = _Recorder()
    assert online.lookup(deps, transport=transport, batch_size=1000) == []
    sizes = [len(json.loads(body)["queries"]) for body in transport.posts]
    assert sizes == [1000, 1000, 500]
    assert all(method == "POST" for method, _, _ in transport.requests)


def test_duplicate_components_are_queried_once() -> None:
    transport = _Recorder()
    online.lookup([_dep("lodash", "4.17.15", "npm")] * 3, transport=transport)
    assert len(json.loads(transport.posts[0])["queries"]) == 1


def test_returned_records_match_with_the_native_matcher() -> None:
    lodash = _dep("lodash", "4.17.15", "npm")
    purl = lodash.purl
    transport = _Recorder(
        vulns={purl: ["GHSA-p6mc-m468-83gw", "GHSA-p6mc-m468-83gw"]},
        records={"GHSA-p6mc-m468-83gw": json.dumps(_advisory("GHSA-p6mc-m468-83gw")).encode()},
    )
    records = online.lookup([lodash], transport=transport)
    assert [r["id"] for r in records] == ["GHSA-p6mc-m468-83gw"]
    assert records[0]["aliases"] == ["CVE-2020-8203"]
    assert sum(method == "GET" for method, _, _ in transport.requests) == 1
    index = Mirror()
    for record in records:
        index.add(record)
    (hit,) = match([lodash], index)
    assert hit.advisory_id == "GHSA-p6mc-m468-83gw"
    assert "4.17.19" in hit.fixed


@pytest.mark.parametrize(
    "bad_id",
    ["../../etc/passwd", "GHSA-x; rm -rf /", "", "-leading-dash", "A" * 101, "GHSA\n", 42, None],
)
def test_a_malformed_id_in_the_batch_response_is_dropped(bad_id: object) -> None:
    lodash = _dep("lodash", "4.17.15", "npm")

    def transport(method: str, url: str, body: bytes | None) -> bytes:
        if method == "POST":
            return json.dumps({"results": [{"vulns": [{"id": bad_id}, {"id": "OSV-1"}]}]}).encode()
        assert url == online.VULN_URL + "OSV-1"
        return json.dumps(_advisory("OSV-1")).encode()

    records = online.lookup([lodash], transport=transport)
    assert [r["id"] for r in records] == ["OSV-1"]


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        json.dumps({"id": "OTHER-1"}).encode(),
        json.dumps({"id": "OSV-1", "affected": "everything"}).encode(),
        json.dumps(
            {"id": "OSV-1", "affected": [{"ranges": [{"events": [{"fixed": 1}]}]}]}
        ).encode(),
        b"{" + b" " * online.MAX_RECORD_BYTES + b"}",
    ],
)
def test_a_malformed_or_oversized_record_is_dropped(payload: bytes) -> None:
    def transport(method: str, url: str, body: bytes | None) -> bytes:
        if method == "POST":
            return json.dumps({"results": [{"vulns": [{"id": "OSV-1"}]}]}).encode()
        return payload

    assert online.lookup([_dep("lodash", "4.17.15", "npm")], transport=transport) == []


def test_advisory_count_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(online, "MAX_ADVISORIES", 3)
    lodash = _dep("lodash", "4.17.15", "npm")
    ids = [f"OSV-{i}" for i in range(10)]
    transport = _Recorder(
        vulns={lodash.purl: ids}, records={i: json.dumps(_advisory(i)).encode() for i in ids}
    )
    assert len(online.lookup([lodash], transport=transport)) == 3


def test_a_transport_failure_raises_a_clear_error() -> None:
    with pytest.raises(online.OnlineLookupError, match="OSError"):
        online.lookup([_dep("lodash", "4.17.15", "npm")], transport=_Recorder(fail=True))


def test_a_malformed_batch_response_raises() -> None:
    with pytest.raises(online.OnlineLookupError):
        online.lookup(
            [_dep("lodash", "4.17.15", "npm")], transport=lambda method, url, body: b"[1, 2]"
        )


def test_nothing_is_sent_when_every_component_is_internal() -> None:
    transport = _Recorder()
    deps = [_dep("@acme/billing", "1.2.3", "npm", internal=True)]
    assert online.lookup(deps, transport=transport) == []
    assert transport.requests == []


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/v1/querybatch",
        "http://api.osv.dev/v1/querybatch",
        "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
        "https://api.osv.dev.evil.example/v1/querybatch",
    ],
)
def test_default_transport_refuses_before_connecting(url: str, no_network: NetworkAttempts) -> None:
    send = mirror.default_transport()
    with pytest.raises(ValueError, match="allow-listed"):
        send("POST", url, b"{}")
    assert no_network.count == 0


def test_default_transport_refuses_other_methods(no_network: NetworkAttempts) -> None:
    with pytest.raises(ValueError, match="method"):
        mirror.default_transport()("DELETE", online.QUERYBATCH_URL, None)
    assert no_network.count == 0


def test_online_redirects_stay_on_the_online_host() -> None:
    handler = mirror._OnlineRedirects()
    with pytest.raises(ValueError, match="allow-listed"):
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/x")  # type: ignore[no-untyped-call]


def test_the_update_path_still_refuses_the_query_api() -> None:
    with pytest.raises(ValueError, match="allow-listed"):
        mirror._check_url(online.QUERYBATCH_URL)


def test_batch_size_is_bounded() -> None:
    with pytest.raises(ValueError):
        online.lookup([], transport=_Recorder(), batch_size=0)
