"""A whole SCA scan: native mirror, stubbed matchers, the online lookup and the worked example.

The worked example of issue #238: a serialisation library pinned at 2.3.1, an advisory whose
range is introduced at 2.0.0 and fixed at 2.3.2, two matchers that agree, and the advisory's
named symbol called from the application. Every name, identifier and score is synthetic.
"""

import json
import zipfile
from pathlib import Path

import pytest

from codekavach.analysis.sca import online, stage
from codekavach.analysis.sca.adapters import ADAPTERS, MatcherUnavailable
from codekavach.analysis.sca.advisories import AdvisoryMatch
from codekavach.analysis.sca.model import Dependency
from codekavach.config import Settings
from codekavach.core.models import Candidate, Language
from codekavach.core.pipeline import keys
from codekavach.ingest.models import SourceFile
from codekavach.parsing.callgraph import CallGraph
from tests.support.golden import assert_matches_golden
from tests.support.pipeline import make_run_context

GOLDEN = Path(__file__).parents[2] / "golden" / "sca" / "worked_example.json"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
ADVISORY = {
    "id": "GHSA-synt-heti-c001",
    "aliases": ["CVE-2099-0001"],
    "summary": "Synthetic deserialisation flaw",
    "severity": [{"type": "CVSS_V3", "score": VECTOR}],
    "database_specific": {"severity": "LOW", "cvss_score": 3.1, "cwe_ids": ["CWE-502"]},
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "serialkit"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.3.2"}]}
            ],
            "ecosystem_specific": {"affected_functions": ["serialkit.loads"]},
        }
    ],
}


def _file(path: str, language: Language) -> SourceFile:
    return SourceFile(
        path=path,
        sha256="0" * 64,
        size_bytes=1,
        language=language,
        line_count=1,
        encoding="utf-8",
    )


def _scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    sca: dict[str, object] | None = None,
    adapters: str = "none",
    graph: CallGraph | None = None,
) -> list[Candidate]:
    mirror = tmp_path / "mirror"
    (mirror / "osv").mkdir(parents=True)
    with zipfile.ZipFile(mirror / "osv" / "PyPI.zip", "w") as archive:
        archive.writestr(f"{ADVISORY['id']}.json", json.dumps(ADVISORY))
    monkeypatch.setenv("CODEKAVACH_SCA_MIRROR", str(mirror))
    monkeypatch.setenv("CODEKAVACH_SCA_ADAPTERS", adapters)
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text(
        "serialkit==2.3.1\nacme-internal-tool==1.0\n", encoding="utf-8"
    )
    (project / "app.py").write_text(
        "import serialkit\n\ndef handler(body):\n    return serialkit.loads(body)\n",
        encoding="utf-8",
    )
    config = Settings.model_validate({"sca": {"internal_scopes": ["acme-"], **(sca or {})}})
    ctx = make_run_context(settings=config, project_root=project).for_stage("analyse-sca")
    ctx.artefacts.put(
        keys.FILES,
        [_file("requirements.txt", Language.UNKNOWN), _file("app.py", Language.PYTHON)],
    )
    if graph is not None:
        ctx.artefacts.put(keys.CALL_GRAPH, graph)
    stage.AnalyseScaStage().run(ctx)
    return ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate).get("analyse-sca", [])


def _agreeing(_root: Path, deps: tuple[Dependency, ...], _directory: Path) -> list[AdvisoryMatch]:
    dep = next(d for d in deps if d.name == "serialkit")
    return [
        AdvisoryMatch(
            dependency=dep,
            advisory_id="CVE-2099-0001",
            aliases=(),
            summary="synthetic",
            severity="medium",
            cwe=(502,),
            fixed=("2.3.2",),
            references=(),
            source="osv-scanner",
            sources=("osv-scanner",),
        )
    ]


def _unavailable(
    _root: Path, _deps: tuple[Dependency, ...], _directory: Path
) -> list[AdvisoryMatch]:
    raise MatcherUnavailable("trivy is not installed")


def _no_network(*_args: object) -> bytes:
    raise AssertionError("the online lookup must not send a request")


def test_worked_example_matches_its_golden(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(ADAPTERS, "osv-scanner", _agreeing)
    monkeypatch.setattr(online, "default_transport", lambda: _no_network)
    graph = CallGraph(edges=(("app.handler", "serialkit.loads"),))
    (found,) = _scan(tmp_path, monkeypatch, adapters="osv-scanner", graph=graph)
    props = dict(found.properties)
    assert props["sca.reachability"] == "called"
    assert props["sca.matchers"] == "codekavach-native,osv-scanner"
    assert props["cvss31_score"] == "9.8" and props["sca.published_score"] == "3.1"
    view = {
        "rule_id": found.rule_id,
        "severity": str(found.engine_severity),
        "confidence": str(found.engine_confidence),
        "cwe": list(found.cwe),
        "location": [found.locations[0].path, found.locations[0].start_line],
        "properties": {k: v for k, v in found.properties if k != "sca.sources"},
    }
    assert_matches_golden(json.dumps(view, indent=2, sort_keys=True) + "\n", GOLDEN)


def test_an_unavailable_matcher_degrades_to_the_native_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(ADAPTERS, "osv-scanner", _agreeing)
    monkeypatch.setitem(ADAPTERS, "trivy", _unavailable)
    (found,) = _scan(tmp_path, monkeypatch, adapters="trivy")
    assert dict(found.properties)["sca.matchers"] == "codekavach-native"
    (both,) = _scan(tmp_path / "again", monkeypatch, adapters="osv-scanner,trivy")
    assert dict(both.properties)["sca.matchers"] == "codekavach-native,osv-scanner"


def test_the_online_lookup_sends_nothing_when_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(online, "default_transport", lambda: _no_network)
    monkeypatch.setattr(stage, "lookup", lambda *_a, **_k: pytest.fail("lookup called"))
    assert len(_scan(tmp_path, monkeypatch)) == 1


def test_the_online_lookup_names_only_public_components(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[tuple[str, str, bytes | None]] = []

    def transport(method: str, url: str, body: bytes | None, /) -> bytes:
        sent.append((method, url, body))
        if url.endswith("/querybatch"):
            return json.dumps({"results": [{"vulns": [{"id": ADVISORY["id"]}]}]}).encode()
        return json.dumps(ADVISORY).encode()

    monkeypatch.setattr(online, "default_transport", lambda: transport)
    found = _scan(tmp_path, monkeypatch, sca={"online_lookup": True})
    assert len(found) == 1
    assert "osv-online" in dict(found[0].properties)["sca.matchers"]
    assert sent and all("api.osv.dev" in url for _, url, _ in sent)
    wire = b"".join(body or b"" for _, _, body in sent) + "".join(u for _, u, _ in sent).encode()
    assert b"serialkit" in wire
    assert b"acme-internal-tool" not in wire
    assert b"app.py" not in wire and b"handler" not in wire
