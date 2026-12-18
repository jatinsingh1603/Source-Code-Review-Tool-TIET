"""Range outcomes, recomputed severity, the CVSS fallback chain and exploitation data (E19-02)."""

import json
from pathlib import Path

import pytest

from codekavach.analysis.sca.advisories import (
    AFFECTED,
    NOT_AFFECTED,
    UNKNOWN,
    AdvisoryMatch,
    Mirror,
    UnknownMatch,
    evaluate,
    match,
    severity_band,
)
from codekavach.analysis.sca.enrich import CvssChain, Enricher, ExploitIndex, priority_key
from codekavach.analysis.sca.model import Dependency, make_purl
from codekavach.analysis.sca.reach import ReachIndex
from codekavach.analysis.sca.reconcile import agreement_bonus, reconcile
from codekavach.analysis.sca.stage import build_candidates
from codekavach.core.models import Candidate, Confidence

CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N"  # 4.6
LOW = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"  # 1.8


def _dep(name: str = "demo", version: str = "1.0", eco: str = "PyPI") -> Dependency:
    return Dependency(
        purl=make_purl(eco, name, version),
        name=name,
        version=version,
        ecosystem=eco,
        resolved_from="requirements.txt",
    )


def _record(ident: str, name: str = "demo", **extra: object) -> dict[str, object]:
    affected = {
        "package": {"ecosystem": "PyPI", "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.0"}]}],
    }
    return {"id": ident, "affected": [affected], **extra}


def _props(candidate: Candidate) -> dict[str, str]:
    return dict(candidate.properties)


# --- range outcomes -------------------------------------------------------------------------


def test_an_unparseable_version_is_unknown_not_dropped() -> None:
    entry = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}]}]}
    status, _, reason = evaluate("PyPI", "not a version!", entry)
    assert status == UNKNOWN and "does not parse" in reason


def test_commit_ranges_alone_are_unknown_and_an_enumerated_list_decides() -> None:
    git_only = {"ranges": [{"type": "GIT", "events": [{"introduced": "abc123"}]}]}
    assert evaluate("PyPI", "1.0", git_only)[0] == UNKNOWN
    listed = {**git_only, "versions": ["1.0"]}
    assert evaluate("PyPI", "1.0", listed)[0] == AFFECTED
    assert evaluate("PyPI", "1.1", listed)[0] == NOT_AFFECTED  # the list is the full set


@pytest.mark.parametrize(
    ("version", "status"),
    [("1.9", NOT_AFFECTED), ("2.0.0", AFFECTED), ("2.3.1", AFFECTED), ("2.3.2", NOT_AFFECTED)],
)
def test_introduced_and_fixed_bound_the_range(version: str, status: str) -> None:
    entry = {
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.3.2"}]}]
    }
    assert evaluate("PyPI", version, entry)[0] == status


def test_last_affected_is_inclusive() -> None:
    entry = {
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.4.0"}]}]
    }
    assert evaluate("npm", "1.4.0", entry)[0] == AFFECTED
    assert evaluate("npm", "1.4.1", entry)[0] == NOT_AFFECTED


def test_match_records_unknown_outcomes_for_the_run() -> None:
    mirror = Mirror()
    git = {
        "package": {"ecosystem": "PyPI", "name": "demo"},
        "ranges": [{"type": "GIT", "events": [{"introduced": "a"}]}],
    }
    mirror.add({"id": "OSV-GIT", "affected": [git]})
    unknown: list[UnknownMatch] = []
    assert match([_dep()], mirror, unknown) == []
    assert [(u.advisory_id, u.purl) for u in unknown] == [("OSV-GIT", "pkg:pypi/demo@1.0")]


# --- severity -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (9.8, "critical"),
        (9.0, "critical"),
        (7.0, "high"),
        (4.0, "medium"),
        (0.1, "low"),
        (0.0, "info"),
    ],
)
def test_severity_bands(score: float, band: str) -> None:
    assert severity_band(score) == band


def test_severity_is_recomputed_from_the_vector_not_the_published_score() -> None:
    mirror = Mirror()
    mirror.add(
        _record(
            "OSV-WRONG",
            severity=[{"type": "CVSS_V3", "score": CRITICAL}],
            database_specific={"severity": "LOW", "cvss_score": 2.0},
        )
    )
    (found,) = match([_dep()], mirror)
    assert found.severity == "critical"
    assert found.severity_basis == "cvss31-recomputed"
    assert found.cvss_score == pytest.approx(9.8)
    assert found.published_score == pytest.approx(2.0)


def test_without_a_vector_the_severity_word_is_used_and_said_so() -> None:
    mirror = Mirror()
    mirror.add(_record("OSV-WORD", database_specific={"severity": "HIGH"}))
    (found,) = match([_dep()], mirror)
    assert (found.severity, found.severity_basis, found.cvss_score) == (
        "high",
        "advisory-severity-word",
        None,
    )


# --- the CVSS fallback chain ----------------------------------------------------------------


def _vectors(directory: Path, step: str, date: str, vectors: dict[str, str]) -> None:
    (directory / "cvss").mkdir(parents=True, exist_ok=True)
    payload = {"snapshot_date": date, "vectors": vectors}
    (directory / "cvss" / f"{step}.json").write_text(json.dumps(payload), "utf-8")


def test_the_chain_prefers_nvd(tmp_path: Path) -> None:
    _vectors(tmp_path, "nvd", "2026-12-01", {"CVE-2026-0001": CRITICAL})
    _vectors(tmp_path, "cna", "2026-12-02", {"CVE-2026-0001": LOW})
    choice = CvssChain(tmp_path).choose("CVE-2026-0001", MEDIUM, "GHSA-aaaa-bbbb-cccc")
    assert (choice.step, choice.score, choice.provenance.snapshot_date) == (
        "nvd",
        9.8,
        "2026-12-01",
    )
    assert "fallback" not in choice.provenance.confidence_note


def test_the_chain_falls_back_when_the_primary_is_missing(tmp_path: Path) -> None:
    _vectors(tmp_path, "cna", "2026-12-02", {"CVE-2026-0002": MEDIUM})
    choice = CvssChain(tmp_path).choose("CVE-2026-0002", CRITICAL, "GHSA-aaaa-bbbb-cccc")
    assert choice.step == "cna" and choice.score == pytest.approx(4.6)
    assert "fallback after: nvd snapshot absent" in choice.provenance.confidence_note


def test_the_chain_ends_at_the_advisory_and_then_at_nothing(tmp_path: Path) -> None:
    chain = CvssChain(tmp_path)
    ghsa = chain.choose("CVE-2026-0003", MEDIUM, "PYSEC-1", ("GHSA-x",), "2026-11-30")
    assert (ghsa.step, ghsa.provenance.snapshot_date) == ("ghsa", "2026-11-30")
    assert "nvd snapshot absent" in ghsa.provenance.confidence_note
    nothing = chain.choose(None, None, "OSV-1")
    assert nothing.score is None and nothing.step == "none"
    assert nothing.provenance.render().startswith("source=advisory; snapshot_date=none;")


def test_invalid_vectors_and_non_cve_keys_are_ignored(tmp_path: Path) -> None:
    _vectors(
        tmp_path, "nvd", "2026-12-01", {"CVE-2026-0004": "CVSS:3.1/AV:Q", "not-a-cve": CRITICAL}
    )
    choice = CvssChain(tmp_path).choose("CVE-2026-0004", None, "OSV-1")
    assert choice.score is None


# --- exploitation data ----------------------------------------------------------------------


def test_exploit_index_reads_metadata_only(tmp_path: Path) -> None:
    csv_text = (
        "id,file,description,date_published,author,type,platform,port,date_added,date_updated,"
        "verified,codes\n"
        "50001,exploits/python/webapps/50001.py,synthetic,2026-10-01,x,webapps,python,,,,1,"
        "CVE-2026-0001;OSVDB-1\n"
        "50002,exploits/linux/local/50002.c,synthetic,2026-11-15,x,local,linux,,,,0,CVE-2026-0001\n"
        "bogus,exploits/x,synthetic,2027-01-01,x,local,linux,,,,0,CVE-2026-0001\n"
    )
    (tmp_path / "files_exploits.csv").write_text(csv_text, "utf-8")
    (tmp_path / "exploits").mkdir()
    index = ExploitIndex(tmp_path)
    found = index.exploits("CVE-2026-0001")
    assert [(e.edb_id, e.verified) for e in found] == [("50001", True), ("50002", False)]
    assert index.snapshot == "2026-11-15"
    assert not any(hasattr(e, "file") for e in found)
    assert ExploitIndex(None).exploits("CVE-2026-0001") == []


def test_kev_and_epss_provenance_say_when_a_snapshot_is_missing(tmp_path: Path) -> None:
    empty = Enricher(tmp_path)
    assert empty.kev_provenance().snapshot_date == "none"
    assert "unavailable" in empty.epss_provenance().confidence_note
    (tmp_path / "kev.json").write_text(
        json.dumps({"dateReleased": "2026-12-10T00:00:00Z", "vulnerabilities": []}), "utf-8"
    )
    (tmp_path / "epss.csv").write_text(
        "#model_version:v2025,score_date:2026-12-11T00:00:00Z\ncve,epss,percentile\n"
        "CVE-2026-0001,0.5,0.9\n",
        "utf-8",
    )
    loaded = Enricher(tmp_path)
    assert loaded.kev_provenance().snapshot_date == "2026-12-10"
    assert loaded.epss_provenance().snapshot_date == "2026-12-11"


def test_priority_orders_kev_then_epss_then_cvss() -> None:
    keys = {
        "kev-low": priority_key(True, 0.01, 3.0),
        "epss-high": priority_key(False, 0.9, 5.0),
        "epss-low": priority_key(False, 0.1, 9.8),
        "no-epss": priority_key(False, None, 10.0),
    }
    assert sorted(keys, key=keys.__getitem__) == ["kev-low", "epss-high", "epss-low", "no-epss"]


# --- reconciliation -------------------------------------------------------------------------


def _row(
    dep: Dependency, ident: str, aliases: tuple[str, ...], source: str, severity: str
) -> AdvisoryMatch:
    return AdvisoryMatch(
        dependency=dep,
        advisory_id=ident,
        aliases=aliases,
        summary="s",
        severity=severity,
        cwe=(),
        fixed=(),
        references=(),
        source=source,
        sources=(source,),
    )


def test_partial_agreement_keeps_the_native_severity_and_single_finds() -> None:
    dep = _dep()
    native = [_row(dep, "GHSA-1", ("CVE-2026-0001",), "codekavach-native", "critical")]
    trivy = [
        _row(dep, "CVE-2026-0001", (), "trivy", "low"),
        _row(dep, "CVE-2026-0009", (), "trivy", "medium"),
    ]
    merged = {m.advisory_id: m for m in reconcile(native, trivy)}
    assert merged["GHSA-1"].severity == "critical"
    assert merged["GHSA-1"].sources == ("codekavach-native", "trivy")
    assert agreement_bonus(merged["GHSA-1"])
    assert not agreement_bonus(merged["CVE-2026-0009"])


def test_agreement_raises_confidence_one_step_and_one_matcher_does_not(tmp_path: Path) -> None:
    dep = _dep()
    alone = build_candidates(
        [_row(dep, "GHSA-1", (), "codekavach-native", "high")],
        ReachIndex(),
        Enricher(tmp_path),
        ["seed"],
    )
    agreed = build_candidates(
        reconcile(
            [_row(dep, "GHSA-1", ("CVE-2026-0001",), "codekavach-native", "high")],
            [_row(dep, "CVE-2026-0001", (), "trivy", "high")],
        ),
        ReachIndex(),
        Enricher(tmp_path),
        ["seed"],
    )
    assert alone[0].engine_confidence == Confidence.MEDIUM
    assert agreed[0].engine_confidence == Confidence.HIGH


# --- candidate properties and order ---------------------------------------------------------


def test_candidates_carry_provenance_and_come_out_in_priority_order(tmp_path: Path) -> None:
    _vectors(tmp_path, "nvd", "2026-12-01", {"CVE-2026-0002": CRITICAL})
    (tmp_path / "kev.json").write_text(
        json.dumps(
            {
                "dateReleased": "2026-12-10",
                "vulnerabilities": [{"cveID": "CVE-2026-0001", "dateAdded": "2026-12-09"}],
            }
        ),
        "utf-8",
    )
    rows = [
        _row(_dep("alpha"), "GHSA-a", ("CVE-2026-0002",), "codekavach-native", "low"),
        _row(_dep("beta"), "GHSA-b", ("CVE-2026-0001",), "codekavach-native", "low"),
    ]
    built = build_candidates(
        rows, ReachIndex(), Enricher(tmp_path), ["seed"], chain=CvssChain(tmp_path)
    )
    assert [_props(c)["sca.package"] for c in built] == ["beta", "alpha"]
    alpha = _props(built[1])
    assert alpha["sca.severity_basis"] == "cvss31-recomputed:nvd"
    assert alpha["cvss31_score"] == "9.8"
    assert alpha["sca.cvss.provenance"].startswith("source=nvd; snapshot_date=2026-12-01;")
    assert str(built[1].engine_severity) == "critical"
    beta = _props(built[0])
    assert beta["sca.kev"] == "CVE-2026-0001"
    assert beta["sca.kev.provenance"].startswith("source=cisa-kev; snapshot_date=2026-12-10;")
    assert "snapshot_date=none" in beta["sca.exploit.provenance"]
    assert all(len(c.properties) <= 32 for c in built)


def test_the_import_site_is_the_line_of_the_import_statement() -> None:
    index = ReachIndex()
    index.add_file("a.py", "python", '"""Doc."""\n\nimport os\n\n\nfrom serialkit import loads\n')
    reach = index.reach(_dep("serialkit"))
    assert (reach.status, reach.path, reach.line) == ("imported", "a.py", 6)
