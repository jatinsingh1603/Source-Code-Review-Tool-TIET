"""The CWE knowledge base and compliance tables under data/ load and cover what we emit."""

import json
import re
from pathlib import Path
from typing import get_args

import pytest
import yaml

from codekavach.config.models.risk import RiskTaxonomySettings
from codekavach.core.cwe import default_data_dir
from codekavach.risk.cvss.v4 import Cvss4Vector
from codekavach.risk.cvss.v31 import Cvss31Vector
from codekavach.risk.taxonomy.loader import (
    FALLBACK_FAMILY,
    Editions,
    KnowledgeBase,
    KnowledgeBaseError,
    load_knowledge_base,
    owasp_editions,
    parse_knowledge_base,
)
from tests.support.perf import assert_within_budget, measure

DATA = default_data_dir()
RULES = Path(__file__).resolve().parents[3] / "rules"

# The published lists, read on https://cwe.mitre.org/top25/archive/ on 2026-12-24.
TOP25 = {
    "2024": (79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269, 502, 200, 863,
             918, 119, 476, 798, 190, 400, 306),
    "2025": (79, 89, 352, 862, 787, 22, 416, 125, 78, 94, 120, 434, 476, 121, 502, 122, 863, 20,
             284, 200, 306, 918, 77, 639, 770),
    "2026": (79, 78, 89, 306, 284, 94, 22, 502, 416, 862, 20, 787, 918, 287, 434, 122, 288, 269,
             121, 125, 200, 863, 693, 77, 98),
}  # fmt: skip


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return parse_knowledge_base(DATA)


def _rule_cwes() -> set[int]:
    found: set[int] = set()
    for path in RULES.rglob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        for block in re.findall(r"cwe:\s*\n((?:\s+-\s*\S+\n)+)|cwe:\s*\[([^\]]*)\]", text):
            found.update(int(n) for n in re.findall(r"\d+", block[0] or block[1]))
    return found


def test_tables_load_and_cross_check(kb: KnowledgeBase) -> None:
    assert kb.catalogue_version
    assert FALLBACK_FAMILY in kb.families
    assert len(kb.weaknesses) >= 60
    for family in kb.families.values():
        assert Cvss4Vector.parse(family.cvss4).score() > 0
        assert Cvss31Vector.parse(family.cvss31).base_score() > 0
        assert family.remediation
        assert all(ref.url and ref.url.startswith("https://") for ref in family.references)


@pytest.mark.parametrize("year", sorted(TOP25))
def test_the_top25_ranks_are_those_of_the_published_list(year: str) -> None:
    base = parse_knowledge_base(DATA, Editions(cwe_top25=year))
    assert base.top25_version == year
    assert tuple(entry.id for entry in base.top25_ranks()) == TOP25[year]
    assert [entry.top25 for entry in base.top25_ranks()] == list(range(1, 26))


def test_the_settings_offer_every_shipped_edition_and_default_to_the_newest(
    kb: KnowledgeBase,
) -> None:
    fields = RiskTaxonomySettings.model_fields
    release = json.loads((DATA / "cwe" / "mitre.json").read_text(encoding="utf-8"))
    assert set(get_args(fields["owasp_edition"].annotation)) == set(owasp_editions(DATA))
    assert set(get_args(fields["cwe_top25_edition"].annotation)) == set(release["top25"])
    chosen = RiskTaxonomySettings()
    assert (chosen.owasp_edition, chosen.cwe_top25_edition) == (
        kb.owasp_version,
        kb.top25_version,
    )


def test_an_edition_that_is_not_shipped_is_refused() -> None:
    for editions in (Editions(owasp_top10="2017"), Editions(cwe_top25="2019")):
        with pytest.raises(KnowledgeBaseError):
            parse_knowledge_base(DATA, editions)


@pytest.mark.perf
def test_the_tables_load_within_the_budget_of_a_command() -> None:
    assert_within_budget(measure(lambda: parse_knowledge_base(DATA)), 0.3, label="tables")


def test_every_emitted_cwe_is_known(kb: KnowledgeBase) -> None:
    emitted = _rule_cwes() | {22, 78, 79, 89, 327, 329, 502, 639, 862, 918}
    missing = sorted(cwe for cwe in emitted if cwe not in kb.weaknesses)
    assert not missing, f"add these CWEs to data/cwe/catalogue.yaml: {missing}"


def test_every_owasp_category_has_a_cwe(kb: KnowledgeBase) -> None:
    used = {entry.owasp for entry in kb.weaknesses.values() if entry.owasp}
    assert used == set(kb.owasp)


def test_every_table_has_sources_and_frameworks_cite_them(kb: KnowledgeBase) -> None:
    sources = yaml.safe_load((DATA / "SOURCES.yaml").read_text(encoding="utf-8"))
    tables = set(sources["tables"])
    on_disk = {
        path.relative_to(DATA.parent).as_posix()
        for path in (*DATA.rglob("*.yaml"), *DATA.rglob("*.json"))
        if path.name != "SOURCES.yaml" and "risk" not in path.parts
    }
    assert on_disk <= tables
    for cited in sources["tables"].values():
        assert set(cited) <= set(kb.sources)
    assert {"pci-dss", "iso27001", "nist-ssdf", "rbi", "sebi", "cert-in"} <= set(kb.frameworks)


def test_controls_include_baseline_and_family(kb: KnowledgeBase) -> None:
    controls = kb.controls_for(kb.family_for((89,)))
    pairs = {(c.framework, c.id) for c in controls}
    assert ("pci-dss", "6.2.4") in pairs
    assert ("iso27001", "A.8.28") in pairs
    assert len(pairs) == len(controls)
    secrets = {(c.framework, c.id) for c in kb.controls_for(kb.family_for((798,)))}
    assert ("pci-dss", "8.6.2") in secrets


def test_unknown_cwe_falls_back(kb: KnowledgeBase) -> None:
    assert kb.family_for((99999,)).key == FALLBACK_FAMILY
    assert kb.primary((99999, 89)) is not None


def test_broken_table_is_reported(tmp_path: Path) -> None:
    with pytest.raises(KnowledgeBaseError):
        parse_knowledge_base(tmp_path)
    assert load_knowledge_base(tmp_path) is None


def test_abstractions_match_the_mitre_entries(kb: KnowledgeBase) -> None:
    # CWE-539 is a Variant and CWE-829 a Base in the MITRE list; both were recorded one level up.
    assert kb.weaknesses[539].abstraction == "variant"
    assert kb.weaknesses[829].abstraction == "base"


@pytest.mark.parametrize(
    ("cwe", "expected", "family_only"),
    [
        (90, "LDAP", "cursor.execute"),
        (643, "XPath", "cursor.execute"),
        (208, "constant-time", "AES-GCM"),
        (319, "TLS", "AES-GCM"),
    ],
)
def test_remediation_fits_the_weakness_not_only_its_family(
    kb: KnowledgeBase, cwe: int, expected: str, family_only: str
) -> None:
    # LDAP and XPath injection used to get SQL advice, and timing or cleartext-transport
    # weaknesses the cipher-choice advice of their family.
    remediation = kb.weaknesses[cwe].remediation
    assert remediation is not None
    assert expected in remediation
    assert family_only not in remediation
