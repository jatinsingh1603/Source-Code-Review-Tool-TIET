"""No canary of the corpus leaves the machine in a payload, at any level (E28-02, M1, I6).

The corpus is scanned at L1 to L4 on the mock provider. What leaves is searched: the sanitised
payloads and the payloads the ledger stored. At L2 and above no planted secret, personal datum
or business term may appear. At L1 redaction is the only transformation, so a business term that
is neither listed nor mined is disclosed by design; the default scan mines the words of the code
(``privacy.domain_miner``) and discloses fewer. Each secret and personal datum follows the baseline
the manifest records: a canary recorded as caught must be absent, and one recorded as missed must
still be present, so a detector fix fails this test until the manifest is updated.

Reports are not searched: their evidence is raw client code that stays on the machine by design
(``codekavach.core.models.evidence``).
"""

from dataclasses import dataclass
from pathlib import Path

import pytest

from codekavach.config import load_settings
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.ledger import open_reader
from tests.integration.test_privacy_pipeline import (
    ENV,
    Run,
    no_sockets,
    run_and_capture,
    vault_passphrase,
)
from tests.support.canary import (
    Canary,
    assert_no_canaries,
    leaks,
    load_canaries,
    materialise,
    materialised_path,
)

pytestmark = pytest.mark.privacy

__all__ = ["no_sockets", "vault_passphrase"]  # autouse fixtures of the pipeline module

LEVELS = ("L1", "L2", "L3", "L4")
CANARIES = load_canaries()
# The level contract as a table: what each kind may do in a payload at each level. At L1 the only
# transformation is redaction, so a business term in a comment, a docstring or a name is sent when
# nobody listed it and the scan does not mine it.
EXPECTED: dict[str, dict[str, str]] = {
    "L1": {"secret": "absent", "pii": "absent", "term": "present in comments, docstrings, names"},
    "L2": {"secret": "absent", "pii": "absent", "term": "absent"},
    "L3": {"secret": "absent", "pii": "absent", "term": "absent"},
    "L4": {"secret": "absent", "pii": "absent", "term": "absent"},
}
DISCLOSED_AT_L1 = frozenset({"comment", "docstring", "identifier"})
NAMED_FILE = materialised_path("javascript/{{snake-term-domain-0}}_export.js")


@pytest.fixture(scope="module")
def corpus(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return materialise(tmp_path_factory.mktemp("canary"))


@dataclass
class Scanned:
    run: Run
    artefacts: dict[str, str]


@pytest.fixture(scope="module")
def runs(corpus: Path) -> dict[str, Scanned]:
    return {level: scanned(corpus, level) for level in LEVELS}


@pytest.fixture(scope="module")
def unmined(corpus: Path) -> Scanned:
    """The corpus at L1 when the scan does not look for business words by itself."""
    return scanned(corpus, "L1", domain_miner={"apply": "off"})


def scanned(corpus: Path, level: str, **privacy: object) -> Scanned:
    """Scan at ``level`` and collect every text that left: payloads in memory and in the ledger."""
    home = f"home-{level}-{'-'.join(privacy)}"
    run = run_and_capture(corpus, home=home, overrides={"privacy": {"level": level, **privacy}})
    texts = {f"payload {n}": p.text.expose() for n, p in enumerate(run.payloads, start=1)}
    loaded = load_settings(target=corpus, env={"CODEKAVACH_HOME": str(corpus.parent / home), **ENV})
    reader = open_reader(StateLayout(run.outcome.state_dir), settings=loaded.settings)
    for record in reader.records(run.outcome.scan.id):
        stored = reader.payload_text(record.payload_hash)
        if stored is not None:
            texts[f"ledger {record.payload_hash[:12]}"] = stored.expose()
    return Scanned(run, texts)


def of(*, l1: str) -> list[Canary]:
    return [c for c in CANARIES if c.kind != "term" and c.l1 == l1]


@pytest.mark.parametrize("level", ["L1", "L2", "L3"])
def test_the_corpus_is_reviewed_so_the_search_is_not_vacuous(
    runs: dict[str, Scanned], level: str
) -> None:
    files = {"python/payout_engine.py", "javascript/settlement.js", NAMED_FILE}
    assert files <= {loc.path for c in runs[level].run.candidates for loc in c.locations}
    assert runs[level].run.payloads
    assert any(label.startswith("ledger ") for label in runs[level].artefacts)


@pytest.mark.parametrize("level", ["L2", "L3", "L4"])
def test_nothing_planted_leaves_at_l2_and_above(runs: dict[str, Scanned], level: str) -> None:
    assert set(EXPECTED[level].values()) == {"absent"}
    assert_no_canaries(runs[level].artefacts, CANARIES)


def test_at_l1_terms_in_comments_docstrings_and_names_are_sent_as_documented(
    unmined: Scanned,
) -> None:
    """The disclosure the level documentation states, made executable: it fails if L1 hides more."""
    reviewed = {loc.path for c in unmined.run.candidates for loc in c.locations}
    expected = {
        c.id
        for c in CANARIES
        if c.kind == "term"
        and c.placement in DISCLOSED_AT_L1
        and materialised_path(c.file) in reviewed
    }
    assert expected, "no business term planted where L1 discloses it"
    leaked = {canary for _, canary in leaks(unmined.artefacts, CANARIES)}
    assert sorted(expected - leaked) == [], EXPECTED["L1"]["term"]


def test_at_l1_the_default_scan_sends_fewer_business_terms(
    runs: dict[str, Scanned], unmined: Scanned
) -> None:
    default, as_written = (
        {canary for _, canary in leaks(scan.artefacts, CANARIES)} for scan in (runs["L1"], unmined)
    )
    assert default < as_written


def test_at_l1_every_caught_secret_and_personal_datum_stays_out(runs: dict[str, Scanned]) -> None:
    assert_no_canaries(runs["L1"].artefacts, of(l1="caught"))


def test_at_l1_the_recorded_misses_are_still_missed(runs: dict[str, Scanned]) -> None:
    leaked = {canary for _, canary in leaks(runs["L1"].artefacts, of(l1="missed"))}
    fixed = sorted({c.id for c in of(l1="missed")} - leaked)
    assert not fixed, f"now caught at L1, set l1: caught in the manifest: {fixed}"
