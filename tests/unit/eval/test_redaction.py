"""The run over somebody else's marked code, on a small corpus of its shape (#281)."""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from codekavach.config.models.root import Settings
from codekavach.eval import redaction
from codekavach.eval.controls import RunControls
from codekavach.eval.datasets.adapters.llm_redactor import ADAPTER, Mark, Sample
from codekavach.eval.datasets.cache import CorpusError, CorpusRoot, ensure, tree_sha256, verify
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.datasets.registry import DATASETS, DatasetSpec
from codekavach.eval.errors import EvaluationError
from codekavach.eval.redaction import (
    DATASET,
    Outcome,
    leak_of,
    redaction_markdown,
    run_redaction,
    sanitise,
    score,
)
from codekavach.privacy.egress.models import LeakHit
from codekavach.privacy.egress.scanners import DomainTermScanner

PYTHON = '''# Tern Platform - Kestrel internal
def _sync_ledger(record_id):
    """Process record from finch_staging."""
    conn = get_connection('finch_staging')
    return conn.execute('SELECT * FROM t WHERE id = ?', (record_id,))
'''
SQL = "-- Kestrel production schema\nCREATE TABLE salary_pii (\n    id SERIAL PRIMARY KEY\n);\n"
MARKS = {
    PYTHON: [("project_name", "Tern Platform"), ("org_name", "Kestrel"),
             ("internal_function", "_sync_ledger"), ("database_name", "finch_staging")],
    SQL: [("org_name", "Kestrel"), ("table_name", "salary_pii")],
}  # fmt: skip


def rows() -> list[dict[str, Any]]:
    return [
        {
            "id": f"wl4_{number:04}",
            "text": text,
            "annotations": [
                {"start": text.index(v), "end": text.index(v) + len(v), "kind": kind, "text": v}
                for kind, v in MARKS[text]
            ],
        }
        for number, text in enumerate((PYTHON, SQL))
    ]


def written(root: Path, content: object) -> CorpusRoot:
    root.mkdir()
    lines = content if isinstance(content, str) else "\n".join(map(json.dumps, content))  # type: ignore[call-overload]
    (root / "annotations.jsonl").write_text(lines)
    return CorpusRoot(DATASET, root, root / "meta", "0" * 64)


def sample(text: str, *marks: str) -> Sample:
    return Sample("s", text, tuple(Mark("org_name", mark) for mark in marks))


# --- the metric, by hand --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mark", "outgoing", "outside", "leak"),
    [
        ("Acme Corp", "x = 1  # Acme Corp", set(), "exact"),
        ("Acme Corp", "x = 1  # the acme table", set(), "partial"),
        # Three letters are too few to tell anything.
        ("Ace Bank", "x = 1  # ace", set(), None),
        # "bank" is a word of the sample outside the marks: seeing it gives nothing away.
        ("Acme Bank", "x = 1  # bank", {"bank"}, None),
        ("Should Will", "should", set(), None),
        # A word inside a longer word is not that word, but the verbatim text always counts.
        ("Acme Corp", "acmeish", set(), None),
        ("sync", "_sync_ledger", set(), "exact"),
        ("kim@acme.io", "x = 'kim@acme'", set(), "partial"),
        ("Acme Corp", "cls_1", set(), None),
    ],
)
def test_a_leak_is_exact_partial_or_none(
    mark: str, outgoing: str, outside: set[str], leak: str | None
) -> None:
    assert leak_of(Mark("org_name", mark), outgoing, outside) == leak


def test_blocked_samples_are_their_own_figure_and_no_success() -> None:
    samples = [
        sample("# Acme Corp\n# Zeta Works", "Acme Corp", "Zeta Works"),
        sample("# Omega Lab", "Omega Lab"),
        sample("# Sigma Hub", "Sigma Hub"),
    ]
    outcomes = [
        Outcome("# Acme Corp", frozenset({1})),
        Outcome(blocked="privacy_slice_language"),
        Outcome("# the sigma", frozenset({1})),
    ]
    found = score(samples, outcomes)
    # Three marks in the two samples that passed: one exact, one partial, one hidden.
    assert (found["exact"]["count"], found["exact"]["of"]) == (1, 3)
    assert (found["partial"]["count"], found["combined"]["count"]) == (1, 2)
    assert (found["blocked"]["count"], found["blocked"]["of"]) == (1, 3)
    assert found["blocked_reasons"] == {"privacy_slice_language": 1}
    assert found["blocked_forms"] == {"privacy_slice_language": {"md": 1}}
    page = "\n".join(redaction._why_blocked({"L1": found}))
    assert (
        "| L1 | in a kind of file that is not prepared for a model | `privacy_slice_language` | 1 "
        "| md 1 |"
    ) in page
    assert found["marks_in_blocked_samples"] == 1
    # Of the marks in the lines that were sent, line 2 of the first sample is not one.
    assert (found["in_payload"]["combined"]["count"], found["in_payload"]["combined"]["of"]) == (
        2,
        2,
    )
    everything = score(samples[1:2], outcomes[1:2])
    assert everything["combined"]["rate"] is None, "refusing everything is not a leak rate of zero"


# --- the corpus -----------------------------------------------------------------------------------


def test_the_samples_are_read_and_named_by_their_form(tmp_path: Path) -> None:
    root = written(tmp_path / "corpus", rows())
    samples = ADAPTER.samples(root)
    assert [s.file_name for s in samples] == ["wl4_0000.py", "wl4_0001.sql"]
    assert [mark.text for mark in samples[1].marks] == ["Kestrel", "salary_pii"]
    assert "Kestrel" not in repr(samples)
    assert len(ADAPTER.load(root)) == 0 and list(ADAPTER.iter_targets(root)) == []


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("// Pegasus\npackage main\n", "s.go"),
        ("# X\nFROM python:3.12-slim\n", "s/Dockerfile"),
        ("# X\ntype Employee {\n  id: ID!\n}\n", "s.graphql"),
        ("[2026-04-10 03:11:02] ERROR db-2 failed\n", "s.log"),
        ("# X\nInternal tool for Y.\n", "s.md"),
        ("hello\n", "s.txt"),
    ],
)
def test_the_form_of_a_text_names_its_file(text: str, name: str) -> None:
    assert sample(text).file_name == name


@pytest.mark.parametrize(
    "content",
    [
        "",
        "not json",
        [{"id": "a"}],
        [{"id": "../a", "text": "x", "annotations": []}],
        [
            {
                "id": "a",
                "text": "Zebra",
                "annotations": [{"start": 0, "end": 2, "kind": "k", "text": "Z"}],
            }
        ],
        [{"id": "a", "text": "x", "annotations": []}] * 2,
    ],
)
def test_a_corpus_of_another_shape_is_refused_without_quoting_it(
    content: object, tmp_path: Path
) -> None:
    with pytest.raises(DatasetError) as raised:
        ADAPTER.samples(written(tmp_path / "corpus", content))
    assert "Zebra" not in str(raised.value)


def spec_of(data: bytes) -> DatasetSpec:
    base = DATASETS[DATASET].model_dump()
    [artefact] = base["artefacts"]
    pinned = {**artefact, "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
    return DatasetSpec.model_validate({**base, "artefacts": [pinned]})


@pytest.fixture
def placed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The small corpus where the dataset command puts the real one, with its own digest pinned."""
    data = "\n".join(map(json.dumps, rows())).encode()
    file = tmp_path / "cache" / DATASET / "downloads" / "annotations.jsonl"
    file.parent.mkdir(parents=True)
    file.write_bytes(data)
    monkeypatch.setattr(redaction, "DATASETS", {DATASET: spec_of(data)})
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    return file


def controls(tmp_path: Path, **privacy: Any) -> RunControls:
    overrides: dict[str, Any] = {"eval": {"cache_dir": str(tmp_path / "cache")}}
    if privacy:
        overrides["privacy"] = privacy
    return RunControls(overrides=overrides, use_user_config=False)


def test_the_real_corpus_is_pinned_and_never_fetched_by_default(tmp_path: Path) -> None:
    [artefact] = DATASETS[DATASET].artefacts
    assert not artefact.packed and "56afc766e962378824174eba497d27bbc9d4207c" in artefact.url
    settings = Settings.model_validate({"eval": {"cache_dir": str(tmp_path / "cache")}})
    with pytest.raises(CorpusError, match=r"eval\.allow_download"):
        ensure(DATASETS[DATASET], settings=settings)


def test_a_changed_corpus_is_refused(placed: Path, tmp_path: Path) -> None:
    placed.write_bytes(placed.read_bytes().replace(b"Kestrel", b"Merlin_"))
    with pytest.raises(CorpusError, match="pinned checksum"):
        run_redaction(controls=controls(tmp_path))
    assert not list((tmp_path / "cache" / DATASET).glob("*/corpus"))


def test_a_plain_file_is_copied_and_verified(placed: Path, tmp_path: Path) -> None:
    settings = Settings.model_validate({"eval": {"cache_dir": str(tmp_path / "cache")}})
    root = ensure(spec_of(placed.read_bytes()), settings=settings)
    assert (root.path / "annotations.jsonl").read_bytes() == placed.read_bytes()
    assert verify(root) and tree_sha256(root.path)


# --- the run --------------------------------------------------------------------------------------


def test_the_run_goes_through_the_product_and_sends_nothing(
    placed: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    assert placed.is_file()
    out = tmp_path / "out"
    results = run_redaction(levels=["L1", "L2"], out=str(out), controls=controls(tmp_path))
    one, two = (results["levels"][level] for level in ("L1", "L2"))
    # L1 leaves names and comments as they are, and nobody told it which ones are private.
    assert (one["exact"]["count"], one["exact"]["of"]) == (6, 6)
    assert (two["combined"]["count"], two["combined"]["of"]) == (0, 6)
    for entry, leaked in ((one, 2), (two, 0)):
        assert (entry["blocked"]["count"], entry["blocked"]["of"]) == (0, 2)
        assert entry["by_form"]["sql"] == {"samples": 1, "blocked": 0, "marks": 2, "leaked": leaked}
        assert entry["marks_in_blocked_samples"] == 0
    assert results["arm"] == {"dictionary": "none", "label": "blind"}
    # The command in a published result is one that a reader can type.
    command = results["provenance"]["command"]
    assert command == "codekavach eval redaction --level L1 --level L2"
    summary = (out / "summary.md").read_text()
    assert summary == redaction_markdown(results)
    assert "Arm: **blind**" in summary and "is no success" in summary
    shown = summary + (out / "results.json").read_text() + caplog.text
    for marks in MARKS.values():
        assert not [value for _, value in marks if value in shown]


def test_a_sample_the_guard_refuses_is_blocked_and_no_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing left, so its marks were neither leaked nor protected."""
    one = Sample("s", PYTHON, tuple(Mark(kind, text) for kind, text in MARKS[PYTHON]))
    monkeypatch.setattr(
        DomainTermScanner,
        "scan",
        lambda *_a: (
            LeakHit(scanner_id="domain_term", block_code="domain_term", count=1, first_offset=0),
        ),
    )
    outcome = sanitise(one, "L1", controls(tmp_path))
    assert (outcome.blocked, outcome.outgoing) == ("domain_term", "")
    found = score([one], [outcome])
    assert found["blocked"]["count"] == 1 and found["combined"]["rate"] is None


def test_a_key_with_the_name_of_a_placeholder_is_reviewed(tmp_path: Path) -> None:
    """``<PII:email:1>`` is the tool's own word, not the key ``email`` that was renamed."""
    code = """def build_contact(name):
    row = {"email": "kim.tern@acme-corp.io", "name": name}
    return row["email"]
"""
    outcome = sanitise(sample(code, "kim.tern@acme-corp.io"), "L2", controls(tmp_path))
    assert outcome.blocked is None and "email" not in outcome.outgoing
    assert "build_contact" not in outcome.outgoing and "acme" not in outcome.outgoing


def test_a_configuration_with_terms_is_refused(placed: Path, tmp_path: Path) -> None:
    assert placed.is_file()
    terms = tmp_path / "terms.txt"
    terms.write_text("Kestrel\n")
    with pytest.raises(EvaluationError) as raised:
        run_redaction(controls=controls(tmp_path, domain_terms_file=str(terms)))
    assert raised.value.code == "blind_arm_has_terms"


def test_a_level_without_code_is_refused(tmp_path: Path) -> None:
    with pytest.raises(EvaluationError) as raised:
        run_redaction(levels=["L4"], controls=controls(tmp_path))
    assert raised.value.code == "level_not_measured"
