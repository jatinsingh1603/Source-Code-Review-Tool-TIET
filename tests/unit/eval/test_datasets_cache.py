"""The corpus cache: in-repo fixtures, refused downloads, pinned archives and the truth cache."""

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from codekavach.config.models.root import Settings
from codekavach.eval.datasets import cache
from codekavach.eval.datasets.__main__ import run
from codekavach.eval.datasets.cache import CorpusError, ensure, load_truth, tree_sha256, verify
from codekavach.eval.datasets.layouts import Dataset, load_dataset
from codekavach.eval.datasets.registry import DATASETS, DatasetSpec

REPO = Path(__file__).resolve().parents[3]
TRUTH = {
    "name": "two-file",
    "synthetic": True,
    "vulnerabilities": [{"id": "V1", "cwe": 89, "file": "app/db.py", "line": 4}],
    "negatives": [{"id": "S1", "cwe": 89, "file": "app/safe.py", "line": 2}],
}


def _settings(tmp_path: Path, **eval_fields: object) -> Settings:
    return Settings.model_validate({"eval": {"cache_dir": str(tmp_path / "cache"), **eval_fields}})


def _archive(tmp_path: Path) -> tuple[bytes, str]:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("corpus-1/ground-truth.json", json.dumps(TRUTH))
        bundle.writestr("corpus-1/app/db.py", "import sqlite3\n\n\ndef q(x):\n    return x\n")
        bundle.writestr("corpus-1/app/safe.py", "def q(x):\n    return x\n")
    data = buffer.getvalue()
    return data, hashlib.sha256(data).hexdigest()


def _spec(sha: str, size: int) -> DatasetSpec:
    base = DATASETS["owasp-benchmark-python"].model_dump()
    base.update(
        id="two-file",
        artefacts=[
            {
                "url": "https://example.invalid/two-file.zip",
                "sha256": sha,
                "size_bytes": size,
                "member_prefix": "corpus-1",
            }
        ],
    )
    return DatasetSpec.model_validate(base)


def _place(tmp_path: Path, data: bytes) -> Path:
    downloads = tmp_path / "cache" / "two-file" / "downloads"
    downloads.mkdir(parents=True)
    (downloads / "two-file.zip").write_bytes(data)
    return downloads


def test_kavachbank_resolves_from_the_checkout_and_records_its_source(tmp_path: Path) -> None:
    root = ensure(DATASETS["kavachbank"], settings=_settings(tmp_path), repo_root=REPO)
    assert root.path == (REPO / "fixtures" / "kavachbank").resolve()
    source = json.loads(root.source_file.read_text(encoding="utf-8"))
    assert source["sha256"] == root.sha256 == tree_sha256(root.path)
    assert source["dataset"] == "kavachbank"
    assert "SPDX-License-Identifier: MIT" in root.licence_file.read_text(encoding="utf-8")
    assert root.meta.parent == tmp_path / "cache" / "kavachbank"
    assert verify(root)


def test_kavachbank_ground_truth_keeps_every_planted_vulnerability(tmp_path: Path) -> None:
    root = ensure(DATASETS["kavachbank"], settings=_settings(tmp_path), repo_root=REPO)
    truth = load_truth(root)
    vulnerable = [item for item in truth.items if item.label == "vulnerable"]
    assert vulnerable
    assert all(item.dataset == "kavachbank" and item.cwe for item in vulnerable)
    assert all(item.region is None or item.region.start_line > 0 for item in vulnerable)
    assert (root.meta / cache.TRUTH_CACHE).is_file()


def test_a_download_is_refused_by_default_with_the_setting_named(tmp_path: Path) -> None:
    with pytest.raises(CorpusError, match=r"eval\.allow_download"):
        ensure(DATASETS["owasp-benchmark-python"], settings=_settings(tmp_path))
    assert not (tmp_path / "cache" / "owasp-benchmark-python").exists()


def test_offline_only_and_a_missing_pin_are_named_in_turn(tmp_path: Path) -> None:
    spec = DATASETS["owasp-benchmark-python"]
    with pytest.raises(CorpusError, match=r"eval\.offline_only"):
        ensure(spec, settings=_settings(tmp_path, allow_download=True))
    with pytest.raises(CorpusError, match="no pinned archive checksum"):
        ensure(spec, settings=_settings(tmp_path, allow_download=True, offline_only=False))


def test_with_every_switch_on_a_host_outside_the_allow_list_is_still_refused(
    tmp_path: Path,
) -> None:
    data, sha = _archive(tmp_path)
    settings = _settings(tmp_path, allow_download=True, offline_only=False)
    with pytest.raises(CorpusError, match=r"not in eval\.download_hosts"):
        ensure(_spec(sha, len(data)), settings=settings)


def test_secretbench_names_its_agreement_and_writes_nothing(tmp_path: Path) -> None:
    with pytest.raises(CorpusError, match="access-controlled"):
        ensure(DATASETS["secretbench"], settings=_settings(tmp_path))
    assert not (tmp_path / "cache").exists()


def test_a_placed_archive_is_verified_unpacked_and_cached(tmp_path: Path) -> None:
    data, sha = _archive(tmp_path)
    _place(tmp_path, data)
    root = ensure(_spec(sha, len(data)), settings=_settings(tmp_path))
    assert (root.path / "app" / "db.py").is_file()
    assert root.path == root.meta / "corpus"
    assert verify(root)
    truth = load_truth(root)
    assert [item.label for item in truth.items] == ["vulnerable", "safe"]
    assert truth.items[0].region is not None and truth.items[0].region.start_line == 4
    again = ensure(_spec(sha, len(data)), settings=_settings(tmp_path))
    assert again.cache_hit and not root.cache_hit
    assert (again.path, again.meta, again.sha256) == (root.path, root.meta, root.sha256)


def test_a_checksum_mismatch_unpacks_nothing(tmp_path: Path) -> None:
    data, _ = _archive(tmp_path)
    _place(tmp_path, data)
    with pytest.raises(CorpusError, match="pinned checksum"):
        ensure(_spec("0" * 64, len(data)), settings=_settings(tmp_path))
    assert sorted(p.name for p in (tmp_path / "cache" / "two-file").iterdir()) == ["downloads"]


def test_an_unsafe_archive_leaves_no_corpus_behind(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("../escape.txt", "x")
    data = buffer.getvalue()
    _place(tmp_path, data)
    spec = _spec(hashlib.sha256(data).hexdigest(), len(data))
    with pytest.raises(Exception):  # noqa: B017 - the ingest extractor's own error type
        ensure(spec, settings=_settings(tmp_path))
    meta = [p for p in (tmp_path / "cache" / "two-file").iterdir() if p.name != "downloads"]
    assert all(not (p / "corpus").exists() and not list(p.glob(".unpack-*")) for p in meta)
    assert not (tmp_path / "escape.txt").exists()


def test_the_truth_cache_is_reused_and_invalidated_by_the_adapter_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data, sha = _archive(tmp_path)
    _place(tmp_path, data)
    root = ensure(_spec(sha, len(data)), settings=_settings(tmp_path))
    load_truth(root)
    calls: list[Path] = []

    def counting(path: Path) -> Dataset:
        calls.append(path)
        return load_dataset(path)

    monkeypatch.setattr(cache, "load_dataset", counting)
    load_truth(root)
    assert calls == []
    monkeypatch.setattr(cache, "ADAPTER_VERSION", "3")
    load_truth(root)
    assert calls == [root.path]


def test_verify_notices_an_edited_in_repo_corpus(tmp_path: Path) -> None:
    corpus = tmp_path / "repo" / "fixtures" / "kavachbank"
    corpus.mkdir(parents=True)
    (corpus / "a.py").write_text("x = 1\n", encoding="utf-8")
    root = ensure(DATASETS["kavachbank"], settings=_settings(tmp_path), repo_root=tmp_path / "repo")
    assert verify(root)
    (corpus / "a.py").write_text("x = 2\n", encoding="utf-8")
    assert not verify(root)
    root.source_file.write_text("not json", encoding="utf-8")
    assert not verify(root)


def test_the_module_lists_ensures_and_counts(tmp_path: Path) -> None:
    out, err = io.StringIO(), io.StringIO()
    settings = _settings(tmp_path)
    assert run(["list"], settings=settings, out=out, err=err) == 0
    listed = out.getvalue().splitlines()
    assert len(listed) == len(DATASETS)
    assert any(line.startswith("kavachbank") and "in_repo" in line for line in listed)
    out = io.StringIO()
    assert run(["truth", "kavachbank"], settings=settings, out=out, err=err) == 0
    assert "vulnerable" in out.getvalue()
    assert run(["ensure", "owasp-benchmark-python"], settings=settings, out=out, err=err) == 1
    assert "eval.allow_download" in err.getvalue()
    assert run(["verify", "no-such-corpus"], settings=settings, out=out, err=err) == 1
