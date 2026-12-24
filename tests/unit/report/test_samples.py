"""The committed sample reports (docs/samples) are intact and carry no planted secret (E31).

The samples are generated from a KavachBank scan; they are excluded from the content hooks
because they are byte-exact renderer output, so this test is what checks them: every file
matches the integrity manifest, and no secret value planted in the fixture appears in any text
format or inside the DOCX and XLSX archives.
"""

import hashlib
import json
import re
import zipfile
from pathlib import Path

import pytest
import yaml
from pypdf import PdfReader

from codekavach.report.render.bundle import verify_manifest

ROOT = Path(__file__).parents[3]
SAMPLES = ROOT / "docs" / "samples" / "kavachbank"
FIXTURE = ROOT / "fixtures" / "kavachbank"
QUOTED = re.compile(r"""["']([^"']{8,})["']""")
TEXT_SUFFIXES = {".html", ".json", ".md", ".csv", ".sarif"}

pytestmark = pytest.mark.skipif(not SAMPLES.is_dir(), reason="no committed samples")


def _planted_values() -> list[str]:
    manifest = yaml.safe_load(
        (FIXTURE / "ground-truth" / "manifest.yaml").read_text(encoding="utf-8")
    )
    values: list[str] = []
    for item in manifest["planted_secrets"]:
        lines = (FIXTURE / item["file"]).read_text(encoding="utf-8").splitlines()
        line = lines[item["line"] - 1]
        values.extend(match.group(1) for match in QUOTED.finditer(line))
    return [value for value in values if not value.startswith(("env:", "<"))]


def _contents(path: Path) -> bytes:
    if path.suffix in {".docx", ".xlsx"}:
        with zipfile.ZipFile(path) as archive:
            return b"".join(archive.read(name) for name in archive.namelist())
    return path.read_bytes()


def test_every_sample_matches_the_manifest() -> None:
    assert verify_manifest(SAMPLES) == []


def test_no_planted_secret_appears_in_a_sample() -> None:
    values = _planted_values()
    assert values, "the fixture should plant secrets"
    for path in sorted(SAMPLES.iterdir()):
        if path.suffix not in TEXT_SUFFIXES | {".docx", ".xlsx"}:
            continue
        data = _contents(path)
        for value in values:
            assert value.encode() not in data, f"{path.name} contains a planted secret"


def _checksums() -> dict[str, str]:
    lines = (SAMPLES / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    return {name: digest for digest, name in (line.split(maxsplit=1) for line in lines if line)}


def test_the_checksum_file_lists_every_report_with_its_digest() -> None:
    listed = _checksums()
    reports = {p.name for p in SAMPLES.iterdir()} - {"SHA256SUMS", "report.manifest.json"}
    assert reports <= set(listed)
    for name, digest in listed.items():
        assert hashlib.sha256((SAMPLES / name).read_bytes()).hexdigest() == digest, name


def test_the_first_page_of_the_pdf_is_the_cover() -> None:
    document = json.loads((SAMPLES / "report.json").read_text(encoding="utf-8"))
    page = PdfReader(SAMPLES / "report.pdf").pages[0].extract_text()
    text = " ".join(page.split())
    assert document["report"]["title"] in text
    assert "Example Client" in text


def test_the_samples_say_that_no_model_judged_the_findings() -> None:
    for name in ("report.md", "report.html"):
        text = " ".join((SAMPLES / name).read_text(encoding="utf-8").split())
        assert "mock" in text, name
        assert "agentrouter" not in text.lower(), name
    page = (SAMPLES.parent / "README.md").read_text(encoding="utf-8")
    assert "No language model reviewed this code." in page
