"""The ground truth of the two small sample projects points at the planted code."""

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]


def test_ground_truth_lines_point_at_the_planted_code() -> None:
    for fixture in ("ledgerly", "shopfront"):
        root = REPO / "fixtures" / fixture
        manifest = yaml.safe_load((root / "ground-truth" / "manifest.yaml").read_text("utf-8"))
        entries = [*manifest["planted_vulnerabilities"], *manifest["planted_secrets"]]
        entries += manifest["negative_controls"]
        for entry in entries:
            lines = (root / entry["file"]).read_text(encoding="utf-8").splitlines()
            assert 1 <= entry["line"] <= len(lines), entry
            assert lines[entry["line"] - 1].strip(), entry
