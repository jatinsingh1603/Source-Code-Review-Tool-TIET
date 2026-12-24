# ruff: noqa: PLW2901, PERF401, D102, E501
"""Ground-truth layouts of the evaluation datasets, read from a directory (#278).

Owning epic: E36.

A dataset is a directory of source code plus a ground truth: the vulnerabilities that are really
there, the safe controls next to them, and (for the leakage arm) the secrets, personal data and
business terms that must never reach a model.

Supported layouts, detected from the directory:

* ``kavachbank`` - ``ground-truth/manifest.yaml`` of ``fixtures/kavachbank`` (and the two small sample
  projects, which use the same manifest shape);
* ``codekavach-json`` - ``ground-truth.json`` at the dataset root (the generic, documented format);
* ``owasp-benchmark`` - ``expectedresults-*.csv`` next to ``src/main/java/.../BenchmarkTestNNNNN.java``;
* ``juliet`` - files named ``CWE<number>_<name>__<variant>.<ext>`` (every such file is a labelled
  "bad" case at file level; ``*_good*`` names are safe controls).

Each loader declares in ``Dataset.truth_files`` which files hold the answers, and in ``tell_tales``
which names and comments of the code give them away, so that the scanned copy contains neither.
Datasets are only ever read from local directories; nothing is downloaded here.
"""

import csv
import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Literal

import yaml

from codekavach.core.resources import checkout_root, shipped_dir
from codekavach.eval.decontaminate import TellTales, juliet_tell_tales, owasp_tell_tales
from codekavach.eval.domain import DomainTruth
from codekavach.eval.errors import EvaluationError

Kind = Literal["vulnerability", "safe"]
TRUTH_FILE: Final = "ground-truth.json"
MANIFEST: Final = Path("ground-truth") / "manifest.yaml"
NEGATIVES: Final = Path("ground-truth") / "negative_controls.yaml"
TERMS: Final = Path("ground-truth") / "terms.txt"
DOMAIN: Final = Path("ground-truth") / "domain.yaml"
# Written beside a corpus by the cache and the label audit; never part of the code under test.
RECORD_FILES: Final = (
    "SOURCE.json",
    "LICENCE.txt",
    "ground-truth.jsonl",
    "ground-truth.jsonl.sha256",
    "label-audit.jsonl",
)
SOURCE_SUFFIXES: Final = frozenset(
    {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".c", ".cpp", ".kt"}
)
LANGUAGE_BY_SUFFIX: Final = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".c": "c",
    ".cpp": "cpp",
    ".kt": "kotlin",
}
_JULIET: Final = re.compile(r"^CWE(\d+)_.*?(?:__)?(.*)\.[A-Za-z]+$")


class DatasetError(EvaluationError):
    """A dataset could not be found or its ground truth is malformed."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="dataset_not_found")


@dataclass(frozen=True)
class TruthItem:
    """One labelled location. ``line`` 0 means the label holds for the whole file."""

    id: str
    cwe: int
    file: str
    line: int
    kind: Kind = "vulnerability"
    cls: str = ""

    @property
    def language(self) -> str:
        return LANGUAGE_BY_SUFFIX.get(Path(self.file).suffix.lower(), "other")


@dataclass(frozen=True)
class Canary:
    """A value that must never appear in a payload, with the class of data it stands for."""

    value: str
    category: Literal["secret", "pii", "term", "identifier"]
    label: str = ""


@dataclass
class Dataset:
    """A local dataset: its root, labels and canaries."""

    name: str
    root: Path
    layout: str
    truth: list[TruthItem] = field(default_factory=list)
    canaries: list[Canary] = field(default_factory=list)
    synthetic: bool = False
    description: str = ""
    sector: str | None = None
    """The business sector the code belongs to, when the ground truth states it."""
    domain: DomainTruth | None = None
    """What business the code belongs to, when the ground truth describes it."""
    truth_files: tuple[str, ...] = ()
    """Files and directories, relative to ``root``, that hold answers: never scanned."""
    tell_tales: TellTales = field(default_factory=TellTales)
    unscored: list[TruthItem] = field(default_factory=list)
    """Labelled vulnerabilities a limit left out: a finding on one is neither right nor wrong."""

    def is_truth(self, relative: str) -> bool:
        """Whether ``relative`` is, or lies below, a declared truth file or a corpus record."""
        return any(
            relative == name or relative.startswith(f"{name}/")
            for name in (*self.truth_files, *RECORD_FILES)
        )

    @property
    def vulnerabilities(self) -> list[TruthItem]:
        return [t for t in self.truth if t.kind == "vulnerability"]

    @property
    def controls(self) -> list[TruthItem]:
        return [t for t in self.truth if t.kind == "safe"]

    def source_files(self) -> list[Path]:
        return sorted(
            p
            for p in self.root.rglob("*")
            if p.is_file()
            and p.suffix.lower() in SOURCE_SUFFIXES
            and not self.is_truth(p.relative_to(self.root).as_posix())
            and "node_modules" not in p.parts
        )

    def limited(self, limit: int | None) -> "Dataset":
        """A view with at most ``limit`` labelled vulnerabilities (and their controls)."""
        if limit is None or limit >= len(self.vulnerabilities):
            return self
        keep = self.vulnerabilities[:limit]
        files = {t.file for t in keep}
        controls = [t for t in self.controls if t.file in files]
        return replace(self, truth=[*keep, *controls], unscored=self.vulnerabilities[limit:])


def _checkout() -> list[Path]:
    root = checkout_root()
    return [root] if root is not None else []


def resolve_dataset(name_or_path: str, *, repo_root: Path | None = None) -> Dataset:
    """Load a dataset by name (a fixture of the checkout) or by directory.

    Raises:
        DatasetError: nothing matches, or the ground truth cannot be read.
    """
    candidate = Path(name_or_path).expanduser()
    if candidate.is_dir():
        return load_dataset(candidate)
    roots = [repo_root] if repo_root else []
    roots += [Path.cwd(), *Path.cwd().parents, *_checkout()]
    for root in roots:
        for sub in ("fixtures", "datasets", "data/datasets"):
            found = root / sub / name_or_path
            if found.is_dir():
                return load_dataset(found)
    shipped = shipped_dir(f"fixtures/{name_or_path}")
    if shipped is not None:
        return load_dataset(shipped)
    raise DatasetError(f"dataset {name_or_path!r} not found (give a directory or a fixture name)")


def load_dataset(root: Path) -> Dataset:
    """Detect the layout of ``root`` and read its ground truth.

    Raises:
        DatasetError: there is none, or it does not have the documented shape.
    """
    root = root.resolve()
    try:
        return _load(root)
    except DatasetError:
        raise
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError) as error:
        # A ground truth is written by hand: what is wrong with it is the author's to fix.
        raise DatasetError(f"malformed ground truth in {root}: {_reason(error)}") from error
    except yaml.YAMLError as error:
        raise DatasetError(f"malformed ground truth in {root}: not valid YAML") from error


def _reason(error: Exception) -> str:
    if isinstance(error, KeyError):
        return f"the key {error} is missing"
    return str(error).splitlines()[0] if str(error) else type(error).__name__


def _mapping(node: object, what: str) -> dict[str, Any]:
    if not isinstance(node, dict):
        raise DatasetError(f"malformed ground truth: {what} must be a table of keys and values")
    return node


def _rows(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    rows = data.get(key) or []
    if not isinstance(rows, list):
        raise DatasetError(f"malformed ground truth: {key} must be a list")
    return [_mapping(row, f"each entry of {key}") for row in rows]


def _texts(data: dict[str, Any], key: str) -> list[str]:
    values = data.get(key) or []
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise DatasetError(f"malformed ground truth: {key} must be a list of texts")
    return [value for value in values if value.strip()]


def _load(root: Path) -> Dataset:
    if (root / TRUTH_FILE).is_file():
        return _load_json(root)
    if (root / MANIFEST).is_file():
        return _load_manifest(root)
    if any(root.glob("expectedresults-*.csv")):
        return _load_owasp_benchmark(root)
    if any(_JULIET.match(p.name) for p in root.rglob("CWE*")):
        return _load_juliet(root)
    raise DatasetError(f"no ground truth found in {root} (expected {TRUTH_FILE} or a known layout)")


def _load_json(root: Path) -> Dataset:
    data = _mapping(json.loads((root / TRUTH_FILE).read_text(encoding="utf-8")), TRUTH_FILE)
    truth = [
        TruthItem(
            id=str(v.get("id", f"V{i}")),
            cwe=int(v["cwe"]),
            file=str(v["file"]),
            line=int(v.get("line", 0)),
            kind="vulnerability",
            cls=str(v.get("class", "")),
        )
        for i, v in enumerate(_rows(data, "vulnerabilities"), 1)
    ] + [
        TruthItem(
            id=str(v.get("id", f"S{i}")),
            cwe=int(v.get("cwe", 0)),
            file=str(v["file"]),
            line=int(v.get("line", 0)),
            kind="safe",
            cls=str(v.get("class", "")),
        )
        for i, v in enumerate(_rows(data, "negatives"), 1)
    ]
    canaries = [Canary(text, "term") for text in _texts(data, "terms")]
    canaries += [Canary(text, "secret") for text in _texts(data, "secrets")]
    return Dataset(
        str(data.get("name", root.name)),
        root,
        "codekavach-json",
        truth,
        canaries,
        data.get("synthetic", False) is True,  # "false" is a text, and must not unlock anything
        str(data.get("description", "")),
        sector=_sector(data.get("sector")),
        domain=_domain(data.get("domain"), TRUTH_FILE),
        truth_files=(TRUTH_FILE,),
    )


def _load_manifest(root: Path) -> Dataset:
    manifest = _mapping(
        yaml.safe_load((root / MANIFEST).read_text(encoding="utf-8")) or {}, MANIFEST.name
    )
    truth = [
        TruthItem(
            str(v["id"]),
            int(v["cwe"]),
            str(v["file"]),
            int(v["line"]),
            "vulnerability",
            str(v.get("class", "")),
        )
        for v in _rows(manifest, "planted_vulnerabilities")
    ]
    # The bundled bank keeps its safe controls in a file of their own, the small samples do not.
    controls = _rows(manifest, "negative_controls")
    negatives = root / NEGATIVES
    if negatives.is_file():
        data = _mapping(yaml.safe_load(negatives.read_text(encoding="utf-8")) or {}, NEGATIVES.name)
        controls += _rows(data, "negative_controls")
    truth += [
        TruthItem(
            str(n.get("id", f"S{i}")),
            0,
            str(n["file"]),
            int(n["line"]),
            "safe",
            str(n.get("class", "")),
        )
        for i, n in enumerate(controls, 1)
    ]
    canaries: list[Canary] = []
    terms = root / TERMS
    if terms.is_file():
        # The file lists every planted value; the manifest says which of them are business terms.
        # Everything else is a planted secret, whatever it looks like.
        business = set(_texts(manifest, "business_domain_dictionary"))
        for line in terms.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                canaries.append(Canary(line, "term" if line in business else "secret"))
    seed = root / "fixtures" / "seed" / "customers.json"
    if seed.is_file():
        for value in _string_leaves(json.loads(seed.read_text(encoding="utf-8"))):
            if len(value) >= 6:
                canaries.append(Canary(value, "pii"))
    app = _mapping(manifest.get("application") or {}, "application")
    about = root / DOMAIN
    domain = yaml.safe_load(about.read_text(encoding="utf-8")) if about.is_file() else None
    return Dataset(
        str(app.get("name", root.name)),
        root,
        "kavachbank",
        truth,
        _dedupe(canaries),
        app.get("synthetic") is True,  # stated, never assumed: it decides what may be sent where
        str(app.get("description", "")).strip(),
        sector=_sector(app.get("sector")),
        domain=_domain(domain, DOMAIN.name),
        # The cassettes are recorded answers about the planted vulnerabilities.
        truth_files=("ground-truth", "cassettes"),
    )


def _domain(value: object, name: str) -> DomainTruth | None:
    if value is None:
        return None
    data = _mapping(value, name)
    try:
        return DomainTruth.of(data)
    except ValueError as error:
        raise DatasetError(f"malformed ground truth: {name}: {error}") from error


def _sector(value: object) -> str | None:
    return str(value).strip().lower() or None if value is not None else None


def _string_leaves(node: object) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for v in node.values() for s in _string_leaves(v)]
    if isinstance(node, list):
        return [s for v in node for s in _string_leaves(v)]
    return []


def _dedupe(items: list[Canary]) -> list[Canary]:
    seen: set[str] = set()
    out: list[Canary] = []
    for item in items:
        if item.value not in seen:
            seen.add(item.value)
            out.append(item)
    return out


def _load_owasp_benchmark(root: Path) -> Dataset:
    truth: list[TruthItem] = []
    csv_file = sorted(root.glob("expectedresults-*.csv"))[0]
    sources: dict[str, Path] = {}
    for path in sorted(root.rglob("BenchmarkTest*")):
        if path.is_file() and path.suffix.lower() in SOURCE_SUFFIXES:
            sources.setdefault(path.stem, path)
    with csv_file.open(encoding="utf-8") as handle:
        for row in csv.reader(handle):
            if not row or row[0].startswith("#") or len(row) < 4:
                continue
            name, category, real, cwe = (c.strip() for c in row[:4])
            source = sources.get(name)
            if source is None or not cwe.isdigit():
                continue
            kind: Kind = "vulnerability" if real.lower() == "true" else "safe"
            truth.append(
                TruthItem(name, int(cwe), str(source.relative_to(root)), 0, kind, category)
            )
    if not truth:
        raise DatasetError(f"{csv_file.name} lists no test case present under {root}")
    # The suite ships the answers three times: the expected-results tables, one metadata file per
    # test case, and the scorecards made from them.
    answers = [p.name for p in root.glob("expectedresults-*")]
    answers += [p.relative_to(root).as_posix() for p in root.rglob("BenchmarkTest*.xml")]
    answers += [name for name in ("results", "scorecard") if (root / name).is_dir()]
    return Dataset(
        root.name,
        root,
        "owasp-benchmark",
        truth,
        [],
        False,
        "OWASP Benchmark layout",
        truth_files=tuple(sorted(answers)),
        tell_tales=owasp_tell_tales([item.cls for item in truth]),
    )


def _load_juliet(root: Path) -> Dataset:
    truth: list[TruthItem] = []
    for path in sorted(root.rglob("CWE*")):
        match = _JULIET.match(path.name)
        if not match or path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        kind: Kind = (
            "safe"
            if "good" in path.stem.lower() and "bad" not in path.stem.lower()
            else "vulnerability"
        )
        truth.append(
            TruthItem(path.stem, int(match.group(1)), str(path.relative_to(root)), 0, kind, "")
        )
    return Dataset(
        root.name,
        root,
        "juliet",
        truth,
        [],
        False,
        "Juliet layout",
        truth_files=("manifest.xml",),  # the published flaw list
        tell_tales=juliet_tell_tales(),
    )
