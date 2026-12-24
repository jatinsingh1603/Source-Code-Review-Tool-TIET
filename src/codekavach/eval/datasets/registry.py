"""The registry of evaluation corpora: what each one is, where it comes from and how it may be used.

Owning epic: E36.

A ``DatasetSpec`` records the facts a reader of a published metric needs: the languages, the
licence, how the corpus is obtained (``in_repo``, ``fetch`` or ``access_controlled``), whether it is
synthetic or real, paired (vulnerable and fixed revisions) or not, whether its business domain is
written down (the leakage harness needs that), and when it was last collected, for a temporal split
against a model's training cutoff. Synthetic suites and real-CVE corpora are flagged so the two are
never averaged into one table.

A licence that has not been checked against the corpus's own licence file is ``NOASSERTION``: the
registry states what is known, not what is likely. A ``fetch`` entry whose archive has no pinned
checksum yet has no artefacts, and ``ensure`` refuses it until one is recorded here.

``resolve`` accepts a registry id or a directory. A directory is an ad-hoc ``LocalCorpus`` with no
claim about its licence, ``public_code = False`` and ``paired = False``, which is what makes the
public-code-only arms of the harness refuse it.
"""

import re
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from types import MappingProxyType
from typing import ClassVar, Final, Literal

from pydantic import Field, field_validator

from codekavach.core.log import get_logger
from codekavach.core.models import Language
from codekavach.core.models.base import DataClassification, KavachModel

_log = get_logger(__name__)

_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
_ID: Final = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
UNCHECKED_LICENCE: Final = "NOASSERTION"

Distribution = Literal["fetch", "in_repo", "access_controlled"]


class DatasetArtefact(KavachModel):
    """One archive, or one plain file, of a ``fetch`` corpus, pinned by its checksum."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    url: str = Field(min_length=9, max_length=500)
    sha256: str
    size_bytes: int = Field(gt=0)
    member_prefix: str | None = Field(default=None, max_length=200)
    packed: bool = True
    """``False`` for a file that is the corpus itself and is copied as it is."""

    @field_validator("url")
    @classmethod
    def _https(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError("a corpus artefact is fetched over https only")
        return value

    @field_validator("sha256")
    @classmethod
    def _digest(cls, value: str) -> str:
        if not _SHA256.match(value):
            raise ValueError("sha256 must be 64 lower-case hex digits")
        return value

    @property
    def filename(self) -> str:
        """The last path segment of ``url``: the name the archive is placed under."""
        return self.url.rstrip("/").rsplit("/", 1)[-1]


class DatasetSpec(KavachModel):
    """A registered evaluation corpus."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    id: str
    title: str = Field(min_length=1, max_length=120)
    languages: tuple[Language, ...] = Field(min_length=1)
    spdx_licence: str = Field(min_length=1, max_length=64)
    distribution: Distribution
    homepage: str = Field(default="", max_length=300)
    artefacts: tuple[DatasetArtefact, ...] = ()
    public_code: bool
    paired: bool
    post_cutoff: bool = False
    collected_until: date | None = None
    synthetic: bool
    domain_labelled: bool = False
    has_vulnerability_truth: bool = True
    may_publish: bool = False
    contamination_notes: str = Field(default="", max_length=600)
    access_note: str = Field(default="", max_length=300)
    citation: str = Field(default="", max_length=400)
    adapter: str = Field(min_length=1, max_length=48)
    in_repo_path: str | None = None

    @field_validator("id")
    @classmethod
    def _slug(cls, value: str) -> str:
        if not _ID.match(value):
            raise ValueError("a dataset id is a lower-case slug")
        return value


class LocalCorpus(KavachModel):
    """An ad-hoc directory given on the command line: no licence claim, no public-code claim."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    path: Path
    public_code: bool = False
    paired: bool = False


def _spec(**fields: object) -> DatasetSpec:
    return DatasetSpec.model_validate(fields)


_PY = (Language.PYTHON,)
_JAVA = (Language.JAVA,)
_C_CPP = (Language.C, Language.CPP)

_ENTRIES: Final = (
    _spec(
        id="kavachbank",
        title="KavachBank deliberately vulnerable banking sample",
        languages=(Language.PYTHON, Language.JAVASCRIPT),
        spdx_licence="MIT",
        distribution="in_repo",
        homepage="fixtures/kavachbank",
        public_code=True,
        paired=False,
        synthetic=True,
        domain_labelled=True,
        may_publish=True,
        contamination_notes="Written for this repository; public since the repository is.",
        adapter="kavachbank",
        in_repo_path="fixtures/kavachbank",
    ),
    _spec(
        id="owasp-benchmark-python",
        title="OWASP Benchmark for Python",
        languages=_PY,
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://github.com/OWASP-Benchmark/BenchmarkPython",
        public_code=True,
        paired=False,
        synthetic=True,
        contamination_notes="Public on GitHub; likely in the training data of current models.",
        adapter="owasp-benchmark",
    ),
    _spec(
        id="ossf-cve-benchmark",
        title="OpenSSF CVE Benchmark (JavaScript and TypeScript)",
        languages=(Language.JAVASCRIPT, Language.TYPESCRIPT),
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://github.com/ossf-cve-benchmark/ossf-cve-benchmark",
        public_code=True,
        paired=True,
        synthetic=False,
        contamination_notes="Real CVEs in public projects; fixes are public, so expect leakage.",
        adapter="ossf-cve-benchmark",
    ),
    _spec(
        id="cvefixes",
        title="CVEfixes: fixing commits of real CVEs",
        languages=(Language.PYTHON, Language.JAVASCRIPT, Language.JAVA, Language.C, Language.CPP),
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://github.com/secureIT-project/CVEfixes",
        public_code=True,
        paired=True,
        synthetic=False,
        contamination_notes="Mined from public commits; collected_until comes from the extract.",
        adapter="cvefixes",
    ),
    _spec(
        id="owasp-benchmark-java",
        title="OWASP Benchmark for Java",
        languages=_JAVA,
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://github.com/OWASP-Benchmark/BenchmarkJava",
        public_code=True,
        paired=False,
        synthetic=True,
        contamination_notes="Public since 2015; widely discussed, likely memorised.",
        adapter="owasp-benchmark",
    ),
    _spec(
        id="juliet-java",
        title="NIST SARD Juliet test suite for Java",
        languages=_JAVA,
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://samate.nist.gov/SARD/test-suites",
        public_code=True,
        paired=False,
        synthetic=True,
        contamination_notes="File and function names encode the answer; never show them to a model",
        adapter="juliet",
    ),
    _spec(
        id="juliet-c-cpp",
        title="NIST SARD Juliet test suite for C and C++",
        languages=_C_CPP,
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://samate.nist.gov/SARD/test-suites",
        public_code=True,
        paired=False,
        synthetic=True,
        contamination_notes="File and function names encode the answer; never show them to a model",
        adapter="juliet",
    ),
    _spec(
        id="juliet-csharp",
        title="NIST SARD Juliet test suite for C#",
        languages=(Language.CSHARP,),
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://samate.nist.gov/SARD/test-suites",
        public_code=True,
        paired=False,
        synthetic=True,
        contamination_notes="File and function names encode the answer; never show them to a model",
        adapter="juliet",
    ),
    _spec(
        id="cwe-bench-java",
        title="CWE-Bench-Java: project-level Java CVEs",
        languages=_JAVA,
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://github.com/iris-sast/cwe-bench-java",
        public_code=True,
        paired=True,
        synthetic=False,
        contamination_notes="Real projects and their public fixes.",
        adapter="cwe-bench-java",
    ),
    _spec(
        id="reality-check",
        title="Reality Check: real vulnerabilities with a SARIF truth file",
        languages=(Language.JAVA, Language.C, Language.PYTHON, Language.CSHARP),
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        public_code=True,
        paired=False,
        synthetic=False,
        contamination_notes="Homepage not yet recorded; the corpus ships its own truth.sarif.",
        adapter="reality-check",
    ),
    _spec(
        id="primevul",
        title="PrimeVul: paired function-level C and C++ vulnerabilities",
        languages=_C_CPP,
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://github.com/DLVulDet/PrimeVul",
        public_code=True,
        paired=True,
        synthetic=False,
        contamination_notes="Built to reduce label noise and duplication of older function sets.",
        adapter="primevul",
    ),
    _spec(
        id="castle",
        title="CASTLE benchmark of small C programs",
        languages=(Language.C,),
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        public_code=True,
        paired=False,
        synthetic=True,
        contamination_notes="Hand-written micro-benchmarks.",
        adapter="castle",
    ),
    _spec(
        id="eyeballvul",
        title="eyeballvul: recent vulnerabilities after a model cutoff",
        languages=(Language.PYTHON, Language.JAVASCRIPT, Language.JAVA, Language.GO, Language.C),
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://github.com/timothee-chauvin/eyeballvul",
        public_code=True,
        paired=False,
        post_cutoff=True,
        synthetic=False,
        contamination_notes="Revisions are chosen after a stated model cutoff to resist leakage.",
        adapter="eyeballvul",
    ),
    _spec(
        id="llm-redactor-wl4",
        title="LLM-Redactor leak benchmark, workload 4 (names in code)",
        languages=(Language.PYTHON, Language.GO, Language.UNKNOWN),
        spdx_licence="MIT",
        distribution="fetch",
        homepage="https://github.com/jayluxferro/llm-redactor",
        artefacts=(
            {
                "url": "https://raw.githubusercontent.com/jayluxferro/llm-redactor/"
                "56afc766e962378824174eba497d27bbc9d4207c/evals/workloads/wl4_code/"
                "annotations.jsonl",
                "sha256": "2fc617e5dc7bf38a3f698c7e8e50248af8da9f64a1a76d7a70bf1fb1e347e37b",
                "size_bytes": 199_563,
                "packed": False,
            },
        ),
        public_code=True,
        paired=False,
        synthetic=True,
        has_vulnerability_truth=False,
        contamination_notes="Generated samples with made-up names; no detector of this tool was "
        "written against them. Python, SQL, Go, GraphQL, Dockerfile, log and readme snippets.",
        adapter="llm-redactor",
    ),
    _spec(
        id="secretbench",
        title="SecretBench: labelled secrets in public repositories",
        languages=(Language.UNKNOWN,),
        spdx_licence=UNCHECKED_LICENCE,
        distribution="access_controlled",
        public_code=True,
        paired=False,
        synthetic=False,
        has_vulnerability_truth=False,
        contamination_notes="Holds real leaked secrets; never copied into this repository.",
        access_note="SecretBench is released under a data-use agreement with its authors; sign it "
        "and place the corpus in the cache directory yourself.",
        adapter="secretbench",
    ),
    _spec(
        id="vuln-bank",
        title="Vulnerable Bank deliberately vulnerable application",
        languages=(Language.PYTHON, Language.JAVASCRIPT),
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        public_code=True,
        paired=False,
        synthetic=True,
        domain_labelled=True,
        has_vulnerability_truth=False,
        contamination_notes="Used only for its written business domain (leakage ground truth).",
        adapter="domain-only",
    ),
    _spec(
        id="altoroj",
        title="AltoroJ deliberately vulnerable banking application",
        languages=_JAVA,
        spdx_licence=UNCHECKED_LICENCE,
        distribution="fetch",
        homepage="https://github.com/HCL-TECH-SOFTWARE/AltoroJ",
        public_code=True,
        paired=False,
        synthetic=True,
        domain_labelled=True,
        has_vulnerability_truth=False,
        contamination_notes="Used only for its written business domain (leakage ground truth).",
        adapter="domain-only",
    ),
)

DATASETS: Final[Mapping[str, DatasetSpec]] = MappingProxyType({spec.id: spec for spec in _ENTRIES})


class UnknownDatasetError(ValueError):
    """``resolve`` found neither a registry id nor a directory."""


def resolve(name_or_path: str) -> DatasetSpec | LocalCorpus:
    """The registry entry called ``name_or_path``, or ``LocalCorpus`` for an existing directory."""
    if name_or_path in DATASETS:
        return DATASETS[name_or_path]
    path = Path(name_or_path).expanduser()
    if path.is_dir():
        return LocalCorpus(path=path.resolve())
    raise UnknownDatasetError(
        f"{name_or_path!r} is neither a registered dataset nor a directory; "
        "list the registry with: python -m codekavach.eval.datasets list"
    )
