"""The facts an executive summary is written from, and nothing else (E23-02).

Owning epic: E23.

Summarise is the one task whose input is not a sanitised payload: it is assembled after
restoration from figures the report already holds. ``SummaryFacts`` is therefore built so that it
cannot hold client material: every field is a count, a ratio, a closed-vocabulary key or a version
string with a fixed pattern. There is no free string field anywhere, so no path, identifier,
snippet, rule text or ``Location`` fits; ``tests/privacy`` walks the JSON Schema to keep it so. The
serialised facts still go through the guard and the leak scanners as a request body like any
other.
"""

from typing import Annotated, Final, Literal, cast, get_args

from pydantic import BaseModel, ConfigDict, Field

from codekavach.core.models.summary import ScanSummary

SeverityName = Literal["critical", "high", "medium", "low", "info"]
LanguageName = Literal[
    "python",
    "javascript",
    "typescript",
    "java",
    "go",
    "kotlin",
    "php",
    "csharp",
    "ruby",
    "c",
    "cpp",
    "sql",
    "terraform",
    "dockerfile",
    "kubernetes",
    "yaml",
    "json",
    "other",
]
CoverageName = Literal["files_analysed", "languages_parsed", "candidates_reviewed", "rules_applied"]
PrivacyLevelName = Literal["L0", "L1", "L2", "L3", "L4"]
Count = Annotated[int, Field(ge=0, le=10_000_000)]
Percent = Annotated[float, Field(ge=0.0, le=100.0)]
CweNumber = Annotated[int, Field(ge=1, le=99_999)]
MAX_CWE_ROWS: Final = 25


class CweCount(BaseModel):
    """How many findings carry one CWE number."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cwe: CweNumber
    count: Count


class SummaryFacts(BaseModel):
    """Counts by severity and CWE, the language mix, coverage and scan metadata; nothing else."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    findings_by_severity: dict[SeverityName, Count]
    findings_by_cwe: Annotated[tuple[CweCount, ...], Field(max_length=MAX_CWE_ROWS)]
    files_by_language: dict[LanguageName, Count]
    coverage_percent: dict[CoverageName, Percent]
    discovered_by_model: Count = 0
    dismissed_by_model: Count = 0
    privacy_level: PrivacyLevelName
    files_scanned: Count
    duration_seconds: Annotated[float, Field(ge=0.0, le=10_000_000.0)]
    tool_version: Annotated[str, Field(max_length=32, pattern=r"^[0-9]+\.[0-9]+[0-9A-Za-z.+-]*$")]

    def as_lines(self) -> tuple[str, ...]:
        """The facts as closed-vocabulary lines for the prompt, in a fixed order."""
        lines = [f"privacy level: {self.privacy_level}", f"files scanned: {self.files_scanned}"]
        lines += [f"findings {k}: {v}" for k, v in sorted(self.findings_by_severity.items())]
        lines += [f"findings CWE-{row.cwe}: {row.count}" for row in self.findings_by_cwe]
        lines += [f"files {k}: {v}" for k, v in sorted(self.files_by_language.items())]
        lines += [f"coverage {k}: {v:.1f}%" for k, v in sorted(self.coverage_percent.items())]
        lines += [
            f"discovered by model: {self.discovered_by_model}",
            f"dismissed by model: {self.dismissed_by_model}",
        ]
        return tuple(lines)


_LANGUAGES: Final = frozenset(get_args(LanguageName))


def build_summary_facts(
    summary: ScanSummary,
    *,
    privacy_level: PrivacyLevelName,
    tool_version: str,
    discovered: int = 0,
    dismissed: int = 0,
) -> SummaryFacts:
    """The facts of ``summary`` that the summarise task may see: counts, ratios and metadata.

    Built after restoration from the scan summary the report already holds; a language outside
    the closed vocabulary is counted as ``other``.
    """
    languages: dict[LanguageName, int] = {}
    for language, count in summary.by_language:
        key = cast("LanguageName", language.value if language.value in _LANGUAGES else "other")
        languages[key] = languages.get(key, 0) + count
    reviewed = (
        100.0 * summary.candidates_reviewed_by_llm / summary.candidates_total
        if summary.candidates_total
        else 0.0
    )
    return SummaryFacts(
        findings_by_severity={severity.value: count for severity, count in summary.by_severity},
        findings_by_cwe=tuple(
            CweCount(cwe=cwe, count=count) for cwe, count in summary.top_cwes[:MAX_CWE_ROWS] if cwe
        ),
        files_by_language=languages,
        coverage_percent={"candidates_reviewed": round(min(reviewed, 100.0), 1)},
        discovered_by_model=discovered,
        dismissed_by_model=dismissed,
        privacy_level=privacy_level,
        files_scanned=summary.files_scanned,
        duration_seconds=summary.duration_seconds,
        tool_version=tool_version,
    )
