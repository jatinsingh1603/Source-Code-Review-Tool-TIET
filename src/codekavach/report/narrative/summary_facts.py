"""Build the summarise task's ``SummaryFacts`` from the scan summary (E23-02).

Owning epic: E30.

The builder lives on the report side because it reads ``ScanSummary``, which the LLM layer may
not import (I2, ``docs/ARCHITECTURE.md`` section 6.3); the LLM layer receives only the finished
``SummaryFacts``, which holds counts, ratios, closed-vocabulary keys and a version string.
"""

from typing import Final, cast, get_args

from codekavach.core.models.summary import ScanSummary
from codekavach.llm.schema.summarise import (
    MAX_CWE_ROWS,
    CweCount,
    LanguageName,
    PrivacyLevelName,
    SummaryFacts,
)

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

    A language outside the closed vocabulary is counted as ``other``.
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
