"""The ``[gate]`` section: which findings are watched, commented on or block (ADR-0047).

Owning epic: E03; consumed by ``codekavach.risk.gate`` and the ``scan`` command.

The rules of every layer are kept, not replaced: ``source`` says whose a rule is, and the loader
writes it. Of one source the first rule that matches a finding decides, and of all sources the
strictest. The rules of a project that is not trusted can only make a finding stricter.
"""

from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, field_validator, model_validator

from codekavach.config.models.base import (
    INVALID,
    PrivacyLevelField,
    SectionModel,
    StrList,
    restricted,
    union_merge,
)
from codekavach.config.models.privacy import check_pattern
from codekavach.core.models import Confidence, Severity
from codekavach.core.models.enums import ChangeState
from codekavach.core.models.gate import MAX_WILDCARDS, FindingMode

MAX_RULES = 500
MATCHERS = ("rule", "cwe", "engine", "path", "severity", "confidence", "change")
RuleSource = Literal["policy", "cli", "env", "user", "project", "untrusted"]


def _cwes(values: list[int]) -> list[int]:
    if any(not 1 <= value <= 100_000 for value in values):
        raise ValueError(f"{INVALID} a CWE is a number such as 89")
    return values


class GateRule(SectionModel):
    """What to do with the findings that every given condition matches."""

    mode: FindingMode = Field(
        description=(
            "monitor: list the finding in the reports only. comment: also show it at the pull "
            "request. block: also fail the gate."
        )
    )
    name: str = Field(
        default="", max_length=200, description="A name for the rule, shown with the finding."
    )
    rule: StrList = Field(
        default_factory=list, description="Rule ids, with `*` for any text: `taint.*.sql`."
    )
    cwe: Annotated[list[int], AfterValidator(_cwes)] = Field(
        default_factory=list, description="Numbers of the weakness, such as 89."
    )
    engine: StrList = Field(default_factory=list, description="Analyser names, such as `bandit`.")
    path: StrList = Field(default_factory=list, description="Globs relative to the project root.")
    severity: list[Severity] = Field(default_factory=list, description="Severities.")
    confidence: list[Confidence] = Field(default_factory=list, description="Confidences.")
    change: list[ChangeState] = Field(
        default_factory=list,
        description=(
            "What the change did to the finding: introduced, exposed, existing or unknown. Such a "
            "rule matches nothing in a scan without a base."
        ),
    )
    source: RuleSource | None = Field(
        default=None, description="Whose rule it is; written when the configuration is loaded."
    )
    owner: str = Field(
        default="",
        max_length=200,
        description="The organisation whose policy holds the rule; written like source.",
    )

    @field_validator("path")
    @classmethod
    def _check_paths(cls, value: list[str]) -> list[str]:
        for pattern in value:
            check_pattern("gate.rules.path", pattern)
            if pattern.count("*") + pattern.count("?") > MAX_WILDCARDS:
                raise ValueError(f"{INVALID} a path has at most {MAX_WILDCARDS} wildcards")
        return value

    @model_validator(mode="after")
    def _has_a_condition(self) -> Self:
        if not any(getattr(self, name) for name in MATCHERS):
            raise ValueError(
                f"{INVALID} a gate rule needs at least one of {', '.join(MATCHERS)}; "
                'path = ["**"] matches every finding'
            )
        return self


def _limited(value: list[GateRule]) -> list[GateRule]:
    if len(value) > MAX_RULES:
        raise ValueError(f"{INVALID} gate.rules holds at most {MAX_RULES} rules")
    return value


class GateSettings(SectionModel):
    """What a finding does, and what else fails the gate."""

    rules: Annotated[list[GateRule], AfterValidator(_limited)] = Field(
        default_factory=list,
        description=(
            "Ordered rules with a mode for the findings they match. scan.fail_on decides what no "
            "rule matches."
        ),
        json_schema_extra=union_merge(),
    )
    decisions_file: str | None = Field(
        default=None,
        max_length=4096,
        description=(
            "File with the approved decisions of the team, exported from the server. Each lowers "
            "the mode of the findings it covers by one step."
        ),
        json_schema_extra=restricted(),
    )
    allow_decisions: bool = Field(
        default=True, description="Whether team decisions may lower the mode of a finding."
    )
    fail_on_blocked_payloads: bool = Field(
        default=False,
        description="Exit with 3 when the egress guard blocked a payload of the scan.",
    )
    require_level: PrivacyLevelField | None = Field(
        default=None,
        description=(
            "Exit with 3 when a payload of the scan was sent at a lower privacy level than this."
        ),
    )
    fail_on_ledger: bool = Field(
        default=False,
        description="Exit with 3 when the egress ledger of the scan is missing or was altered.",
    )


__all__ = ["MATCHERS", "MAX_RULES", "GateRule", "GateSettings", "RuleSource"]
