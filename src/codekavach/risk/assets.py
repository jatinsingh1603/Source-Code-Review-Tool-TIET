"""How much each part of the repository matters to the client, for the impact of a rating.

Owning epic: E29. The asset profile is client business context: it comes from the local
``[risk]`` settings section only, is masked in every output of the settings, and is never sent to
a model. ``AssetProfile.criticality_for`` returns the criticality of the first rule whose glob
matches a repository path, or the default when none does, so the order of the rules is the order
of precedence.
"""

import fnmatch
from collections.abc import Sequence
from typing import ClassVar, Final

from pydantic import Field, field_validator

from codekavach.config.models.risk import RiskSettings
from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.paths import RepoPath, normalise_repo_path
from codekavach.risk.context import Criticality

_log = get_logger(__name__)

DEFAULT_CRITICALITY: Final[Criticality] = "medium"
MAX_RULES: Final = 500
MAX_DATA_CLASSES: Final = 16


class AssetRule(KavachModel):
    """Paths matching ``path_glob`` hold an asset of ``criticality``."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    path_glob: str = Field(
        min_length=1,
        max_length=500,
        description="Repository-relative glob with forward slashes, for example payments/**.",
    )
    criticality: Criticality = Field(description="How much the paths matter to the client.")
    data_classes: tuple[str, ...] = Field(
        default=(),
        max_length=MAX_DATA_CLASSES,
        description="Kinds of data these paths handle, for example pii or payments.",
    )

    @field_validator("path_glob")
    @classmethod
    def _check_glob(cls, value: str) -> str:
        if "\\" in value or value.startswith("/") or "\x00" in value:
            raise ValueError("path_glob must be repository-relative with forward slashes")
        return value

    @field_validator("data_classes")
    @classmethod
    def _check_classes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not item or len(item) > 64 for item in value):
            raise ValueError("each data class must be 1 to 64 characters")
        return value

    def matches(self, path: str) -> bool:
        """True when ``path`` matches the glob; ``**/`` also matches no directory at all."""
        if fnmatch.fnmatchcase(path, self.path_glob):
            return True
        return self.path_glob.startswith("**/") and fnmatch.fnmatchcase(path, self.path_glob[3:])


class AssetProfile(KavachModel):
    """The ordered asset rules of one project."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    rules: tuple[AssetRule, ...] = Field(default=(), max_length=MAX_RULES)
    default: Criticality = DEFAULT_CRITICALITY

    @classmethod
    def from_rules(
        cls, rules: Sequence[AssetRule], default: Criticality = DEFAULT_CRITICALITY
    ) -> "AssetProfile":
        """A profile of ``rules`` in order."""
        return cls(rules=tuple(rules), default=default)

    @classmethod
    def from_settings(cls, settings: RiskSettings) -> "AssetProfile":
        """The profile of the ``risk.assets`` rules."""
        return cls.from_rules(
            [
                AssetRule(
                    path_glob=rule.path_glob,
                    criticality=rule.criticality,
                    data_classes=rule.data_classes,
                )
                for rule in settings.assets
            ]
        )

    def rule_for(self, path: RepoPath) -> AssetRule | None:
        """The first rule whose glob matches ``path``, or ``None``."""
        normal = normalise_repo_path(path)
        return next((rule for rule in self.rules if rule.matches(normal)), None)

    def criticality_for(self, path: RepoPath) -> Criticality:
        """The criticality of the asset at ``path``."""
        rule = self.rule_for(path)
        return self.default if rule is None else rule.criticality

    def data_classes_for(self, path: RepoPath) -> tuple[str, ...]:
        """The data classes of the first matching rule, or none."""
        rule = self.rule_for(path)
        return () if rule is None else rule.data_classes
