"""How an evaluation was invoked: the inputs of the configuration loader and the consent gate.

Owning epic: E36.

The command line builds a ``RunControls`` and the harnesses pass it to every scan they make, so an
evaluation obeys the same options, configuration files, organisation policy and consent as
``codekavach scan`` (#279). Importing this module imports no part of the scan pipeline.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.config.models.llm import ProviderSettings
    from codekavach.core.models import PrivacyLevel
    from codekavach.core.pipeline.context import ConsentDecision


@dataclass(frozen=True)
class EgressRequest:
    """What a person must approve before a dataset is sent to a remote provider."""

    dataset: str
    synthetic: bool
    provider_id: str
    provider: "ProviderSettings"
    levels: "tuple[PrivacyLevel, ...]"
    settings: "Settings"
    """The settings of the least strict arm: the grant must cover ``level``."""
    note: str = ""
    """What is sent besides one scan per level, in a sentence for the person who approves."""

    @property
    def level(self) -> "PrivacyLevel":
        """The least strict level that will be sent."""
        return self.settings.privacy.level


Approver = Callable[[EgressRequest], "ConsentDecision | None"]


@dataclass(frozen=True)
class RunControls:
    """How the evaluation was invoked: the loader inputs of the command line and its consent gate.

    The defaults are those of a call from Python: the process environment, the user configuration
    and no consent, so a remote provider is refused.
    """

    overrides: Mapping[str, Any] = field(default_factory=dict)
    config_file: Path | None = None
    profile: str | None = None
    use_user_config: bool = True
    trust_project_config: bool = False
    env: Mapping[str, str] | None = None
    approve: Approver | None = None

    def _choice(self, section: str, key: str) -> str | None:
        value = self.overrides.get(section, {}).get(key)
        return None if value is None else str(value)

    @property
    def level(self) -> str | None:
        """The level of the global ``--privacy-level`` option, when it was given."""
        return self._choice("privacy", "level")

    @property
    def provider(self) -> str | None:
        """The provider of the global ``--provider`` option, when it was given."""
        return self._choice("llm", "default_provider")
