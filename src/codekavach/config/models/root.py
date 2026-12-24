"""The root ``Settings`` model.

Owning epic: E03.
"""

from typing import Any, Literal

from pydantic import Field
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

from codekavach.config.models.aggregate import AggregateSettings, SecretsSettings
from codekavach.config.models.analysis import AnalysisSettings
from codekavach.config.models.base import restricted
from codekavach.config.models.engines import EnginesSettings
from codekavach.config.models.eval import EvalSettings
from codekavach.config.models.gate import GateSettings
from codekavach.config.models.ingest import IngestSettings
from codekavach.config.models.integrations import IntegrationsSettings
from codekavach.config.models.llm import LLMSettings
from codekavach.config.models.log import LoggingSettings
from codekavach.config.models.parsing import ParsingSettings
from codekavach.config.models.plugins import PluginsSettings
from codekavach.config.models.privacy import PrivacySettings
from codekavach.config.models.project import ProjectSettings
from codekavach.config.models.reporting import ReportingSettings
from codekavach.config.models.risk import RiskSettings
from codekavach.config.models.sca import ScaSettings
from codekavach.config.models.scan import ScanSettings
from codekavach.config.models.taint import TaintSettings


class Settings(BaseSettings):
    """The effective configuration of one CodeKavach invocation.

    ``Settings()`` reads nothing but its arguments: no environment variables, dotenv file or
    secrets directory. The loader (E03-13) is the only component that layers sources (ADR
    decision D9). The environment prefix and delimiter are recorded here only so that the naming
    rule lives on the model; E03-16 implements the environment layer.

    The model is frozen, but lists and dictionaries inside it are still mutable objects;
    consumers must treat them as read-only. The loader hands out one instance per invocation.
    """

    model_config = SettingsConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        env_prefix="CODEKAVACH_",
        env_nested_delimiter="__",
    )

    config_version: Literal[1] = Field(
        default=1, description="Version of the configuration format; only 1 is supported."
    )
    profile: str | None = Field(default=None, description="Name of the profile to apply.")
    project: ProjectSettings = Field(
        default_factory=ProjectSettings, description="Identity of the scanned project."
    )
    scan: ScanSettings = Field(default_factory=ScanSettings, description="What to scan and how.")
    gate: GateSettings = Field(
        default_factory=GateSettings,
        description="Which findings are watched, commented on or fail the gate.",
    )
    aggregate: AggregateSettings = Field(
        default_factory=AggregateSettings,
        description="Baseline and suppression files applied after analysis.",
    )
    secrets: SecretsSettings = Field(
        default_factory=SecretsSettings, description="Options of the secret scan."
    )
    ingest: IngestSettings = Field(
        default_factory=IngestSettings, description="Resource guards for repository discovery."
    )
    parsing: ParsingSettings = Field(
        default_factory=ParsingSettings, description="Resource guards applied while parsing."
    )
    taint: TaintSettings = Field(
        default_factory=TaintSettings, description="Limits of the taint engine's lowering."
    )
    analysis: AnalysisSettings = Field(
        default_factory=AnalysisSettings,
        description="What the built-in analyses are told about the project.",
    )
    sca: ScaSettings = Field(
        default_factory=ScaSettings, description="Dependency analysis and its advisory mirror."
    )
    privacy: PrivacySettings = Field(
        default_factory=PrivacySettings, description="What may leave the machine."
    )
    llm: LLMSettings = Field(
        default_factory=LLMSettings, description="Language models and their providers."
    )
    risk: RiskSettings = Field(
        default_factory=RiskSettings,
        description="How findings are rated, and the client's asset profile.",
    )
    reporting: ReportingSettings = Field(
        default_factory=ReportingSettings, description="Which reports are written and how."
    )
    engines: EnginesSettings = Field(
        default_factory=EnginesSettings, description="Which analysers run and how."
    )
    eval: EvalSettings = Field(
        default_factory=EvalSettings,
        description="Where evaluation corpora are cached and whether any may be fetched.",
    )
    integrations: IntegrationsSettings = Field(
        default_factory=IntegrationsSettings,
        description="External systems that receive findings.",
        json_schema_extra=restricted(),
    )
    plugins: PluginsSettings = Field(
        default_factory=PluginsSettings, description="Which installed plugins may load."
    )
    logging: LoggingSettings = Field(
        default_factory=LoggingSettings, description="Diagnostic logging on stderr."
    )
    profiles: dict[str, dict[str, Any]] = Field(
        default_factory=dict,
        description="Named profile overlays, interpreted by the profile layer.",
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Only the constructor arguments; the loader layers every other source."""
        return (init_settings,)
