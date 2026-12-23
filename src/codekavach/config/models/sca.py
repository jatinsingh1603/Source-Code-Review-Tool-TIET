"""The ``[sca]`` section: the dependency analysis and its advisory mirror (E19-01).

Owning epic: E19 (section conventions: E03); consumed by ``codekavach.analysis.sca`` and
``codekavach sca``.

A scan reads advisory data from the local mirror only, unless the restricted ``online_lookup`` is
set, which also queries OSV for public components (never internal ones) through the allow-listed
transport. The other network action of the feature is ``codekavach sca update``; ``offline``
refuses both.
"""

from typing import Annotated, Literal

from pydantic import Field

from codekavach.config.models.base import SectionModel, StrList, bounds, in_range, restricted


class ScaSettings(SectionModel):
    """Software composition analysis."""

    enabled: bool = Field(
        default=True,
        description="Inventory dependencies and match them; also needs engines.native.sca.",
        json_schema_extra=restricted(),
    )
    offline: bool = Field(
        default=False,
        description="Refuse `codekavach sca update`; the air-gapped profile sets it.",
        json_schema_extra=restricted(),
    )
    online_lookup: bool = Field(
        default=False,
        description="Also query OSV online for public components; internal names are never sent.",
        json_schema_extra=restricted(),
    )
    exploit_index: str = Field(
        default="",
        description="Local Exploit-DB `files_exploits.csv` (or its directory); metadata only.",
        json_schema_extra=restricted(),
    )
    reachability: bool = Field(
        default=True, description="Add the import and call-graph hint to dependency findings."
    )
    min_severity: Literal["info", "low", "medium", "high", "critical"] = Field(
        default="info",
        description="Lowest advisory severity reported; the SBOM keeps every component.",
        json_schema_extra=restricted(),
    )
    mirror_max_age_days: Annotated[int, in_range(1, 3650, "sca.mirror_max_age_days")] = Field(
        default=14,
        description="Age in days past which the advisory mirror is reported as stale.",
        json_schema_extra=bounds(1, 3650),
    )
    public_registries: StrList = Field(
        default_factory=list,
        description="Extra hosts that serve public packages, such as a proxy of a public registry.",
        json_schema_extra=restricted(),
    )
    internal_scopes: StrList = Field(
        default_factory=list,
        description="Package name prefixes treated as private, for example `@acme/`.",
    )
