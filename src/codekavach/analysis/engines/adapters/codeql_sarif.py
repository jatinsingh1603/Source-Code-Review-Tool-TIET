"""The CodeQL engine: a SARIF log the client produced with CodeQL under their own licence (E15-03).

Owning epic: E15. **This adapter never invokes the CodeQL command-line interface.** The queries are
MIT, but the CLI is under GitHub's own CodeQL Terms and Conditions, which permit analysing
open-source code and academic research; CodeKavach analysing a bank's proprietary code with it
would breach them (``docs/research/INSIGHTS.md`` section 5.1). So the adapter delegates entirely to
the external-SARIF path: it reads a log listed in ``engines.options.codeql.options.paths`` that the
client generated themselves, records ``properties["sarif.external_source"]`` and labels every
candidate ``codeql``.

It is ``evaluation_only``, off by default, refused in a hosted deployment and gated by the licence
attestation in ``data/attestations.toml``: the operator confirms that the client ran CodeQL under
a licence that allows it.
"""

from typing import ClassVar, Final

from codekavach.analysis.engines.adapters.external_sarif import (
    ALL_LANGUAGES,
    ExternalSarifAdapter,
)
from codekavach.analysis.engines.base import BuildTier, DistributionMode, EngineSpec

ENGINE_ID: Final = "codeql"

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="CodeQL (client-produced SARIF)",
    languages=ALL_LANGUAGES,
    tier=BuildTier.NO_BUILD,
    needs_build_inputs=True,
    output_format="sarif",
    spdx_licence="LicenseRef-CodeQL-Terms",
    distribution=DistributionMode.EVALUATION_ONLY,
    hosted_allowed=False,
    scans_proprietary_code=False,
    default_enabled=False,
    homepage="https://codeql.github.com/",
)


class CodeqlSarifAdapter(ExternalSarifAdapter):
    """Reads a CodeQL SARIF log; never runs CodeQL."""

    spec: EngineSpec = SPEC
    fixed_sub_id: ClassVar[str | None] = ENGINE_ID

    def install_hint(self) -> str:
        """The client runs CodeQL under their own licence and lists the SARIF file."""
        return (
            "CodeKavach never runs CodeQL: the client produces a SARIF log under their own "
            "licence and lists it in engines.options.codeql.options.paths"
        )
