"""What a scan records about its payloads without the sanitised text.

Owning epic: E13. MVP; extended by E11, which adds per-candidate rounds.

``DisclosureRows`` holds counts and fractions for the report's privacy attestation. ``PayloadStub``
is a payload minus its text: the text of a payload is held only by the ledger (it is never
serialised into an artefact), so ``privacy inspect`` rebuilds a payload from its stub and the
ledger entry with the same hash. Neither holds a path, a symbol or code.
"""

from typing import ClassVar, Final

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.ids import CandidateIdField, PayloadIdField, SliceIdField
from codekavach.core.models.payload import LineMapEntry, PayloadFacts

NOT_PERTURBED: Final = "not_perturbed_"
"""Prefix of the figures that name a structure perturbation and what it could not change."""
ROLE_HINTS: Final = "role_hints"
"""How many payloads show a name with a role behind it (``privacy.pseudonym.role_hints``)."""


class DisclosureRows(KavachModel):
    """Named figures such as ``repository_fraction_pct`` and ``files``, in print order."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    rows: tuple[tuple[str, str], ...] = ()

    def get(self, name: str, default: str = "0") -> str:
        """The value of figure ``name``, or ``default`` when it was not recorded."""
        return dict(self.rows).get(name, default)

    def detector_gaps(self) -> tuple[tuple[str, str], ...]:
        """The optional detectors the scan asked for and did without, each with the reason.

        A ``detector_<name>`` row holds a count, ``off``, ``ready`` or why it was not usable.
        """
        gaps: list[tuple[str, str]] = []
        for name, value in self.rows:
            if name == "detector_plugins_failed" and value != "0":
                gaps.append(("plugins", f"{value} could not be loaded"))
            elif (
                name.startswith("detector_")
                and not value.isdigit()
                and value not in {"off", "ready"}
            ):
                gaps.append((name.removeprefix("detector_"), value))
        return tuple(gaps)

    def perturbation_gaps(self) -> tuple[tuple[str, str], ...]:
        """The ``privacy.perturb`` changes that do not know a language of the scan's payloads.

        Each comes with the payloads it left as they were: ``"3 (ruby 2, yaml 1)"``.
        """
        return tuple(
            (name.removeprefix(NOT_PERTURBED), value)
            for name, value in self.rows
            if name.startswith(NOT_PERTURBED)
        )


class PayloadStub(KavachModel):
    """A sanitised payload without its text; ``payload_hash`` names the ledger entry holding it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    id: PayloadIdField
    candidate_id: CandidateIdField
    slice_id: SliceIdField | None
    level: PrivacyLevel
    pseudonym_count: int = Field(ge=0)
    line_map: tuple[LineMapEntry, ...] = ()
    payload_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    facts: PayloadFacts | None = None
    detected: dict[str, str] = Field(
        default_factory=dict,
        description="The exact detector type of each placeholder whose label is coarse.",
    )
