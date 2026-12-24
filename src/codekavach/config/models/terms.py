"""What a provider does with the payloads it receives, as one record of facts.

Owning epic: E22 (used by ``config.provider_terms`` and by ``llm.providers.<id>.terms``).
"""

from datetime import date
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

Unknown = Literal["unknown"]


class TermsEntry(BaseModel):
    """Base of the records in a terms file: unknown keys are an error."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class ProviderTerms(TermsEntry):
    """What one provider's own page said on the day it was read."""

    operator: str = Field(
        min_length=1, max_length=120, description="Who runs the service, as reports name it."
    )
    hosting: Literal["offline", "self", "vendor", "aggregator", "depends"] = Field(
        description="Who holds the payloads; an aggregator passes them on to another vendor."
    )
    hosts: tuple[str, ...] = Field(
        default=(), description="Hosts the entry applies to (terms file only)."
    )
    retention_days: int | Literal["depends"] | Unknown = Field(
        default="unknown", description="Days that requests and answers are kept."
    )
    training: Literal["no", "depends"] | Unknown = Field(
        default="unknown", description="Whether the provider trains on what it is sent."
    )
    zero_retention: Literal["agreement", "self-service", "depends", "not-found"] | Unknown = Field(
        default="unknown", description="How zero retention can be had."
    )
    zero_retention_exclusions: tuple[str, ...] = Field(
        default=(), description="What a zero-retention agreement does not cover."
    )
    note: str = Field(default="", max_length=600, description="One further sentence.")
    docs_url: str | None = Field(
        default=None, max_length=500, description="The page the facts were read from (https)."
    )
    checked: date | None = Field(
        default=None, description="The day the page was read; needed to state any fact."
    )

    @model_validator(mode="after")
    def _facts_have_a_date(self) -> "ProviderTerms":
        facts = (self.retention_days, self.training, self.zero_retention)
        if self.checked is None and any(fact != "unknown" for fact in facts):
            raise ValueError("terms need the date they were checked")
        if self.docs_url is not None and urlsplit(self.docs_url).scheme != "https":
            raise ValueError("docs_url must be an https address")
        if isinstance(self.retention_days, int) and self.retention_days < 0:
            raise ValueError("retention_days must not be negative")
        return self

    @property
    def aggregator(self) -> bool:
        """Whether the provider passes payloads on to the vendor of the model."""
        return self.hosting == "aggregator"
