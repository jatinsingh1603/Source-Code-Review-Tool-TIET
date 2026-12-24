"""The closed vocabulary of placeholder subtypes.

Owning epic: E08.

**E08 owns this vocabulary.** A placeholder such as ``<SECRET:aws_access_key:1>`` carries the
detector type because the type is evidence (CWE-798, CWE-359) while the value is not. The
subtype is therefore a constant from this module and **never derived from the matched text**: a
subtype computed from a value would put the value into the payload, which neither the placeholder
grammar (E02-12) nor ``SanitisedPayload`` can catch.

Adding a subtype needs three things in one change: a line here, a detector that emits it, and an
entry in the detector corpus (``tests/fixtures/detect/corpus``) that exercises it. The seed
members below are the ones E08-02 (secrets) and E08-03 (personal data and domain terms) implement.

**Coarse labels.** An exact subtype says more than that a credential or a personal value is there:
``razorpay_key_secret`` names a payment vendor and ``gstin`` a country. :data:`COARSE_LABELS` maps
each subtype to one of a few classes that name neither; a payload for a public provider carries the
class (``privacy.redact.label_detail``) and the subtype stays on this machine.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from codekavach.core.models import PlaceholderKind

SECRET_SUBTYPES: Final = frozenset(
    {
        "anthropic_api_key",
        "aws_access_key",
        "aws_secret_key",
        "azure_client_secret",
        "azure_storage_connection_string",
        "basic_auth_url",
        "connection_string",
        "docker_registry_auth",
        "gcp_api_key",
        "gcp_service_account_key",
        "generic_credential",
        "github_token",
        "gitlab_token",
        "high_entropy_string",
        "huggingface_token",
        "jwt",
        "npm_token",
        "openai_api_key",
        "paytm_merchant_key",
        "private_key_block",
        "pypi_token",
        "razorpay_key_id",
        "razorpay_key_secret",
        "sendgrid_api_key",
        "slack_token",
        "slack_webhook",
        "ssh_private_key",
        "stripe_restricted_key",
        "stripe_secret_key",
        "twilio_api_key",
        "vault_token",
    }
)
PII_SUBTYPES: Final = frozenset(
    {
        "aadhaar_number",
        "aadhaar_vid",
        "abha_number",
        "au_tfn",
        "bank_account_number",
        "br_cpf",
        "ca_sin",
        "cin",
        "credit_card",
        "date_of_birth",
        "driving_licence",
        "email",
        "gstin",
        "ifsc_code",
        "indian_mobile",
        "iban",
        "ipv4",
        "ipv6",
        "mac_address",
        "nhs_number",
        "pan_number",
        "passport_number",
        "phone_intl",
        "sg_nric",
        "tan_number",
        "uan",
        "uk_nino",
        "upi_id",
        "us_ssn",
        "vehicle_registration",
        "voter_id",
    }
)
# Subtypes only the optional named-entity detector emits (E08-04). They are in the vocabulary so
# a placeholder such as <PII:person_name:1> is valid, but no format detector produces them, so
# ``PII_SUBTYPES`` (the formats E08-03 implements) does not list them.
NER_SUBTYPES: Final = frozenset({"location", "nric_or_national_id", "organisation", "person_name"})
TERM_SUBTYPES: Final = frozenset({"domain"})

VOCABULARY: Final[Mapping[PlaceholderKind, frozenset[str]]] = MappingProxyType(
    {
        PlaceholderKind.SECRET: SECRET_SUBTYPES,
        PlaceholderKind.PII: PII_SUBTYPES | NER_SUBTYPES,
        PlaceholderKind.TERM: TERM_SUBTYPES,
    }
)

_COARSE: Final[Mapping[PlaceholderKind, Mapping[str, frozenset[str]]]] = {
    PlaceholderKind.SECRET: {
        "key": frozenset(
            {
                "anthropic_api_key",
                "aws_access_key",
                "aws_secret_key",
                "azure_client_secret",
                "gcp_api_key",
                "high_entropy_string",
                "openai_api_key",
                "paytm_merchant_key",
                "razorpay_key_id",
                "razorpay_key_secret",
                "sendgrid_api_key",
                "stripe_restricted_key",
                "stripe_secret_key",
                "twilio_api_key",
            }
        ),
        "token": frozenset(
            {
                "github_token",
                "gitlab_token",
                "huggingface_token",
                "jwt",
                "npm_token",
                "pypi_token",
                "slack_token",
                "vault_token",
            }
        ),
        "password": frozenset({"docker_registry_auth", "generic_credential"}),
        "connection": frozenset(
            {
                "azure_storage_connection_string",
                "basic_auth_url",
                "connection_string",
                "slack_webhook",
            }
        ),
        "private_key": frozenset(
            {"gcp_service_account_key", "private_key_block", "ssh_private_key"}
        ),
    },
    PlaceholderKind.PII: {
        "contact": frozenset({"email", "indian_mobile", "location", "phone_intl"}),
        "person": frozenset({"person_name"}),
        "network": frozenset({"ipv4", "ipv6", "mac_address"}),
        "date": frozenset({"date_of_birth"}),
        "identifier": frozenset(
            {
                "aadhaar_number",
                "aadhaar_vid",
                "abha_number",
                "au_tfn",
                "bank_account_number",
                "br_cpf",
                "ca_sin",
                "cin",
                "credit_card",
                "driving_licence",
                "gstin",
                "iban",
                "ifsc_code",
                "nhs_number",
                "nric_or_national_id",
                "organisation",
                "pan_number",
                "passport_number",
                "sg_nric",
                "tan_number",
                "uan",
                "uk_nino",
                "upi_id",
                "us_ssn",
                "vehicle_registration",
                "voter_id",
            }
        ),
    },
    PlaceholderKind.TERM: {"domain": frozenset({"domain"})},
}
COARSE_LABELS: Final[Mapping[PlaceholderKind, Mapping[str, str]]] = MappingProxyType(
    {
        kind: MappingProxyType(
            {subtype: label for label, subtypes in classes.items() for subtype in subtypes}
        )
        for kind, classes in _COARSE.items()
    }
)
# Every label a placeholder of ours can carry, in either detail.
LABELS: Final[Mapping[PlaceholderKind, frozenset[str]]] = MappingProxyType(
    {kind: VOCABULARY[kind] | frozenset(_COARSE[kind]) for kind in VOCABULARY}
)

# Subtypes that name a broad class rather than a specific format. Overlap resolution prefers a
# specific subtype to one of these when everything else is equal.
GENERIC_SUBTYPES: Final = frozenset({"generic_credential", "high_entropy_string", "phone_intl"})


class UnknownSubtype(ValueError):  # noqa: N818 - the name is fixed by the E08-01 issue text
    """A subtype that is not in the closed vocabulary for its kind."""


def validate_subtype(kind: PlaceholderKind, subtype: str) -> None:
    """Raise :class:`UnknownSubtype` unless ``subtype`` is registered for ``kind``.

    The message does not repeat the subtype: a detector that built it from matched text would
    otherwise print that text.
    """
    if subtype not in VOCABULARY[kind]:
        raise UnknownSubtype(f"the subtype is not in the {kind.value} vocabulary")


def coarse_label(kind: PlaceholderKind, subtype: str) -> str:
    """The class a placeholder of ``subtype`` names when exact labels are not allowed.

    Raises:
        UnknownSubtype: ``subtype`` is not in the vocabulary of ``kind``.
    """
    validate_subtype(kind, subtype)
    return COARSE_LABELS[kind][subtype]


def is_coarse(kind: PlaceholderKind, label: str) -> bool:
    """True when ``label`` is one of the classes of ``kind``."""
    return label in _COARSE[kind]


def is_specific(subtype: str) -> bool:
    """True when ``subtype`` names a specific format (not one of the broad classes)."""
    return subtype not in GENERIC_SUBTYPES
