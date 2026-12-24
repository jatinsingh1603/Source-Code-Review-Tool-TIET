"""National identifiers: the check, the context words and the published source of each format.

Owning epic: E08.

``formats.py`` holds the table of formats; this module holds what the identifiers of one country
need beyond a pattern. Three rules decide how a format is matched:

* a **check digit** the issuer defines is always verified, so one number in ten or in a hundred
  that merely has the right length passes;
* a **distinctive shape** (``AAA-GG-SSSS``, ``ddd.ddd.ddd-dd``, 21 characters of a company number)
  is accepted wherever it stands;
* everything else needs a **context word** near it, on the same line: ten digits are an NHS number
  after ``nhs`` and an order number anywhere else. The egress guard runs the same formats over the
  request, and there a false hit costs a finding its review.

``SOURCES`` names who defines each format and a page that describes it. No identifier in this
module or its tests is an issued one.
"""

from collections.abc import Mapping
from itertools import pairwise
from types import MappingProxyType
from typing import Final

from codekavach.privacy.detect.pii.checksums import luhn, verhoeff
from codekavach.privacy.detect.safe_regex import safe_compile

# The states and union territories of India as they stand in a driving licence, a registration
# mark or a company number, with the former codes that are still in circulation.
INDIAN_STATES: Final = frozenset(
    (
        "AN", "AP", "AR", "AS", "BR", "CG", "CH", "CT", "DD", "DL", "DN", "GA", "GJ", "HP", "HR",
        "JH", "JK", "KA", "KL", "LA", "LD", "MH", "ML", "MN", "MP", "MZ", "NL", "OD", "OR", "PB",
        "PY", "PN", "RJ", "SK", "TG", "TN", "TR", "TS", "TZ", "UA", "UK", "UP", "UR", "UT", "WB",
    )
)  # fmt: skip
_COMPANY_CLASSES: Final = frozenset(
    ("FLC", "FTC", "GAP", "GAT", "GOI", "NPL", "OPC", "PLC", "PTC", "SGC", "ULL", "ULT")
)
_NINO_PREFIXES_NOT_USED: Final = frozenset({"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"})

SOURCES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "voter_id": "Election Commission of India, EPIC number; "
        "https://en.wikipedia.org/wiki/Voter_ID_(India)",
        "driving_licence": "Ministry of Road Transport and Highways, Sarathi licence number; "
        "https://en.wikipedia.org/wiki/Driving_licence_in_India",
        "vehicle_registration": "Central Motor Vehicles Rules 1989, rule 50, and the BH series of "
        "2021; https://en.wikipedia.org/wiki/Vehicle_registration_plates_of_India",
        "abha_number": "National Health Authority, ABHA number of 14 digits; "
        "https://en.wikipedia.org/wiki/Ayushman_Bharat_Digital_Mission",
        "aadhaar_vid": "UIDAI circular 1 of 2018 (16 digits, the last a Verhoeff check digit); "
        "https://uidai.gov.in/images/46Circular_for_Implementation_of_Virtual_ID_UID_Token_and_"
        "Limited_KYC_0001_compressed.pdf",
        "uan": "Employees' Provident Fund Organisation, 12-digit account number; "
        "https://en.wikipedia.org/wiki/Universal_Account_Number",
        "tan_number": "Income-tax Department (four letters, five digits, one letter); "
        "https://en.wikipedia.org/wiki/Tax_Deduction_and_Collection_Account_Number",
        "cin": "Ministry of Corporate Affairs, 21-character number; "
        "https://en.wikipedia.org/wiki/Corporate_Identification_Number",
        "bank_account_number": "No national format: Indian banks issue 9 to 18 digits, so only a "
        "number named as an account number is taken.",
        "us_ssn": "Social Security Administration, POMS RM 10201.035 (numbers never assigned); "
        "https://secure.ssa.gov/poms.nsf/lnx/0110201035; and the taxpayer numbers (ITIN) that "
        "start with 9, https://en.wikipedia.org/wiki/Individual_Taxpayer_Identification_Number",
        "uk_nino": "HM Revenue and Customs, National Insurance Manual NIM39110; "
        "https://www.gov.uk/hmrc-internal-manuals/national-insurance-manual/nim39110",
        "nhs_number": "NHS Data Model and Dictionary, modulus 11 check digit; "
        "https://en.wikipedia.org/wiki/NHS_number",
        "sg_nric": "Immigration and Checkpoints Authority, NRIC and FIN; "
        "https://en.wikipedia.org/wiki/National_Registration_Identity_Card",
        "au_tfn": "Australian Taxation Office, weighted modulus 11 check; "
        "https://en.wikipedia.org/wiki/Tax_file_number",
        "ca_sin": "Employment and Social Development Canada, Luhn check digit; "
        "https://en.wikipedia.org/wiki/Social_insurance_number",
        "br_cpf": "Receita Federal, two modulus 11 check digits; "
        "https://en.wikipedia.org/wiki/CPF_number",
    }
)

# The words that turn a number into an identifier. They are searched in the text around the value
# after ``words_of``, so ``accountNumber``, ``ACCOUNT_NO`` and ``a/c no.`` are one spelling.
CONTEXTS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "voter_id": r"\b(?:epic|vote[rds]?|voters|voting|electors?|electoral|election)\b",
        "driving_licence": r"\b(?:dl|driving|drivers?|licen[cs]e)\b",
        "vehicle_registration": r"\b(?:vehicles?|registration|reg|rc|rto|plate|car|bike)\b",
        "abha_number": r"\b(?:abha|abdm|ndhm|health (?:id|account|card))\b",
        "aadhaar_vid": r"\b(?:vid|virtual id|virtual identity|aadhaar|aadhar|uidai)\b",
        "uan": r"\b(?:uan|epfo?|provident fund|universal account)\b",
        "bank_account_number": (
            r"\b(?:account|acct|acc|ac|a c) ?(?:numbers?|num|no|nbr|id)\b"
            r"|\b(?:bank|beneficiary|savings|current|salary|loan|payee|debit|credit)"
            r" (?:account|acct|acc|ac|a c)\b"
        ),
        "us_ssn": r"\b(?:ssn|social security|itin|taxpayer)\b",
        "uk_nino": r"\b(?:nino|national insurance|ni (?:number|num|no))\b",
        "nhs_number": r"\bnhs\b",
        "au_tfn": r"\b(?:tfn|tax file)\b",
        "ca_sin": r"\b(?:sin|social insurance|nas)\b",
        "br_cpf": r"\bcpf\b",
    }
)
# A form that is accepted without a context word.
DISTINCTIVE: Final[Mapping[str, str]] = MappingProxyType(
    {
        "us_ssn": r"[0-8]\d{2}-\d{2}-\d{4}",
        "uk_nino": r"[A-Z]{2}[\d ]+[A-D]",
        "br_cpf": r"\d{3}\.\d{3}\.\d{3}-\d{2}",
    }
)

_CAMEL: Final = safe_compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NOT_WORD: Final = safe_compile(r"[\W_]+")


def words_of(text: str) -> str:
    """``text`` as lower-case words with one space between them (``accountNo`` is two words)."""
    return _NOT_WORD.sub(" ", _CAMEL.sub(" ", text)).lower()


def has_context(subtype: str, value: str, before: str, after: str) -> bool:
    """Whether ``value`` may stand for ``subtype`` between ``before`` and ``after``."""
    wanted = CONTEXTS.get(subtype)
    if wanted is None:
        return True
    shape = DISTINCTIVE.get(subtype)
    if shape is not None and safe_compile(shape).fullmatch(value):
        return True
    return safe_compile(wanted).search(f"{words_of(before)} {words_of(after)}") is not None


# --- checks ----------------------------------------------------------------------------------


def digits_of(value: str) -> str:
    """The digits of ``value`` without its separators."""
    return "".join(char for char in value if char.isdigit())


def is_run(digits: str) -> bool:
    """All-same digits, or digits that go up (or down) by one: a placeholder, not a number."""
    if len(set(digits)) == 1:
        return True
    steps = {(int(b) - int(a)) % 10 for a, b in pairwise(digits)}
    return steps in ({1}, {9})


def valid_number(value: str) -> bool:
    """A number whose issuer publishes no check digit: anything but a run of digits."""
    return not is_run(digits_of(value))


def valid_vid(value: str) -> bool:
    """16 digits that start with 2 to 9 and satisfy the Verhoeff check."""
    digits = digits_of(value)
    return digits[0] in "23456789" and verhoeff(digits) and not is_run(digits)


def valid_state_prefix(value: str) -> bool:
    """A driving licence or registration mark whose first two letters are a state or territory."""
    return value[:2].isdigit() or value[:2] in INDIAN_STATES  # a digit first: the BH series


def valid_cin(value: str) -> bool:
    """A listing letter, industry code, state, year, company class and registration number."""
    return (
        value[6:8] in INDIAN_STATES
        and 1850 <= int(value[8:12]) <= 2100
        and value[12:15] in _COMPANY_CLASSES
    )


# The middle digits the IRS uses in a taxpayer number (ITIN) for people who have no SSN.
_ITIN_GROUPS: Final = frozenset({*range(50, 66), *range(70, 89), *range(90, 93), *range(94, 100)})


def valid_ssn(value: str) -> bool:
    """An SSN that can be assigned (not area 000 or 666, group 00, serial 0000), or an ITIN.

    An ITIN starts with 9 and takes the place of an SSN in every form that asks for one.
    """
    digits = digits_of(value)
    if digits[0] == "9":
        return int(digits[3:5]) in _ITIN_GROUPS
    return (
        digits[:3] not in {"000", "666"}
        and digits[3:5] != "00"
        and digits[5:] != "0000"
        and not is_run(digits)
    )


def valid_nino(value: str) -> bool:
    """A prefix that is in use; the pattern has checked its letters and the suffix."""
    return value[:2].upper() not in _NINO_PREFIXES_NOT_USED


def valid_nhs_number(value: str) -> bool:
    """Ten digits whose modulus 11 check digit is right."""
    digits = digits_of(value)
    remainder = 11 - sum(int(d) * (10 - i) for i, d in enumerate(digits[:9])) % 11
    return remainder != 10 and remainder % 11 == int(digits[9]) and not is_run(digits)


_NRIC_LETTERS: Final = {
    "S": (0, "JZIHGFEDCBA"),
    "T": (4, "JZIHGFEDCBA"),
    "F": (0, "XWUTRQPNMLK"),
    "G": (4, "XWUTRQPNMLK"),
    "M": (3, "XWUTRQPNJLK"),
}


def valid_nric(value: str) -> bool:
    """The check letter of an NRIC (S, T) or FIN (F, G, M)."""
    offset, letters = _NRIC_LETTERS[value[0]]
    weights = (2, 7, 6, 5, 4, 3, 2)
    total = offset + sum(int(d) * w for d, w in zip(value[1:8], weights, strict=True))
    return letters[total % 11] == value[8]


def valid_tfn(value: str) -> bool:
    """Nine digits whose weighted sum is a multiple of 11."""
    digits = digits_of(value)
    weights = (1, 4, 3, 7, 5, 8, 6, 9, 10)
    total = sum(int(d) * w for d, w in zip(digits, weights, strict=True))
    return total % 11 == 0 and not is_run(digits)


def valid_sin(value: str) -> bool:
    """Nine digits with a Luhn check digit; numbers that start with 0 or 8 are not issued."""
    digits = digits_of(value)
    return digits[0] not in "08" and luhn(digits) and not is_run(digits)


def valid_cpf(value: str) -> bool:
    """Eleven digits whose last two are the modulus 11 check digits of the others."""
    digits = digits_of(value)

    def check(length: int) -> int:
        total = sum(int(d) * (length + 1 - i) for i, d in enumerate(digits[:length]))
        return total * 10 % 11 % 10

    return check(9) == int(digits[9]) and check(10) == int(digits[10]) and not is_run(digits)


__all__ = ["CONTEXTS", "DISTINCTIVE", "INDIAN_STATES", "SOURCES", "has_context", "words_of"]
