"""E26-02: the literal policy (numbers, enumeration strings, security keep-list) and the
structure perturbations with their own checks."""

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.core.models import Language, LineMapEntry, SanitisedPayload
from codekavach.core.models.enums import SegmentRole, SliceStrategy
from codekavach.core.models.location import CodeRegion
from codekavach.core.models.slice import CodeSlice, SliceSegment
from codekavach.core.models.text import RawCode, SanitisedText
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.literals import shape_content
from codekavach.privacy.pseudonymise.numbers import NumberContext, NumberSite, generalise_number
from codekavach.privacy.pseudonymise.perturb import (
    PERTURBATIONS,
    NormaliseLayout,
    Perturbed,
    ReorderIndependentStatements,
    apply_perturbations,
    enabled_perturbations,
)
from codekavach.privacy.pseudonymise.policy import (
    DEFAULT_POLICY,
    LiteralPolicy,
    current_policy,
    use_policy,
)
from tests.support.factories import CANDIDATE_ID, SLICE_ID, make_payload

SALT = ScanSalt(bytes(range(32)))
OTHER = NumberContext(site=NumberSite.COMPARISON, name="amount")


class Allow:
    def is_public(self, word: str) -> bool:
        return False


def shaped(content: str) -> str:
    generator = PseudonymGenerator(SALT)
    return shape_content(content, "natural", generator=generator, allowlist=Allow())[0]


# ---- the literal policy ------------------------------------------------------------------------


def test_the_default_policy_buckets_numbers_and_tokenises_enums() -> None:
    assert current_policy() is DEFAULT_POLICY
    assert generalise_number("50000", OTHER) == "10000"
    assert re.fullmatch(r"const_\d+", shaped("SUPER_ADMIN"))


def test_keep_mode_and_the_keep_list_send_numbers_as_written() -> None:
    with use_policy(LiteralPolicy(numeric_mode="keep")):
        assert generalise_number("50000", OTHER) == "50000"
    with use_policy(LiteralPolicy(keep_numbers=frozenset({Decimal(50000)}))):
        assert generalise_number("50000", OTHER) == "50000"
        assert generalise_number("40000", OTHER) == "10000"
    assert generalise_number("50000", OTHER) == "10000"  # the policy ends with the block


def test_enum_keep_mode_and_the_security_keep_list() -> None:
    with use_policy(LiteralPolicy(enum_mode="keep")):
        assert shaped("SUPER_ADMIN") == "SUPER_ADMIN"
    with use_policy(LiteralPolicy(security_vocabulary_keeplist=True)):
        assert shaped("ADMIN") == "ADMIN"
        assert shaped("READ_WRITE") == "READ_WRITE"
        assert re.fullmatch(r"const_\d+", shaped("FESTIVAL_BONUS"))  # not generic vocabulary
    assert re.fullmatch(r"const_\d+", shaped("ADMIN"))


def test_the_policy_comes_from_privacy_literals() -> None:
    settings = Settings.model_validate(
        {"privacy": {"literals": {"numeric_mode": "keep", "keep_numbers": [7, 7, 42]}}}
    )
    policy = LiteralPolicy.from_settings(settings.privacy.literals)
    assert policy.numeric_mode == "keep" and policy.keep_numbers == {Decimal(7), Decimal(42)}


def test_the_keep_list_is_restricted_for_untrusted_project_configuration() -> None:
    from codekavach.config.trust import RESTRICTED_PATTERNS  # noqa: PLC0415

    assert "privacy.literals.security_vocabulary_keeplist" in RESTRICTED_PATTERNS


# ---- perturbations -----------------------------------------------------------------------------

CONTEXT = "def helper():\n\tx = 1\n\ty = 2   \n\treturn x\n"
PRIMARY = "def fn_1(param_1):\n    a = param_1\n    b = 3\n    return db.execute(a)\n"


def two_segments() -> CodeSlice:
    return CodeSlice(
        id=SLICE_ID,
        candidate_id=CANDIDATE_ID,
        language=Language.PYTHON,
        strategy=SliceStrategy.ENCLOSING_FUNCTION,
        segments=(
            SliceSegment(
                path="a.py",
                region=CodeRegion(start_line=10, end_line=13),
                text=RawCode(CONTEXT),
            ),
            SliceSegment(
                path="b.py",
                region=CodeRegion(start_line=100, end_line=103),
                text=RawCode(PRIMARY),
                role=SegmentRole.PRIMARY,
            ),
        ),
        token_estimate=64,
    )


LINE_MAP = (
    LineMapEntry(payload_start_line=1, payload_end_line=4, segment_index=0, file_start_line=10),
    LineMapEntry(payload_start_line=5, payload_end_line=8, segment_index=1, file_start_line=100),
)


def test_layout_normalisation_reindents_by_depth_and_keeps_every_line() -> None:
    before = Perturbed(CONTEXT + PRIMARY, LINE_MAP)
    after = NormaliseLayout().apply(before, two_segments())
    NormaliseLayout().check(before, after, two_segments())
    assert after.text.splitlines()[1:3] == ["    x = 1", "    y = 2"]
    assert len(after.text.splitlines()) == 8 and after.line_map == LINE_MAP


def test_reordering_swaps_independent_context_lines_and_the_line_map_follows() -> None:
    before = Perturbed(CONTEXT + PRIMARY, LINE_MAP)
    reorder = ReorderIndependentStatements()
    after = reorder.apply(before, two_segments())
    reorder.check(before, after, two_segments())
    lines = after.text.splitlines()
    assert lines[1].strip() == "y = 2" and lines[2].strip() == "x = 1"
    assert lines[4:] == PRIMARY.splitlines()  # the candidate's own code never moves
    mapped = {
        line: entry.file_start_line + line - entry.payload_start_line
        for entry in after.line_map
        for line in range(entry.payload_start_line, entry.payload_end_line + 1)
    }
    assert mapped[2] == 12 and mapped[3] == 11 and mapped[6] == 101


def test_dependent_statements_are_not_reordered() -> None:
    dependent = "def helper():\n    x = 1\n    y = x\n    return y\n"
    before = Perturbed(dependent + PRIMARY, LINE_MAP)
    assert ReorderIndependentStatements().apply(before, two_segments()) == before


def test_a_check_that_fails_aborts_with_a_pseudonym_error() -> None:
    before = Perturbed(CONTEXT + PRIMARY, LINE_MAP)
    broken = Perturbed(CONTEXT + PRIMARY + "extra = (\n", LINE_MAP)
    with pytest.raises(PseudonymError):
        NormaliseLayout().check(before, broken, two_segments())


@dataclass
class Result:
    payload: SanitisedPayload
    batch: object
    provenance: object


def test_apply_runs_the_enabled_perturbations_and_rehashes_the_payload() -> None:
    payload = make_payload(text=SanitisedText(CONTEXT + PRIMARY), line_map=LINE_MAP)
    result = Result(payload, "batch", "provenance")
    names = enabled_perturbations(
        Settings.model_validate(
            {"privacy": {"perturb": {"normalise_layout": True}}}
        ).privacy.perturb
    )
    assert names == ("normalise_layout",)
    changed: Any = apply_perturbations(result, names, two_segments())  # type: ignore[arg-type]
    assert changed.payload.text.expose() != payload.text.expose()
    assert changed.payload.payload_hash != payload.payload_hash
    assert changed.batch == "batch"
    unchanged: Any = apply_perturbations(result, (), two_segments())  # type: ignore[arg-type]
    assert unchanged is result


def test_every_perturbation_is_off_by_default_and_the_uncovered_ones_change_nothing() -> None:
    assert enabled_perturbations(Settings().privacy.perturb) == ()
    before = Perturbed(CONTEXT + PRIMARY, LINE_MAP)
    for name in ("elide_dead_context", "inline_neutral_helpers", "outline_neutral_blocks"):
        assert PERTURBATIONS[name].apply(before, two_segments()) == before
