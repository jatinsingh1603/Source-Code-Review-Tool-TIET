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
    assert generalise_number("50000", OTHER) == "11111"
    assert re.fullmatch(r"const_\d+", shaped("SUPER_ADMIN"))


def test_keep_mode_and_the_keep_list_send_numbers_as_written() -> None:
    with use_policy(LiteralPolicy(numeric_mode="keep")):
        assert generalise_number("50000", OTHER) == "50000"
    with use_policy(LiteralPolicy(keep_numbers=frozenset({Decimal(50000)}))):
        assert generalise_number("50000", OTHER) == "50000"
        assert generalise_number("40000", OTHER) == "11111"
    assert generalise_number("50000", OTHER) == "11111"  # the policy ends with the block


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


def test_every_perturbation_is_off_by_default() -> None:
    assert enabled_perturbations(Settings().privacy.perturb) == ()
    assert set(PERTURBATIONS) == {
        "normalise_layout",
        "reorder_independent_statements",
        "elide_dead_context",
        "inline_neutral_helpers",
        "outline_neutral_blocks",
    }


HELPERS = (
    "def fn_2(param_2, param_3):\n"
    "    return param_2 + param_3 * 2\n"
    "def fn_3(param_4):\n"
    "    var_1 = 5\n"
    "    var_2 = var_9\n"
    "    var_3 = 7\n"
    "    var_4 = fn_2(param_4, 1)\n"
    "    return var_4\n"
)
EVIDENCE = "def fn_1(param_1):\n    a = param_1\n    return db.execute(a)\n"


def path_slice(context: str, evidence: str) -> CodeSlice:
    return CodeSlice(
        id=SLICE_ID,
        candidate_id=CANDIDATE_ID,
        language=Language.PYTHON,
        strategy=SliceStrategy.ENCLOSING_FUNCTION,
        segments=(
            SliceSegment(
                path="a.py",
                region=CodeRegion(start_line=10, end_line=9 + context.count("\n")),
                text=RawCode(context),
            ),
            SliceSegment(
                path="b.py",
                region=CodeRegion(start_line=100, end_line=99 + evidence.count("\n")),
                text=RawCode(evidence),
                role=SegmentRole.PRIMARY,
            ),
        ),
        token_estimate=64,
    )


def path_map(context: str, evidence: str) -> tuple[LineMapEntry, ...]:
    n = context.count("\n")
    return (
        LineMapEntry(payload_start_line=1, payload_end_line=n, segment_index=0, file_start_line=10),
        LineMapEntry(
            payload_start_line=n + 1,
            payload_end_line=n + evidence.count("\n"),
            segment_index=1,
            file_start_line=100,
        ),
    )


def perturb(name: str, context: str, evidence: str = EVIDENCE) -> tuple[Perturbed, Perturbed]:
    slice_ = path_slice(context, evidence)
    before = Perturbed(context + evidence, path_map(context, evidence))
    after = PERTURBATIONS[name].apply(before, slice_)
    PERTURBATIONS[name].check(before, after, slice_)
    return before, after


def test_dead_stores_off_the_path_become_pass_and_every_line_stays() -> None:
    before, after = perturb("elide_dead_context", HELPERS)
    lines = after.text.splitlines()
    assert lines[3:6] == ["    pass"] * 3
    assert lines[6] == "    var_4 = fn_2(param_4, 1)"  # read later, so it stays
    assert lines[8:] == EVIDENCE.splitlines() and after.line_map == before.line_map


def test_a_store_whose_name_the_path_uses_is_kept() -> None:
    context = "def fn_3(param_4):\n    a = 5\n    return param_4\n"
    before, after = perturb("elide_dead_context", context)
    assert after == before


def test_a_single_use_pure_helper_is_inlined_and_its_definition_goes() -> None:
    _, after = perturb("inline_neutral_helpers", HELPERS)
    lines = after.text.splitlines()
    assert lines[:2] == ["pass", "pass"]
    assert lines[6] == "    var_4 = ((param_4) + (1) * 2)"
    assert "fn_2" not in after.text


PURE = "def fn_2(param_2):\n    return param_2\n"


@pytest.mark.parametrize(
    "context",
    [
        # a call in the body could have a side effect
        "def fn_2(param_2):\n    return log(param_2)\ndef fn_3():\n    x = fn_2(1)\n    return x\n",
        # a free name could resolve differently at the call site
        "def fn_2(param_2):\n    return param_2 + k\ndef fn_3():\n    x = fn_2(1)\n    return x\n",
        # called twice
        PURE + "def fn_3():\n    x = fn_2(1)\n    return fn_2(x)\n",
        # the call sits in a try block
        PURE + "def fn_3():\n    try:\n        x = fn_2(1)\n    finally:\n        pass\n",
        # the call sits in a loop body the path may re-enter
        PURE + "def fn_3(q):\n    for i in q:\n        x = fn_2(i)\n",
        # defaults are refused
        "def fn_2(param_2=1):\n    return param_2\ndef fn_3():\n    x = fn_2(1)\n    return x\n",
    ],
)
def test_helpers_that_are_not_neutral_are_never_inlined(context: str) -> None:
    before, after = perturb("inline_neutral_helpers", context)
    assert after == before


def test_a_helper_called_from_the_path_is_not_inlined() -> None:
    context = "def fn_2(param_2):\n    return param_2 * 2\n"
    evidence = "def fn_1(param_1):\n    a = fn_2(param_1)\n    return db.execute(a)\n"
    before, after = perturb("inline_neutral_helpers", context, evidence)
    assert after == before


def test_a_closed_run_moves_into_a_new_helper_in_place() -> None:
    before, after = perturb("outline_neutral_blocks", HELPERS)
    lines = after.text.splitlines()
    assert lines[3] == "    def fn_4(): var_1 = 5; var_2 = var_9; var_3 = 7"
    assert lines[4] == "    fn_4()"
    assert lines[5] == ""
    assert len(lines) == len(before.text.splitlines()) and after.line_map == before.line_map
    assert lines[8:] == EVIDENCE.splitlines()


def test_a_run_inside_a_loop_or_touching_shared_names_is_not_outlined() -> None:
    loop = "def fn_3(q):\n    for i in q:\n        a1 = 1\n        a2 = 2\n"
    shared = "def fn_3():\n    a1 = 1\n    a2 = 2\n    return a1\n"
    for context in (loop, shared):
        before, after = perturb("outline_neutral_blocks", context)
        assert after == before


def test_taint_step_lines_are_part_of_the_path() -> None:
    step = "def fn_3():\n    a1 = 1\n    a2 = 2\n    return 0\n"
    slice_ = path_slice(step, EVIDENCE)
    slice_ = slice_.model_copy(
        update={
            "segments": (
                slice_.segments[0].model_copy(update={"role": SegmentRole.TAINT_STEP}),
                slice_.segments[1],
            )
        }
    )
    before = Perturbed(step + EVIDENCE, path_map(step, EVIDENCE))
    for name in ("elide_dead_context", "outline_neutral_blocks", "reorder_independent_statements"):
        assert PERTURBATIONS[name].apply(before, slice_) == before
    plain = path_slice(step, EVIDENCE)
    assert PERTURBATIONS["outline_neutral_blocks"].apply(before, plain) != before


def test_a_helper_perturbation_that_touches_the_path_fails_its_check() -> None:
    slice_ = path_slice(HELPERS, EVIDENCE)
    before = Perturbed(HELPERS + EVIDENCE, path_map(HELPERS, EVIDENCE))
    tampered = Perturbed(
        before.text.replace("return db.execute(a)", "return db.execute(b)"), before.line_map
    )
    for name in ("elide_dead_context", "inline_neutral_helpers", "outline_neutral_blocks"):
        with pytest.raises(PseudonymError):
            PERTURBATIONS[name].check(before, tampered, slice_)


def test_helper_perturbations_leave_other_languages_alone() -> None:
    slice_ = path_slice(HELPERS, EVIDENCE).model_copy(update={"language": Language.JAVA})
    before = Perturbed(HELPERS + EVIDENCE, path_map(HELPERS, EVIDENCE))
    for name in ("elide_dead_context", "inline_neutral_helpers", "outline_neutral_blocks"):
        assert PERTURBATIONS[name].apply(before, slice_) == before
