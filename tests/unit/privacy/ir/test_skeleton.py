"""String skeletons: shape, never text (E27-01)."""

import pytest

from codekavach.core.models import Location
from codekavach.parsing.models import LiteralSpan
from codekavach.privacy.ir.schema import FactKind
from codekavach.privacy.ir.skeleton import classify_skeleton, skeleton_counts, skeleton_facts
from codekavach.privacy.ir.vocab import CLAMP, SkeletonClass

WHERE = Location(path="a.py", start_line=1, end_line=1)


def span(text: str) -> LiteralSpan:
    return LiteralSpan(location=WHERE, kind="natural", raw_text=text)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('"SELECT * FROM premium_accounts WHERE id = %s"', SkeletonClass.SQL_SELECT),
        ('"  insert into ledger values (?)"', SkeletonClass.SQL_INSERT),
        ('"UPDATE payees SET name = ?"', SkeletonClass.SQL_UPDATE),
        ('"DELETE FROM sessions"', SkeletonClass.SQL_DELETE),
        ('"DROP TABLE audit"', SkeletonClass.SQL_DDL),
        ('"zip -r {name} {folder}"', SkeletonClass.SHELL_COMMAND),
        ('"https://ledger.example.invalid/hook"', SkeletonClass.URL),
        ('"../reports/statement.pdf"', SkeletonClass.FILESYSTEM_PATH),
        ('"Hello {name}"', SkeletonClass.FORMAT_STRING),
        (r'"^\d{4}$"', SkeletonClass.REGULAR_EXPRESSION),
        ('"<h1>Welcome back</h1>"', SkeletonClass.HTML),
        ('"Your statement is ready to download"', SkeletonClass.NATURAL_LANGUAGE),
        ('"x7"', SkeletonClass.OPAQUE),
        ('""', SkeletonClass.OPAQUE),
    ],
)
def test_classification(text: str, expected: SkeletonClass) -> None:
    assert classify_skeleton(span(text)) is expected


def test_counts_are_clamped_and_facts_carry_no_text() -> None:
    literals = [span('"SELECT premium_secret FROM t"')] * (CLAMP + 5)
    assert skeleton_counts(literals) == [(SkeletonClass.SQL_SELECT, CLAMP)]
    (fact,) = skeleton_facts(literals)
    assert fact.kind is FactKind.LITERAL_SHAPE
    assert "premium_secret" not in fact.model_dump_json()
