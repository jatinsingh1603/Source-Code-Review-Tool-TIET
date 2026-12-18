"""The L4 fact schema and the closed-vocabulary proof (E27-01)."""

import pytest
from pydantic import ValidationError

from codekavach.core.models import Language
from codekavach.privacy.ir.schema import (
    AbstractionError,
    Fact,
    FactBundle,
    FactKind,
    VocabularyVersionError,
    assert_closed_vocabulary,
    is_public_api,
)
from codekavach.privacy.ir.vocab import PositionFact
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist

PYTHON = PublicAllowlist.bundled(Language.PYTHON)


def bundle(*facts: Fact) -> FactBundle:
    return FactBundle(cwe=(89,), language=Language.PYTHON, facts=facts)


def test_a_valid_bundle_passes_and_hashes_stably() -> None:
    good = bundle(
        Fact(id="f1", kind=FactKind.SOURCE, value="http_param", attributes=(("param_index", 0),)),
        Fact(id="f2", kind=FactKind.SINK, value="sql_execute", api="db.execute"),
        Fact(id="f3", kind=FactKind.SANITISER, value="none"),
    )
    assert_closed_vocabulary(good, allowlist=PYTHON)
    assert good.bundle_hash() == bundle(*good.facts).bundle_hash()
    assert good.fact("f2") is not None
    assert good.fact("f9") is None


@pytest.mark.parametrize(
    "fact",
    [
        Fact(id="f1", kind=FactKind.SINK, value="payee_lookup"),
        Fact(id="f1", kind=FactKind.SINK, value="sql_execute", api="kavach_ledger.post"),
        Fact(id="f1", kind=FactKind.SOURCE, value="http_param", api="db.execute"),
        Fact(id="f1", kind=FactKind.PATH, attributes=(("path_length", 33),)),
        Fact(id="f1", kind=FactKind.PATH, attributes=(("salary", 1),)),
        Fact(id="f1", kind=FactKind.PATH, value="sql_select"),
        Fact(id="f1", kind=FactKind.SINK, value="sql_execute", position=PositionFact.BEFORE_SINK),
    ],
    ids=[
        "value",
        "private-api",
        "api-on-source",
        "unclamped",
        "attribute",
        "value-on-path",
        "position-on-sink",
    ],
)
def test_out_of_vocabulary_values_raise(fact: Fact) -> None:
    with pytest.raises(AbstractionError) as caught:
        assert_closed_vocabulary(bundle(fact), allowlist=PYTHON)
    assert "payee" not in str(caught.value)
    assert "kavach_ledger" not in str(caught.value)


def test_a_stored_bundle_of_another_version_is_refused() -> None:
    with pytest.raises((VocabularyVersionError, ValidationError)):
        FactBundle(version=2)


def test_fact_ids_are_dense_and_ordered() -> None:
    with pytest.raises(ValidationError):
        bundle(Fact(id="f2", kind=FactKind.SANITISER, value="none"))


@pytest.mark.parametrize(
    ("name", "public"),
    [
        ("eval", True),
        ("pickle.loads", True),
        ("subprocess.run", True),
        ("cur.execute", False),
        ("ledger_service.post", False),
        ("", False),
    ],
)
def test_public_api_rule(name: str, *, public: bool) -> None:
    assert is_public_api(name, PYTHON) is public
    assert is_public_api(name, None) is False
