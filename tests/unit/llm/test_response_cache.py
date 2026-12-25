"""The response cache: whose answers it serves, for how long, and what is on disk (E22-03)."""

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from codekavach.config import Settings
from codekavach.config.models.llm import BudgetSettings, ProviderSettings
from codekavach.llm.budget import Prices, ScanBudget
from codekavach.llm.cache import SECONDS_PER_DAY, CacheKey, ResponseCache
from codekavach.llm.lifecycle import ManagedSession
from codekavach.llm.providers.http import account_of
from codekavach.llm.providers.openai_api import OpenAIChatProvider
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.answers import ANSWERS_KEY_LABEL, AnswerSeal, answer_scope
from codekavach.privacy.egress.ledger import open_writer
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload
from tests.unit.llm.test_adapters import FACTS, payload

BASE = "https://llm.example.org/v1"
BODY = json.dumps({"content": "SQL is built from request text in fn_1"}).encode()
KEY = CacheKey("openai", "h", "m", "triage", "v1", "abc", "f" * 64)


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def seal(scope: str = "a", key: bytes = b"k" * 32) -> AnswerSeal:
    return AnswerSeal(scope, key)


def files(directory: Path) -> list[Path]:
    return [path for path in directory.rglob("*") if path.is_file()]


@pytest.mark.parametrize("field", [field.name for field in dataclasses.fields(CacheKey)])
def test_every_part_of_the_key_is_a_miss_when_it_changes(field: str, tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path)
    cache.put(KEY, 200, BODY)
    changed: dict[str, Any] = {field: 1 if field == "sample" else "another"}
    assert cache.get(dataclasses.replace(KEY, **changed)) is None
    found = cache.get(KEY)
    assert found is not None and found.body == BODY


def test_an_answer_past_its_time_is_not_served_and_leaves_the_disk(tmp_path: Path) -> None:
    clock = Clock()
    cache = ResponseCache(tmp_path, seal(), ttl_days=2, clock=clock)
    cache.put(KEY, 200, BODY)
    clock.now += 2 * SECONDS_PER_DAY - 1
    assert cache.get(KEY) is not None
    clock.now += 1
    assert cache.get(KEY) is None
    assert files(tmp_path) == []


def test_an_answer_from_the_future_is_not_trusted(tmp_path: Path) -> None:
    clock = Clock()
    cache = ResponseCache(tmp_path, clock=clock)
    cache.put(KEY, 200, BODY)
    clock.now -= SECONDS_PER_DAY
    assert cache.get(KEY) is None


@pytest.mark.privacy
def test_the_answer_is_unreadable_on_disk_when_encryption_is_on(tmp_path: Path) -> None:
    ResponseCache(tmp_path / "sealed", seal()).put(KEY, 200, BODY)
    ResponseCache(tmp_path / "plain", AnswerSeal("a", None)).put(KEY, 200, BODY)
    (sealed,), (plain,) = files(tmp_path / "sealed"), files(tmp_path / "plain")
    assert b"fn_1" not in sealed.read_bytes() and b"status" not in sealed.read_bytes()
    assert b"fn_1" in plain.read_bytes()  # the operator's choice, as for the ledger's payloads


@pytest.mark.privacy
def test_another_key_or_a_moved_entry_opens_nothing(tmp_path: Path) -> None:
    ResponseCache(tmp_path, seal()).put(KEY, 200, BODY)
    assert ResponseCache(tmp_path, seal(key=b"z" * 32)).get(KEY) is None
    other = dataclasses.replace(KEY, model="m2")
    (stored,) = files(tmp_path)
    target = tmp_path / other.digest[:2] / other.digest
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(stored.read_bytes())
    cache = ResponseCache(tmp_path, seal())
    assert cache.get(other) is None
    assert cache.get(KEY) is not None


@pytest.mark.privacy
def test_the_scope_follows_the_salt_and_does_not_reveal_it() -> None:
    one, two = answer_scope(b"s" * 32), answer_scope(b"t" * 32)
    assert one != two
    assert one == answer_scope(b"s" * 32)
    assert (b"s" * 32).hex() not in one


@pytest.mark.privacy
def test_the_key_comes_from_the_ledger_and_only_when_it_is_encrypted(tmp_path: Path) -> None:
    def key_of(name: str, *, encrypted: bool) -> bytes | None:
        writer = open_writer(
            tmp_path / name,
            key=SecretStr("ab" * 32),
            encrypt_at_rest=encrypted,
            settings=Settings(),
        )
        return writer.purpose_key(ANSWERS_KEY_LABEL)

    first, second = key_of("a", encrypted=True), key_of("b", encrypted=True)
    assert first is not None and first == key_of("a", encrypted=True)
    assert first != second  # another state directory has another data key
    assert key_of("c", encrypted=False) is None


@pytest.mark.privacy
def test_two_credentials_never_share_an_answer_and_the_key_is_not_shown() -> None:
    def prepared(key: str) -> object:
        settings = ProviderSettings.model_validate(
            {"kind": "openai-compatible", "model": "m", "base_url": "https://llm.example.org/v1"}
        )
        adapter = OpenAIChatProvider("p", settings, api_key=SecretStr(key))
        return adapter.prepare(TriageTask(), payload())

    one, two = prepared("sk-one-PLANTED"), prepared("sk-two-PLANTED")
    assert one.account and one.account != two.account  # type: ignore[attr-defined]
    assert one.schema_hash == two.schema_hash != ""  # type: ignore[attr-defined]
    assert "PLANTED" not in repr(dataclasses.replace(KEY, account=account_of("sk-one-PLANTED")))
    assert account_of("x") not in repr(dataclasses.replace(KEY, account=account_of("x")))


def test_a_damaged_entry_is_a_miss(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path, seal())
    cache.put(KEY, 200, BODY)
    (stored,) = files(tmp_path)
    for damaged in (b"", b"short", stored.read_bytes()[:-1]):
        stored.write_bytes(damaged)
        assert cache.get(KEY) is None
        assert cache.hits == 0


class Asked:
    """A session that answers every request and counts them."""

    def __init__(self) -> None:
        self.count = 0

    def dispatch(self, request: Any, **_: Any) -> Dispatch:
        self.count += 1
        return Dispatch("answered", status=200, body=BODY)


def ask(
    directory: Path, inner: Asked, *, provider_id: str = "p", base: str = BASE, rule: str = "ck.one"
) -> bool:
    """One question of a new scan; whether the cache answered it."""
    settings = ProviderSettings.model_validate(
        {"kind": "openai-compatible", "model": "m", "base_url": base}
    )
    managed = ManagedSession(
        inner,  # type: ignore[arg-type]
        provider_settings=settings,
        budget=ScanBudget(BudgetSettings(), Prices()),
        cache=ResponseCache(directory, seal()),
        max_retries=0,
    )
    question = make_payload(facts=FACTS.evolve(rule=rule))
    adapter = OpenAIChatProvider(provider_id, settings, api_key=SecretStr("synthetic"))
    request = adapter.prepare(TriageTask(), question)
    result = managed.dispatch(
        request, provider=provider_id, model="m", task="triage", payload=question
    )
    managed.accept(result)
    return result.from_cache


@pytest.mark.privacy
def test_only_the_same_question_to_the_same_place_is_answered_from_the_cache(
    tmp_path: Path,
) -> None:
    inner = Asked()
    assert not ask(tmp_path, inner)
    assert ask(tmp_path, inner)
    # another rule that flags the same function asks something else about it
    assert not ask(tmp_path, inner, rule="ck.two")
    # one host can serve several tenants by path, and several model servers by port
    assert not ask(tmp_path, inner, base="https://llm.example.org/tenant-b/v1")
    assert not ask(tmp_path, inner, base="https://llm.example.org:8443/v1")
    # a second judge gives an answer of its own, also when it is set up like the first
    assert not ask(tmp_path, inner, provider_id="q")
    assert inner.count == 5
