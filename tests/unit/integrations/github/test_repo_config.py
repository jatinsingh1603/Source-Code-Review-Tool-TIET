"""``.github/codekavach.yml`` is untrusted: four keys, small, flat and inside the repository."""

import httpx
import pytest

from codekavach.integrations.github.repo_config import MAX_BYTES, RepoConfig, fetch, parse
from codekavach.integrations.github.transport import GitHubClient, GitHubError

pytestmark = pytest.mark.unit
WHOLE = RepoConfig(refused=("(the whole file)",))


def test_the_four_keys_become_settings() -> None:
    chosen = parse(
        b"include: ['src/**']\nexclude: ['src/gen/**']\nprofile: bank-strict\nfail_on: low\n"
    )
    assert chosen.refused == ()
    assert chosen.as_settings() == {
        "scan": {"include": ["src/**"], "fail_on": "low"},
        "ingest": {"excludes": ["src/gen/**"]},
        "profile": "bank-strict",
    }
    assert parse(b"").as_settings() == {}


@pytest.mark.parametrize(
    "line",
    [
        "privacy: {level: L0}",
        "llm: {default_provider: openai}",
        "engines: [sh]",
        "integrations: {github: {dry_run: false}}",
        "include: src",
        "include: []",
        "include: ['/etc/**']",
        "include: ['../other/**']",
        "exclude: ['a/../../b']",
        "exclude: ['~/x']",
        "exclude: [1]",
        'exclude: ["a\\nb"]',
        "profile: my-own",
        "profile: [ci]",
        "fail_on: never",
        "fail_on: true",
    ],
)
def test_any_other_key_or_value_is_refused_and_the_rest_counts(line: str) -> None:
    chosen = parse(f"{line}\n{'include: [x]' if 'fail_on' in line else 'fail_on: high'}\n".encode())
    assert chosen.refused == (line.split(":", maxsplit=1)[0],)
    assert chosen.include == ("x",) or chosen.fail_on == "high"


@pytest.mark.parametrize(
    "data",
    [
        b"- a\n- list\n",
        b"just text",
        b"include: [\n",
        b"\xff\xfe",
        b"a: &x [1]\nb: *x\n",
        b"fail_on: !!python/object/apply:os.system ['id']\n",
        b"include: " + b"[" * 50 + b"]" * 50,
        b"include: [" + b"a," * 2000 + b"a]",
        b"#" * (MAX_BYTES + 1),
        b"? {a: b}\n: c\n",
    ],
)
def test_a_file_that_is_no_small_flat_mapping_is_refused_whole(data: bytes) -> None:
    assert parse(data) == WHOLE


def test_a_name_that_could_forge_a_log_line_is_not_repeated() -> None:
    assert parse(b'"x\\nlevel=info": 1\n').refused == ("(unreadable name)",)


def test_the_file_comes_from_the_default_branch() -> None:
    asked: list[httpx.URL] = []

    def client(status: int, content: bytes = b"") -> GitHubClient:
        def answer(request: httpx.Request) -> httpx.Response:
            asked.append(request.url)
            return httpx.Response(status, content=content)

        return GitHubClient("t", transport=httpx.MockTransport(answer), max_retries=0)

    assert fetch(client(200, b"fail_on: low"), "o/r").fail_on == "low"
    assert asked[0].path == "/repos/o/r/contents/.github/codekavach.yml"
    assert not asked[0].query  # a ref would let a pull request choose for itself
    assert fetch(client(404), "o/r") == RepoConfig()
    assert fetch(client(403), "o/r") == WHOLE
    with pytest.raises(GitHubError):
        fetch(client(401), "o/r")
