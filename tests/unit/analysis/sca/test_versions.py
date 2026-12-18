"""Ordering, unparseable versions and the identity of dependency findings (E19-02)."""

import json
from typing import Any

import pytest

from codekavach.analysis.sca.advisories import Mirror, match
from codekavach.analysis.sca.manifests import build_graph
from codekavach.analysis.sca.versions import compare, parseable


@pytest.mark.parametrize(
    ("ecosystem", "lower", "higher"),
    [
        ("NuGet", "2.0.0-beta", "2.0.0"),
        ("NuGet", "1.0.0", "1.0.0.1"),
        ("NuGet", "1.0.0-alpha.2", "1.0.0-alpha.10"),
        ("RubyGems", "1.0.0.pre1", "1.0.0"),
        ("RubyGems", "1.0.0.beta1", "1.0.0.rc1"),
        ("RubyGems", "1.0.9", "1.0.10"),
        ("Packagist", "1.0.0-RC1", "1.0.0"),
        ("Packagist", "1.0.0-beta2", "1.0.0-RC1"),
        ("Packagist", "1.0.0", "1.0.0-p1"),
        ("PyPI", "1.0rc1", "1.0"),
        ("PyPI", "1.0", "1.0.post1"),
        ("PyPI", "2.0", "1!1.0"),
        ("PyPI", "1.0", "1.0+local"),
        ("PyPI", "1.0+abc", "1.0+abc.1"),
        ("PyPI", "1.0+abc.9", "1.0+abc.10"),
        ("PyPI", "1.0+zzz", "1.0+1"),
        ("PyPI", "1.0.dev1", "1.0a1"),
        ("PyPI", "1.0", "1.0.0.1"),
        ("npm", "1.0.0-alpha", "1.0.0-alpha.1"),
        ("npm", "1.0.0-alpha.beta", "1.0.0-beta"),
        ("crates.io", "0.9.9", "0.10.0"),
        ("Maven", "1.0-alpha1", "1.0-beta1"),
        ("Maven", "1.0-beta1", "1.0-M1"),
        ("Maven", "1.0-M1", "1.0-RC1"),
        ("Maven", "1.0-RC1", "1.0-SNAPSHOT"),
        ("Maven", "1.0-SNAPSHOT", "1.0"),
        ("Maven", "1.0", "1.0-sp1"),
        ("Go", "v1.2.3", "v1.2.4"),
        ("Go", "v0.0.0-20200101000000-aaaaaaaaaaaa", "v0.1.0"),
        ("NuGet", "1.0.0.1", "1.0.0.2"),
        ("NuGet", "1.0.0-RC1", "1.0.0"),
        ("npm", "1.0.0-rc.1", "1.0.0"),
        ("Go", "v0.0.0-20200101000000-aaaaaaaaaaaa", "v0.0.0-20210101000000-bbbbbbbbbbbb"),
    ],
)
def test_order(ecosystem: str, lower: str, higher: str) -> None:
    assert compare(ecosystem, lower, higher) == -1
    assert compare(ecosystem, higher, lower) == 1


@pytest.mark.parametrize(
    ("ecosystem", "a", "b"),
    [
        ("NuGet", "1.0", "1.0.0"),
        ("RubyGems", "1.0", "1.0.0"),
        ("Packagist", "v1.2.0", "1.2"),
        ("npm", "1.0.0+build1", "1.0.0+build2"),
        ("npm", "1.0.0", "1.0.0+build"),
        ("PyPI", "1.0", "1.0.0"),
        ("PyPI", "1!1.0", "1!1.0.0"),
        ("Maven", "1.0", "1.0.0"),
        ("NuGet", "1.0.0-rc1", "1.0.0-RC1"),
    ],
)
def test_equal(ecosystem: str, a: str, b: str) -> None:
    assert compare(ecosystem, a, b) == 0


def _mirror(ecosystem: str, name: str, affected: dict[str, Any]) -> Mirror:
    mirror = Mirror()
    package = {"ecosystem": ecosystem, "name": name}
    mirror.add({"id": "OSV-1", "affected": [{"package": package, **affected}]})
    return mirror


def test_an_unparseable_version_never_matches_a_range_but_matches_an_exact_listing() -> None:
    assert not parseable("npm", "latest")
    graph, _ = build_graph(
        {
            "package-lock.json": json.dumps(
                {"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "latest"}}}
            )
        }
    )
    everything = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}
    assert match(graph.dependencies, _mirror("npm", "a", everything)) == []
    listed = {"versions": ["latest"]}
    assert len(match(graph.dependencies, _mirror("npm", "a", listed))) == 1


def _lodash(**extra: Any) -> dict[str, Any]:
    affected = {"package": {"ecosystem": "npm", "name": "lodash"}, "versions": ["4.17.15"]}
    return {"id": "GHSA-test-0001", "affected": [affected], **extra}


def _lodash_graph() -> Any:
    lock = {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"}}}
    graph, _ = build_graph({"package-lock.json": json.dumps(lock)})
    return graph.dependencies


def test_a_withdrawn_advisory_is_not_reported() -> None:
    mirror = Mirror()
    mirror.add(_lodash(withdrawn="2026-01-02T00:00:00Z"))
    assert match(_lodash_graph(), mirror) == []


def test_a_later_withdrawal_replaces_the_advisory_it_withdraws() -> None:
    mirror = Mirror()
    mirror.add(_lodash())
    assert len(match(_lodash_graph(), mirror)) == 1
    mirror.add(_lodash(withdrawn="2026-01-02T00:00:00Z"))
    assert match(_lodash_graph(), mirror) == []
