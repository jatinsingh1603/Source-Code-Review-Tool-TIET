"""The bills of materials, checked with the specifications' own libraries (E19-01)."""

import io
import json
from itertools import pairwise
from typing import Any

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from hypothesis import given, settings
from hypothesis import strategies as st
from spdx_tools.spdx.parser.jsonlikedict.json_like_dict_parser import JsonLikeDictParser
from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

from codekavach.analysis.sca.manifests import build_graph
from codekavach.analysis.sca.model import ECOSYSTEMS, Dependency, DependencyGraph, make_purl
from codekavach.analysis.sca.sbom import licence_inventory, to_cyclonedx, to_spdx
from tests.support.perf import assert_within_budget, measure


def _check(graph: DependencyGraph) -> tuple[dict[str, Any], dict[str, Any]]:
    cyclonedx, spdx = to_cyclonedx(graph, "demo"), to_spdx(graph, "demo")
    error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(json.dumps(cyclonedx))
    assert error is None, str(error)
    document = JsonLikeDictParser().parse(json.loads(json.dumps(spdx)))  # type: ignore[no-untyped-call]
    messages = validate_full_spdx_document(document, "SPDX-2.3")
    assert not messages, [m.validation_message for m in messages[:3]]
    return cyclonedx, spdx


def _component(
    ecosystem: str, name: str, version: str, licences: tuple[str, ...], integrity: str | None
) -> Dependency:
    return Dependency(
        purl=make_purl(ecosystem, name, version),
        name=name,
        version=version,
        ecosystem=ecosystem,
        resolved_from="lock",
        licence_ids=licences,
        integrity=integrity,
    )


NAMES = st.from_regex(r"[a-z][a-z0-9-]{0,12}", fullmatch=True)
LICENCES = st.sampled_from(["MIT", "Apache-2.0", "GPL-3.0-only", "SEE LICENSE IN", "UNLICENSED"])
INTEGRITY = st.sampled_from([None, "sha512-AAAAAAAAAAA=", "sha256:abcd", "not a hash"])
COMPONENTS = st.builds(
    _component,
    st.sampled_from(ECOSYSTEMS),
    NAMES,
    st.sampled_from(["", "1.0.0", "2.3.4-rc.1", "v0.1.0"]),
    st.lists(LICENCES, max_size=2, unique=True).map(tuple),
    INTEGRITY,
)


@given(st.lists(COMPONENTS, max_size=12, unique_by=lambda d: d.purl))
@settings(max_examples=25, deadline=None)
def test_any_inventory_validates_and_keeps_every_identifier(deps: list[Dependency]) -> None:
    edges = tuple((a.purl, b.purl) for a, b in pairwise(deps))
    cyclonedx, spdx = _check(DependencyGraph(dependencies=tuple(deps), edges=edges))
    purls = {d.purl for d in deps}
    assert {c["purl"] for c in cyclonedx["components"]} == purls
    assert {p["externalRefs"][0]["referenceLocator"] for p in spdx["packages"][:-1]} == purls


def test_the_licence_inventory_flags_copyleft_and_source_available() -> None:
    deps = tuple(
        _component("npm", name, "1.0.0", licences, None)
        for name, licences in (
            ("a", ("GPL-3.0-only",)),
            ("b", ("BUSL-1.1",)),
            ("c", ("MIT",)),
            ("d", ()),
        )
    )
    rows = licence_inventory(DependencyGraph(dependencies=deps))
    assert {row["licence"]: row["category"] for row in rows} == {
        "": "undeclared",
        "BUSL-1.1": "source-available",
        "GPL-3.0-only": "copyleft",
        "MIT": "other",
    }


def test_a_package_lock_hash_is_carried_as_hexadecimal() -> None:
    text = (
        '{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", '
        '"integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", "license": "MIT"}}}'
    )
    graph, _ = build_graph({"package-lock.json": text})
    (component,) = _check(graph)[0]["components"]
    assert component["hashes"] == [{"alg": "SHA-512", "content": "0" * 128}]
    assert component["licenses"] == [{"license": {"id": "MIT"}}]


def test_five_thousand_components_parse_and_generate_within_budget() -> None:
    lock = io.StringIO()
    for index in range(5000):
        lock.write(f'[[package]]\nname = "pkg{index}"\nversion = "1.0.{index}"\n\n')
    text = lock.getvalue()
    built: list[DependencyGraph] = []
    assert_within_budget(
        measure(lambda: built.append(build_graph({"uv.lock": text})[0]), repeat=1),
        5.0,
        label="parse 5000 components",
    )
    assert len(built[0].dependencies) == 5000
    assert_within_budget(
        measure(lambda: to_cyclonedx(built[0]), repeat=1), 2.0, label="CycloneDX of 5000"
    )
