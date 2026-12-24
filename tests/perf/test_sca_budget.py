"""SCA matching and reachability budgets (E19-02).

5,000 components against 200,000 advisories must match in 10 s, and the import index over
100,000 lines of source must build in 3 s, both scaled by CODEKAVACH_PERF_FACTOR.
"""

import pytest

from codekavach.analysis.sca.advisories import Mirror, match
from codekavach.analysis.sca.model import Dependency, make_purl
from codekavach.analysis.sca.reach import ReachIndex
from tests.support.perf import assert_within_budget, processor_seconds

pytestmark = pytest.mark.perf

COMPONENTS = 5_000
ADVISORIES = 200_000


def _mirror() -> Mirror:
    mirror = Mirror()
    for n in range(ADVISORIES):
        events = [{"introduced": "1.0"}, {"fixed": f"{1 + n % 7}.{n % 13}"}]
        mirror.add(
            {
                "id": f"OSV-PERF-{n}",
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": f"pkg{n % (COMPONENTS * 2)}"},
                        "ranges": [{"type": "ECOSYSTEM", "events": events}],
                    }
                ],
            }
        )
    return mirror


def test_matching_5000_components_against_200k_advisories() -> None:
    mirror = _mirror()
    deps = [
        Dependency(
            purl=make_purl("PyPI", f"pkg{n}", "2.3.1"),
            name=f"pkg{n}",
            version="2.3.1",
            ecosystem="PyPI",
            resolved_from="requirements.txt",
        )
        for n in range(COMPONENTS)
    ]
    start = processor_seconds()
    found = match(deps, mirror)
    elapsed = processor_seconds() - start
    assert found
    assert_within_budget(elapsed, 10.0, label="sca match")


def test_import_index_over_100k_lines() -> None:
    body = "\n".join(
        f"import pkg{n}\nfrom pkg{n}.sub import thing\nvalue_{n} = thing({n})\n" + "x = 1\n" * 7
        for n in range(10_000)
    )
    assert body.count("\n") >= 100_000
    start = processor_seconds()
    index = ReachIndex()
    index.add_file("app.py", "python", body)
    elapsed = processor_seconds() - start
    dep = Dependency(
        purl=make_purl("PyPI", "pkg42", "1.0"),
        name="pkg42",
        version="1.0",
        ecosystem="PyPI",
        resolved_from="requirements.txt",
    )
    assert index.reach(dep).status == "imported"
    assert_within_budget(elapsed, 3.0, label="sca reachability index")
