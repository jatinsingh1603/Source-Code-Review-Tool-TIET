"""One fixture per lock and manifest format, the worked example and internal marking (E19-01)."""

import pytest

from codekavach.analysis.sca.advisories import Mirror, match
from codekavach.analysis.sca.manifests import build_graph, parse_manifest
from codekavach.analysis.sca.model import Dependency, make_purl

PRIVATE = "https://pkgs.acme.example/simple"

REQUIREMENTS = """\
-r base.txt
requests==2.32.0 \\
    --hash=sha256:abc123
flask>=2.0 ; python_version >= "3.9"
-e ./libs/billing
helper @ git+https://git.acme.example/team/helper.git@v1
-e git+https://git.acme.example/team/tool.git#egg=tool
"""

UV_LOCK = f"""\
version = 1

[[package]]
name = "demo"
version = "0.1.0"
source = {{ editable = "." }}
dependencies = [{{ name = "requests" }}, {{ name = "acme-billing" }}]

[[package]]
name = "requests"
version = "2.32.0"
source = {{ registry = "https://pypi.org/simple" }}

[[package]]
name = "acme-billing"
version = "1.4.0"
source = {{ registry = "{PRIVATE}" }}

[[package]]
name = "fork"
version = "0.2.0"
source = {{ git = "https://github.com/example/fork?rev=abc" }}
"""

POETRY_LOCK = f"""\
[[package]]
name = "requests"
version = "2.32.0"

[[package]]
name = "acme-billing"
version = "1.4.0"

[package.source]
type = "legacy"
url = "{PRIVATE}"
reference = "acme"
"""

PACKAGE_LOCK_V1 = """\
{"lockfileVersion": 1, "dependencies": {
  "lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash.tgz"},
  "jest": {"version": "29.0.0", "dev": true,
           "dependencies": {"ms": {"version": "2.1.2", "dev": true}}}
}}
"""

PACKAGE_LOCK_V3 = """\
{"lockfileVersion": 3, "packages": {
  "": {"name": "demo", "workspaces": ["packages/*"]},
  "node_modules/lodash": {"version": "4.17.20",
                          "resolved": "https://registry.npmjs.org/lodash.tgz"},
  "node_modules/@acme/ui": {"version": "3.0.0",
                            "resolved": "https://npm.acme.example/@acme/ui.tgz"},
  "node_modules/local": {"resolved": "packages/local", "link": true}
}}
"""

YARN_CLASSIC = """\
# yarn lockfile v1

"@acme/ui@^3.0.0":
  version "3.0.0"
  resolved "https://npm.acme.example/@acme/ui.tgz#abc"

lodash@^4.17.0, lodash@~4.17.1:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#def"
"""

YARN_BERRY = """\
__metadata:
  version: 8

"@babel/core@npm:^7.0.0":
  version: 7.24.0
  resolution: "@babel/core@npm:7.24.0"

"demo@workspace:.":
  version: 0.0.0-use.local
  resolution: "demo@workspace:."

"lodash@npm:^4.17.0":
  version: 4.17.20
  resolution: "lodash@npm:4.17.20"
"""

PNPM_V5 = """\
lockfileVersion: 5.4
packages:
  /lodash/4.17.20:
    dev: false
  /@babel/core/7.24.0:
    dev: false
  /react-dom/18.2.0_react@18.2.0:
    dev: false
"""

PNPM_V9 = """\
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash: {specifier: ^4.17.0, version: 4.17.20}
packages:
  lodash@4.17.20:
    resolution: {integrity: sha512-AAAA}
  '@babel/core@7.24.0':
    resolution: {integrity: sha512-BBBB}
  react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-CCCC}
"""

GO_MOD = """\
module example.com/demo

require (
    github.com/pkg/errors v0.9.1
    golang.org/x/text v0.14.0 // indirect
)
"""

GEMFILE_LOCK = """\
GEM
  remote: https://rubygems.org/
  specs:
    rack (2.2.8)
    nokogiri (1.16.0-x86_64-linux)

PLATFORMS
  ruby
"""

POM = """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>2</version></parent>
  <artifactId>demo</artifactId>
  <properties><jackson.version>2.17.0</jackson.version></properties>
  <dependencies>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>unknown</artifactId>
      <version>${missing.version}</version></dependency>
  </dependencies>
</project>
"""


def _found(deps: list[Dependency]) -> dict[str, str]:
    return {dep.name: dep.version for dep in deps}


@pytest.mark.parametrize(
    ("path", "text", "expected"),
    [
        (
            "uv.lock",
            UV_LOCK,
            {"requests": "2.32.0", "acme-billing": "1.4.0", "fork": "0.2.0"},
        ),
        ("poetry.lock", POETRY_LOCK, {"requests": "2.32.0", "acme-billing": "1.4.0"}),
        (
            "package-lock.json",
            PACKAGE_LOCK_V1,
            {"lodash": "4.17.20", "jest": "29.0.0", "ms": "2.1.2"},
        ),
        ("package-lock.json", PACKAGE_LOCK_V3, {"lodash": "4.17.20", "@acme/ui": "3.0.0"}),
        ("yarn.lock", YARN_CLASSIC, {"@acme/ui": "3.0.0", "lodash": "4.17.20"}),
        ("yarn.lock", YARN_BERRY, {"@babel/core": "7.24.0", "lodash": "4.17.20"}),
        (
            "pnpm-lock.yaml",
            PNPM_V5,
            {"lodash": "4.17.20", "@babel/core": "7.24.0", "react-dom": "18.2.0"},
        ),
        (
            "pnpm-lock.yaml",
            PNPM_V9,
            {"lodash": "4.17.20", "@babel/core": "7.24.0", "react-dom": "18.2.0"},
        ),
        ("go.mod", GO_MOD, {"github.com/pkg/errors": "v0.9.1", "golang.org/x/text": "v0.14.0"}),
        ("Gemfile.lock", GEMFILE_LOCK, {"rack": "2.2.8", "nokogiri": "1.16.0"}),
    ],
)
def test_each_format_lists_its_components(path: str, text: str, expected: dict[str, str]) -> None:
    assert _found(parse_manifest(path, text)) == expected


def test_requirements_cover_includes_hashes_markers_and_non_registry_sources() -> None:
    files = {"requirements.txt": REQUIREMENTS, "base.txt": "urllib3==2.2.0\n"}
    deps = {d.name: d for d in parse_manifest("requirements.txt", REQUIREMENTS, files.get)}
    assert _found(list(deps.values())) == {
        "urllib3": "2.2.0",
        "requests": "2.32.0",
        "flask": "",
        "billing": "",
        "helper": "",
        "tool": "",
    }
    assert deps["requests"].integrity == "sha256:abc123"
    assert deps["billing"].declared_range == "./libs/billing"
    graph, _ = build_graph(files)
    internal = {d.name for d in graph.dependencies if d.is_internal}
    assert internal == {"billing", "helper", "tool"}


@pytest.mark.parametrize(
    ("path", "text", "name"),
    [
        ("uv.lock", UV_LOCK, "acme-billing"),
        ("poetry.lock", POETRY_LOCK, "acme-billing"),
        ("package-lock.json", PACKAGE_LOCK_V3, "@acme/ui"),
        ("yarn.lock", YARN_CLASSIC, "@acme/ui"),
    ],
)
def test_a_private_registry_marks_the_component_internal(path: str, text: str, name: str) -> None:
    graph, failed = build_graph({path: text})
    assert not failed
    deps = {d.name: d for d in graph.dependencies}
    assert deps[name].is_internal
    assert deps[name].internal_reason and "pkgs.acme" not in deps[name].name
    public = "requests" if "requests" in deps else "lodash"
    assert not deps[public].is_internal


def test_an_unresolved_version_is_empty_with_a_reason_and_never_guessed() -> None:
    deps = {d.name: d for d in parse_manifest("pom.xml", POM)}
    assert deps["com.fasterxml.jackson.core:jackson-databind"].version == "2.17.0"
    unknown = deps["org.example:unknown"]
    assert unknown.version == ""
    assert unknown.unresolved_reason
    loose = parse_manifest("requirements.txt", "flask>=2.0\n")[0]
    assert loose.version == "" and loose.unresolved_reason
    pinned = parse_manifest("requirements.txt", "flask==3.0.0\n")[0]
    assert pinned.unresolved_reason is None


def test_worked_example() -> None:
    files = {
        "pyproject.toml": '[project]\nname = "demo"\nversion = "1"\n'
        'dependencies = ["django", "acme-utils"]\n',
        "uv.lock": f"""\
[[package]]
name = "django"
version = "5.0.3"
source = {{ registry = "https://pypi.org/simple" }}
dependencies = [{{ name = "sqlparse" }}]

[[package]]
name = "sqlparse"
version = "0.4.4"
source = {{ registry = "https://pypi.org/simple" }}

[[package]]
name = "acme-utils"
version = "2.1.0"
source = {{ registry = "{PRIVATE}" }}
""",
    }
    graph, _ = build_graph(files)
    rows = [(d.purl, d.direct, d.is_internal) for d in graph.dependencies]
    assert rows == [
        ("pkg:pypi/acme-utils@2.1.0", True, True),
        ("pkg:pypi/django@5.0.3", True, False),
        ("pkg:pypi/sqlparse@0.4.4", False, False),
    ]
    assert all(d.scope == "runtime" and d.resolved_from == "uv.lock" for d in graph.dependencies)
    assert ("pkg:pypi/django@5.0.3", "pkg:pypi/sqlparse@0.4.4") in graph.edges


@pytest.mark.parametrize(
    ("ecosystem", "name", "purl"),
    [
        ("PyPI", "Django_Rest", "pkg:pypi/django-rest@1.0"),
        ("npm", "@babel/core", "pkg:npm/%40babel/core@1.0"),
        ("Maven", "org.apache:commons", "pkg:maven/org.apache/commons@1.0"),
        ("Go", "github.com/pkg/errors", "pkg:golang/github.com/pkg/errors@1.0"),
        ("RubyGems", "rack", "pkg:gem/rack@1.0"),
        ("Packagist", "monolog/monolog", "pkg:composer/monolog/monolog@1.0"),
        ("crates.io", "serde", "pkg:cargo/serde@1.0"),
        ("NuGet", "Newtonsoft.Json", "pkg:nuget/Newtonsoft.Json@1.0"),
    ],
)
def test_package_urls(ecosystem: str, name: str, purl: str) -> None:
    assert make_purl(ecosystem, name, "1.0") == purl


def test_a_listed_registry_proxy_is_public_and_its_packages_are_matched() -> None:
    mirror = Mirror()
    mirror.add(
        {
            "id": "OSV-1",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "acme-billing"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                }
            ],
        }
    )
    unlisted, _ = build_graph({"uv.lock": UV_LOCK})
    assert match(unlisted.dependencies, mirror) == []  # internal components are not looked up
    listed, _ = build_graph({"uv.lock": UV_LOCK}, public_hosts=["PKGS.acme.example"])
    assert [m.advisory_id for m in match(listed.dependencies, mirror)] == ["OSV-1"]
