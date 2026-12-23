"""Module aliases of ``tsconfig.json``, ``jsconfig.json`` and ``package.json`` (E17-03)."""

import json
from pathlib import Path

import pytest

from codekavach.parsing.imports import load_path_aliases


def write(root: Path, name: str, document: object) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    text = document if isinstance(document, str) else json.dumps(document)
    path.write_text(text, encoding="utf-8")


def test_paths_are_relative_to_the_base_url(tmp_path: Path) -> None:
    options = {"baseUrl": "./src", "paths": {"@app/*": ["app/*", "gen/*"], "cfg": ["config/main"]}}
    write(tmp_path, "web/tsconfig.json", {"compilerOptions": options})
    (aliases,) = load_path_aliases(tmp_path, ["web/src/a/b.ts"])
    assert aliases.folder == "web"
    assert aliases.candidates("@app/x/y") == [
        "web/src/app/x/y",
        "web/src/gen/x/y",
        "web/src/@app/x/y",
    ]
    assert aliases.candidates("cfg")[0] == "web/src/config/main"


def test_the_deepest_configuration_comes_first(tmp_path: Path) -> None:
    for folder in ("", "web/"):
        write(tmp_path, f"{folder}tsconfig.json", {"compilerOptions": {"baseUrl": "."}})
    assert [a.folder for a in load_path_aliases(tmp_path, ["web/a.ts"])] == ["web", ""]


def test_the_longest_prefix_wins(tmp_path: Path) -> None:
    paths = {"@/*": ["src/*"], "@/core/*": ["core/*"]}
    write(tmp_path, "jsconfig.json", {"compilerOptions": {"paths": paths}})
    (aliases,) = load_path_aliases(tmp_path, ["a.js"])
    assert aliases.candidates("@/core/x") == ["core/x", "src/core/x"]


def test_conditional_package_imports(tmp_path: Path) -> None:
    write(tmp_path, "package.json", {"imports": {"#db": {"node": "./db/node.js", "x": 3}}})
    (aliases,) = load_path_aliases(tmp_path, ["a.js"])
    assert aliases.candidates("#db") == ["db/node.js"]


def test_a_target_outside_the_project_and_a_broken_file_are_ignored(tmp_path: Path) -> None:
    write(tmp_path, "tsconfig.json", {"compilerOptions": {"paths": {"a/*": ["../../etc/*"]}}})
    write(tmp_path, "web/tsconfig.json", "{ not json")
    write(tmp_path, "api/tsconfig.json", {"extends": "../../outside.json"})
    write(tmp_path, "loop/tsconfig.json", {"extends": "./tsconfig.json"})
    names = ["web/a.ts", "api/a.ts", "loop/a.ts"]
    assert load_path_aliases(tmp_path, names) == ()


def test_a_configuration_inherits_each_option_on_its_own(tmp_path: Path) -> None:
    write(tmp_path, "base.json", {"compilerOptions": {"paths": {"@/*": ["./lib/*"]}}})
    write(tmp_path, "tsconfig.json", {"extends": "./base", "compilerOptions": {"baseUrl": "src"}})
    (aliases,) = load_path_aliases(tmp_path, ["a.ts"])
    assert aliases.candidates("@/x") == ["src/lib/x", "src/@/x"]


def test_the_last_of_several_extended_configurations_wins(tmp_path: Path) -> None:
    for name in ("one", "two"):
        write(tmp_path, f"{name}.json", {"compilerOptions": {"paths": {"@/*": [f"{name}/*"]}}})
    write(tmp_path, "tsconfig.json", {"extends": ["./one.json", "./two.json", 3]})
    (aliases,) = load_path_aliases(tmp_path, ["a.ts"])
    assert aliases.candidates("@/x") == ["two/x"]


def test_a_configuration_split_into_references(tmp_path: Path) -> None:
    listed = [{"path": "./tsconfig.app.json"}, {"path": "./packages/core"}, {"path": 1}, 2]
    write(tmp_path, "tsconfig.json", {"files": [], "references": listed})
    write(tmp_path, "tsconfig.app.json", {"compilerOptions": {"paths": {"@/*": ["./src/*"]}}})
    (aliases,) = load_path_aliases(tmp_path, ["src/a.ts"])
    assert aliases.candidates("@/x") == ["src/x"]


def test_a_workspace_package_is_found_by_its_name(tmp_path: Path) -> None:
    manifest = {"name": "@acme/core", "main": "dist/main.js", "exports": {".": {"a": "./a.js"}}}
    write(tmp_path, "packages/core/package.json", manifest)
    write(tmp_path, "package.json", {"name": "acme"})
    (aliases,) = load_path_aliases(tmp_path, ["packages/core/src/index.ts", "web/a.ts"])
    assert aliases.folder == ""
    assert aliases.candidates("@acme/core") == [
        "packages/core/a.js",
        "packages/core/dist/main.js",
        "packages/core/src/index",
        "packages/core/index",
    ]
    assert aliases.candidates("@acme/core/x") == ["packages/core/x", "packages/core/src/x"]
    assert aliases.candidates("acme") == []


@pytest.mark.parametrize("text", ["[" * 100_000, '{"a":' * 40_000])
def test_a_deeply_nested_configuration_does_not_stop_the_scan(tmp_path: Path, text: str) -> None:
    write(tmp_path, "tsconfig.json", text)
    write(tmp_path, "package.json", text)
    assert load_path_aliases(tmp_path, ["a.ts"]) == ()
