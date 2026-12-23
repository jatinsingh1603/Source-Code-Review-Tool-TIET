"""Module aliases of ``tsconfig.json``, ``jsconfig.json`` and ``package.json`` (E17-03)."""

import json
from pathlib import Path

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
