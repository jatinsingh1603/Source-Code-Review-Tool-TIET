"""Import extraction and origin classification (E07-04)."""

import importlib.resources
from pathlib import Path
from textwrap import dedent

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.models import Language
from codekavach.parsing import REGISTRY, parse
from codekavach.parsing.imports import (
    MAX_CONFIG_BYTES,
    DefaultImportResolver,
    UnsupportedLanguage,
    attach_imports,
    c_header_names,
    cpp_header_names,
    extract_imports,
    node_builtin_names,
    php_builtin_names,
    python_api_names,
    python_stdlib_names,
    ruby_stdlib_names,
)
from codekavach.parsing.symbols import build_symbol_table
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist

EXTENSIONS = {
    Language.PYTHON: "py",
    Language.JAVASCRIPT: "js",
    Language.TYPESCRIPT: "ts",
    Language.JAVA: "java",
    Language.GO: "go",
    Language.KOTLIN: "kt",
    Language.CSHARP: "cs",
    Language.PHP: "php",
    Language.RUBY: "rb",
    Language.C: "c",
    Language.CPP: "cpp",
}


def _raws(language: Language, source: str) -> list[tuple[str, str | None, str | None, str | None]]:
    parsed = parse(f"case.{EXTENSIONS[language]}", language, dedent(source).lstrip("\n"))
    return [(r.module, r.imported, r.alias, r.bound) for r in extract_imports(parsed)]


# --- extraction ----------------------------------------------------------------------------


def test_python_import_forms() -> None:
    assert _raws(
        Language.PYTHON,
        """
        import a.b
        import c as d
        from a.b import e as f, g
        from . import x
        from ..pkg import y
        from .mod import *
        from __future__ import annotations
        """,
    ) == [
        ("a.b", None, None, "a"),
        ("c", None, "d", "d"),
        ("a.b", "e", "f", "f"),
        ("a.b", "g", None, "g"),
        (".", "x", None, "x"),
        ("..pkg", "y", None, "y"),
        (".mod", "*", None, None),
        ("__future__", "annotations", None, None),
    ]


def test_python_dynamic_imports_with_a_literal_argument() -> None:
    assert _raws(
        Language.PYTHON,
        """
        m = __import__("lit")
        n = importlib.import_module("lit2")
        importlib.import_module(".rel", package="p")
        """,
    ) == [("lit", None, None, "m"), ("lit2", None, None, "n"), (".rel", None, None, None)]


def test_python_dynamic_imports_without_a_literal_are_ignored() -> None:
    assert (
        _raws(
            Language.PYTHON,
            """
        a = __import__(name)
        b = importlib.import_module(f"pkg.{x}")
        c = importlib.import_module(b"bytes")
        d = __import__()
        """,
        )
        == []
    )


def test_javascript_and_typescript_import_forms() -> None:
    assert _raws(
        Language.TYPESCRIPT,
        """
        import def, { a, b as c } from "m1";
        import * as ns from "m2";
        import "side-effect";
        import type { T } from "m3";
        export { q } from "m4";
        export * from "m5";
        export * as allm from "m6";
        import eq = require("m11");
        """,
    ) == [
        ("m1", "default", None, "def"),
        ("m1", "a", None, "a"),
        ("m1", "b", "c", "c"),
        ("m2", "*", None, "ns"),
        ("side-effect", None, None, None),
        ("m3", "T", None, "T"),
        ("m4", "q", None, None),
        ("m5", "*", None, None),
        ("m6", "*", None, None),
        ("m11", "*", None, "eq"),
    ]


def test_commonjs_require_and_dynamic_import_with_a_literal() -> None:
    assert _raws(
        Language.JAVASCRIPT,
        """
        const r = require("m7");
        const { s1, s2: s3 } = require("m8");
        const lazy = await import("m9");
        import("m10").then(f);
        const t = require(`m12`);
        """,
    ) == [
        ("m7", None, None, "r"),
        ("m8", "s1", None, "s1"),
        ("m8", "s2", None, "s3"),
        ("m9", None, None, "lazy"),
        ("m10", None, None, None),
        ("m12", None, None, "t"),
    ]


def test_dynamic_forms_without_a_literal_are_ignored_in_javascript() -> None:
    assert (
        _raws(
            Language.JAVASCRIPT,
            """
        const a = require(name);
        const b = import(`x${y}`);
        require();
        other("not-an-import");
        """,
        )
        == []
    )


def test_a_syntax_error_does_not_stop_extraction_of_the_rest() -> None:
    raws = _raws(Language.PYTHON, "import os\nimport (\nimport sys\n")
    assert ("os", None, None, "os") in raws


def test_languages_without_import_rules_raise_unsupported_language() -> None:
    with pytest.raises(UnsupportedLanguage):
        DefaultImportResolver(Language.DOCKERFILE)


def test_an_unclassifiable_ruby_require_is_internal_and_conservative(tmp_path: Path) -> None:
    verdict = DefaultImportResolver(Language.RUBY).classify_detailed(
        "acme_ledger", project_root=tmp_path
    )
    assert (verdict.origin, verdict.conservative) == ("internal", True)


# --- python classification -----------------------------------------------------------------


@pytest.fixture
def python_root(tmp_path: Path) -> Path:
    (tmp_path / "billing").mkdir()
    (tmp_path / "billing" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "toplevel.py").write_text("", encoding="utf-8")
    (tmp_path / "namespace_pkg").mkdir()  # no __init__.py: a namespace package
    (tmp_path / "src" / "layout").mkdir(parents=True)
    return tmp_path


@pytest.mark.parametrize(
    ("module", "origin"),
    [
        ("billing.engine", "internal"),
        ("billing", "internal"),
        ("toplevel", "internal"),
        ("namespace_pkg.sub", "internal"),
        ("layout.mod", "internal"),
        (".", "internal"),
        ("..pkg", "internal"),
        (".helpers", "internal"),
        ("hashlib", "stdlib"),
        ("os.path", "stdlib"),
        ("__future__", "stdlib"),
        ("flask", "third_party"),
        ("numpy.linalg", "third_party"),
    ],
)
def test_python_classification(python_root: Path, module: str, origin: str) -> None:
    resolver = DefaultImportResolver(Language.PYTHON)
    assert resolver.classify(module, project_root=python_root) == origin


@pytest.mark.parametrize("module", ["", "   ", "a b", "1abc", "a..b", "a.", "x" * 600, "a\x00b"])
def test_an_unresolvable_python_module_is_internal_and_conservative(
    python_root: Path, module: str
) -> None:
    verdict = DefaultImportResolver(Language.PYTHON).classify_detailed(
        module, project_root=python_root
    )
    assert (verdict.origin, verdict.conservative) == ("internal", True)


def test_a_resolvable_module_is_not_marked_conservative(python_root: Path) -> None:
    resolver = DefaultImportResolver(Language.PYTHON)
    for module in ("billing", "hashlib", "flask", ".x"):
        assert not resolver.classify_detailed(module, project_root=python_root).conservative


def test_the_project_tree_beats_the_standard_library(python_root: Path) -> None:
    (python_root / "json").mkdir()
    assert DefaultImportResolver(Language.PYTHON).classify("json", project_root=python_root) == (
        "internal"
    )


def test_known_internal_names_cover_packages_below_the_root(tmp_path: Path) -> None:
    resolver = DefaultImportResolver(Language.PYTHON, internal_names={"service_pkg"})
    assert resolver.classify("service_pkg.x", project_root=tmp_path) == "internal"
    assert DefaultImportResolver(Language.PYTHON).classify(
        "service_pkg.x", project_root=tmp_path
    ) == ("third_party")


# --- javascript and typescript classification ---------------------------------------------


@pytest.fixture
def ts_root(tmp_path: Path) -> Path:
    (tmp_path / "tsconfig.json").write_text(
        dedent(
            """
            {
              // comments and trailing commas are legal here
              "compilerOptions": {
                "baseUrl": "src",
                /* block comment */
                "paths": { "@app/*": ["src/app/*"], "@lib": ["src/lib/index.ts"], },
              },
            }
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        '{"name": "x", "imports": {"#config": "./c.ts", "#utils/*": "./u/*.ts"}, "extra": [1]}',
        encoding="utf-8",
    )
    (tmp_path / "src" / "components").mkdir(parents=True)
    (tmp_path / "src" / "store.ts").write_text("", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    ("module", "origin"),
    [
        ("./util", "internal"),
        ("../up/x", "internal"),
        ("/abs/path", "internal"),
        ("@app/greet", "internal"),
        ("@app/deep/er", "internal"),
        ("@lib", "internal"),
        ("#config", "internal"),
        ("#utils/a", "internal"),
        ("components/Button", "internal"),
        ("store", "internal"),
        ("node:crypto", "stdlib"),
        ("fs", "stdlib"),
        ("fs/promises", "stdlib"),
        ("path", "stdlib"),
        ("@angular/core", "third_party"),
        ("@scope/pkg/deep/import", "third_party"),
        ("lodash", "third_party"),
        ("lodash/fp", "third_party"),
    ],
)
def test_javascript_classification(ts_root: Path, module: str, origin: str) -> None:
    resolver = DefaultImportResolver(Language.TYPESCRIPT)
    assert resolver.classify(module, project_root=ts_root) == origin


@pytest.mark.parametrize("module", ["", "@", "@scope", "has space", "a\\b", "x" * 600])
def test_an_unresolvable_javascript_specifier_is_internal_and_conservative(
    ts_root: Path, module: str
) -> None:
    verdict = DefaultImportResolver(Language.JAVASCRIPT).classify_detailed(
        module, project_root=ts_root
    )
    assert (verdict.origin, verdict.conservative) == ("internal", True)


def test_a_base_url_outside_the_project_root_is_ignored(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    (outside / "secret_pkg").mkdir(parents=True)
    root = tmp_path / "repo"
    root.mkdir()
    (root / "tsconfig.json").write_text(
        '{"compilerOptions": {"baseUrl": "../outside"}}', encoding="utf-8"
    )
    resolver = DefaultImportResolver(Language.TYPESCRIPT)
    assert resolver.classify("secret_pkg", project_root=root) == "third_party"


def test_an_oversized_or_malformed_config_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"paths": {"@big/*": []}}}' + " " * MAX_CONFIG_BYTES, encoding="utf-8"
    )
    (tmp_path / "package.json").write_text("{not json", encoding="utf-8")
    resolver = DefaultImportResolver(Language.TYPESCRIPT)
    assert resolver.classify("@big/thing", project_root=tmp_path) == "third_party"


def test_a_comment_marker_inside_a_string_is_not_a_comment(tmp_path: Path) -> None:
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"paths": {"@u/*": ["http://x/*"]}}}', encoding="utf-8"
    )
    resolver = DefaultImportResolver(Language.TYPESCRIPT)
    assert resolver.classify("@u/a", project_root=tmp_path) == "internal"


# --- properties ----------------------------------------------------------------------------


@given(st.text(max_size=80))
def test_classification_is_total_for_arbitrary_strings(module: str) -> None:
    for language in (Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT):
        resolver = DefaultImportResolver(language)
        origin = resolver.classify(module, project_root=Path())
        assert origin in ("internal", "third_party", "stdlib")


@given(st.text(max_size=40))
def test_relative_specifiers_always_classify_internal(rest: str) -> None:
    root = Path()
    assert DefaultImportResolver(Language.PYTHON).classify("." + rest, project_root=root) == (
        "internal"
    )
    for prefix in (".", "/"):
        resolver = DefaultImportResolver(Language.JAVASCRIPT)
        assert resolver.classify(prefix + rest, project_root=root) == "internal"


# --- data files and the symbol-table API ---------------------------------------------------


@pytest.mark.parametrize(
    "filename",
    [
        "python_stdlib.txt",
        "node_builtins.txt",
        "ruby_stdlib.txt",
        "php_builtins.txt",
        "c_headers.txt",
        "cpp_headers.txt",
        "platform_namespaces.txt",
        "python_api.txt",
    ],
)
def test_the_standard_library_lists_are_sorted_unique_non_empty_and_versioned(
    filename: str,
) -> None:
    text = (importlib.resources.files("codekavach.parsing.data") / filename).read_text("utf-8")
    lines = text.splitlines()
    header = [line for line in lines if line.startswith("#")]
    names = [line for line in lines if line and not line.startswith("#")]
    assert names
    assert names == sorted(names)
    assert len(names) == len(set(names))
    assert any(line.startswith("# language-version:") for line in header)
    assert any(line.startswith("# generated:") for line in header)


def test_the_loaded_lists_contain_well_known_members() -> None:
    assert {"os", "sys", "hashlib", "__future__"} <= python_stdlib_names()
    assert {"fs", "fs/promises", "crypto", "path"} <= node_builtin_names()
    assert {"json", "net", "set", "fileutils", "openssl"} <= ruby_stdlib_names()
    assert {"strlen", "json_encode", "pdo", "exception", "datetime"} <= php_builtin_names()
    assert {"stdio.h", "stdlib.h", "sys/socket.h", "unistd.h"} <= c_header_names()
    assert {"vector", "string", "memory", "cstdio"} <= cpp_header_names()


def test_the_exported_names_of_python_packages_are_listed_by_package() -> None:
    names = python_api_names()
    assert {"login_required", "BadSignature", "models", "signing"} <= names["django"]
    assert {"timezone", "timedelta"} <= names["datetime"]
    assert names.keys() <= python_stdlib_names() | PublicAllowlist.bundled(
        Language.PYTHON
    ).package_names() | {"__future__"}, "a package that the pseudonymiser would rename"
    for package, exported in names.items():
        assert list(exported) and all(len(name) >= 4 for name in exported), package


def test_import_origin_answers_per_name_and_scope() -> None:
    source = dedent(
        """
        from flask import request
        import hashlib
        import numpy as np
        from billing.engine import accrue

        def f():
            import json as request
            return request
        """
    ).lstrip("\n")
    parsed = parse("a.py", Language.PYTHON, source)
    table = attach_imports(
        build_symbol_table(parsed, REGISTRY.get(Language.PYTHON)),
        parsed,
        DefaultImportResolver(Language.PYTHON, internal_names={"billing"}),
        project_root=Path(),
    )
    assert table.import_origin("request", 0) == "third_party"
    assert table.import_origin("hashlib", 0) == "stdlib"
    assert table.import_origin("np", 0) == "third_party"
    assert table.import_origin("accrue", 0) == "internal"
    assert table.import_origin("request", 1) == "stdlib"
    assert table.import_origin("missing", 0) is None
    assert table.conservative_import_count == 0
    assert len(table.imports) == 5


def test_conservative_classifications_are_counted() -> None:
    parsed = parse("a.py", Language.PYTHON, 'x = __import__("a b")\n')
    table = attach_imports(
        build_symbol_table(parsed, REGISTRY.get(Language.PYTHON)),
        parsed,
        DefaultImportResolver(Language.PYTHON),
        project_root=Path(),
    )
    assert table.conservative_import_count == 1
    assert table.imports[0].origin == "internal"


# --- Java and Go (E07-05) ---------------------------------------------------------------------


def test_java_imports_are_extracted_with_module_and_bound_name() -> None:
    raws = _raws(
        Language.JAVA,
        """
        import java.util.List;
        import static java.lang.Math.max;
        import com.acme.ledger.*;
        """,
    )
    assert raws == [
        ("java.util", "List", None, "List"),
        ("java.lang.Math", "max", None, "max"),
        ("com.acme.ledger", "*", None, None),
    ]


def test_go_imports_are_extracted_with_alias_blank_and_dot_forms() -> None:
    raws = _raws(
        Language.GO,
        """
        package p
        import (
            "os"
            led "github.com/acme/ledger"
            . "strings"
            _ "embed"
            "github.com/acme/other/v3"
            "gopkg.in/yaml.v3"
            "gopkg.in/square/go-jose.v2"
            "gopkg.in/check.v1-unstable"
            "github.com/nats-io/nats.go"
        )
        """,
    )
    assert raws == [
        ("os", None, None, "os"),
        ("github.com/acme/ledger", None, "led", "led"),
        ("strings", "*", None, None),
        ("embed", None, None, None),
        ("github.com/acme/other/v3", None, None, "other"),
        ("gopkg.in/yaml.v3", None, None, "yaml"),
        ("gopkg.in/square/go-jose.v2", None, None, "jose"),
        ("gopkg.in/check.v1-unstable", None, None, "check"),
        ("github.com/nats-io/nats.go", None, None, "nats"),
    ]


@pytest.fixture
def java_root(tmp_path: Path) -> Path:
    (tmp_path / "src" / "main" / "java" / "com" / "acme" / "billing").mkdir(parents=True)
    return tmp_path


@pytest.mark.parametrize(
    ("module", "origin"),
    [
        ("java.util", "stdlib"),
        ("java.util.concurrent", "stdlib"),
        ("javax.crypto", "stdlib"),
        ("jdk.internal.misc", "stdlib"),
        ("com.acme.billing", "internal"),
        ("com.acme.billing.model", "third_party"),
        ("org.springframework.web", "third_party"),
        ("com.google.common.collect", "third_party"),
    ],
)
def test_java_classification(java_root: Path, module: str, origin: str) -> None:
    resolver = DefaultImportResolver(Language.JAVA)
    assert resolver.classify(module, project_root=java_root) == origin


@pytest.mark.parametrize("module", ["", "has space", "a..b", "1abc", "x/y"])
def test_an_unresolvable_java_name_is_internal_and_conservative(
    java_root: Path, module: str
) -> None:
    verdict = DefaultImportResolver(Language.JAVA).classify_detailed(module, project_root=java_root)
    assert (verdict.origin, verdict.conservative) == ("internal", True)


@pytest.fixture
def go_root(tmp_path: Path) -> Path:
    (tmp_path / "go.mod").write_bytes(b"module github.com/acme/billing\n\ngo 1.22\n")
    return tmp_path


@pytest.mark.parametrize(
    ("module", "origin"),
    [
        ("fmt", "stdlib"),
        ("net/http", "stdlib"),
        ("crypto/sha256", "stdlib"),
        ("github.com/acme/billing", "internal"),
        ("github.com/acme/billing/internal/ledger", "internal"),
        ("./sibling", "internal"),
        ("github.com/acme/billing-other", "third_party"),
        ("github.com/stretchr/testify/assert", "third_party"),
        ("golang.org/x/sync/errgroup", "third_party"),
    ],
)
def test_go_classification(go_root: Path, module: str, origin: str) -> None:
    resolver = DefaultImportResolver(Language.GO)
    assert resolver.classify(module, project_root=go_root) == origin


@pytest.mark.parametrize("module", ["", "has space", "a\b", "//x", " "])
def test_an_unresolvable_go_path_is_internal_and_conservative(go_root: Path, module: str) -> None:
    verdict = DefaultImportResolver(Language.GO).classify_detailed(module, project_root=go_root)
    assert (verdict.origin, verdict.conservative) == ("internal", True)


def test_go_mod_is_optional_and_read_only_up_to_the_size_cap(tmp_path: Path) -> None:
    resolver = DefaultImportResolver(Language.GO)
    assert resolver.classify("github.com/acme/x", project_root=tmp_path) == "third_party"
    (tmp_path / "go.mod").write_bytes(b"module github.com/acme/x\n" + b"#" * (MAX_CONFIG_BYTES + 1))
    other = DefaultImportResolver(Language.GO)
    assert other.classify("github.com/acme/x", project_root=tmp_path) == "internal"


def test_go_internal_directory_names_make_a_dotless_first_element_internal(tmp_path: Path) -> None:
    resolver = DefaultImportResolver(Language.GO, internal_names={"billing"})
    assert resolver.classify("billing/ledger", project_root=tmp_path) == "internal"
    assert resolver.classify("fmt", project_root=tmp_path) == "stdlib"


# --- E07-05b: Kotlin, C#, PHP, Ruby, C and C++ ---------------------------------------------


def test_kotlin_imports_bind_the_last_name_or_the_alias() -> None:
    raws = _raws(
        Language.KOTLIN,
        """
        package p
        import kotlin.collections.List
        import com.acme.billing.Ledger as L
        import java.util.*
        """,
    )
    assert raws == [
        ("kotlin.collections", "List", None, "List"),
        ("com.acme.billing", "Ledger", "L", "L"),
        ("java.util", "*", None, None),
    ]


@pytest.fixture
def kotlin_root(tmp_path: Path) -> Path:
    (tmp_path / "src" / "main" / "kotlin" / "com" / "acme" / "billing").mkdir(parents=True)
    return tmp_path


@pytest.mark.parametrize(
    ("module", "origin"),
    [
        ("kotlin.collections", "stdlib"),
        ("kotlinx.coroutines", "stdlib"),
        ("java.util", "stdlib"),
        ("javax.crypto", "stdlib"),
        ("com.acme.billing", "internal"),
        ("io.ktor.server", "third_party"),
        ("org.jetbrains.exposed", "third_party"),
    ],
)
def test_kotlin_classification(kotlin_root: Path, module: str, origin: str) -> None:
    resolver = DefaultImportResolver(Language.KOTLIN)
    assert resolver.classify(module, project_root=kotlin_root) == origin


def test_csharp_usings_import_namespaces_and_bind_aliases() -> None:
    raws = _raws(
        Language.CSHARP,
        """
        using System.Text;
        using Db = Acme.Billing.Data;
        using static System.Math;
        global using static Acme.Billing.Rates;
        """,
    )
    assert raws == [
        ("System.Text", "*", None, None),
        ("Acme.Billing.Data", None, "Db", "Db"),
        ("System.Math", "*", None, None),
        ("Acme.Billing.Rates", "*", None, None),
    ]


@pytest.fixture
def csharp_root(tmp_path: Path) -> Path:
    project = tmp_path / "src" / "Kavach.Api"
    project.mkdir(parents=True)
    (project / "Kavach.Api.csproj").write_text(
        "<Project><PropertyGroup><RootNamespace>Acme.Billing</RootNamespace>"
        "</PropertyGroup></Project>",
        encoding="utf-8",
    )
    return tmp_path


@pytest.mark.parametrize(
    ("module", "origin"),
    [
        ("System", "stdlib"),
        ("System.Collections.Generic", "stdlib"),
        ("Microsoft.Extensions.Logging", "stdlib"),
        ("Acme.Billing.Data", "internal"),
        ("Kavach.Api.Controllers", "internal"),
        ("Newtonsoft.Json", "third_party"),
        ("Dapper", "third_party"),
    ],
)
def test_csharp_classification(csharp_root: Path, module: str, origin: str) -> None:
    resolver = DefaultImportResolver(Language.CSHARP)
    assert resolver.classify(module, project_root=csharp_root) == origin


@pytest.mark.parametrize("module", ["", "has space", "A..B", "1Abc"])
def test_an_unresolvable_csharp_name_is_internal_and_conservative(
    csharp_root: Path, module: str
) -> None:
    resolver = DefaultImportResolver(Language.CSHARP)
    verdict = resolver.classify_detailed(module, project_root=csharp_root)
    assert (verdict.origin, verdict.conservative) == ("internal", True)


def test_an_oversized_csproj_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "Big.csproj").write_text(
        "<RootNamespace>Acme</RootNamespace>" + " " * (MAX_CONFIG_BYTES + 1), encoding="utf-8"
    )
    resolver = DefaultImportResolver(Language.CSHARP)
    assert resolver.classify("Acme.Billing", project_root=tmp_path) == "third_party"
    assert resolver.classify("Big.Thing", project_root=tmp_path) == "internal"  # the file name


def test_php_use_clauses_groups_aliases_and_includes() -> None:
    raws = _raws(
        Language.PHP,
        r"""
        <?php
        namespace App;
        use App\Models\User;
        use Illuminate\Support\Facades\DB as Database;
        use function App\helpers\fmt;
        use App\{A, B as C};
        use Exception;
        require_once "vendor/autoload.php";
        include $dynamic;
        """,
    )
    assert raws == [
        ("App\\Models", "User", None, "User"),
        ("Illuminate\\Support\\Facades", "DB", "Database", "Database"),
        ("App\\helpers", "fmt", None, "fmt"),
        ("App", "A", None, "A"),
        ("App", "B", "C", "C"),
        ("Exception", "Exception", None, "Exception"),
        ("vendor/autoload.php", None, None, None),
    ]


@pytest.fixture
def php_root(tmp_path: Path) -> Path:
    (tmp_path / "composer.json").write_text(
        '{"autoload": {"psr-4": {"App\\\\": "src/"}},'
        ' "autoload-dev": {"psr-4": {"Tests\\\\": "tests/"}}}',
        encoding="utf-8",
    )
    (tmp_path / "composer.lock").write_text(
        '{"packages": [{"name": "laravel/framework",'
        ' "autoload": {"psr-4": {"Illuminate\\\\": "src/Illuminate/"}}}]}',
        encoding="utf-8",
    )
    return tmp_path


@pytest.mark.parametrize(
    ("module", "origin", "conservative"),
    [
        ("App\\Models", "internal", False),
        ("Tests\\Unit", "internal", False),
        ("Illuminate\\Support\\Facades", "third_party", False),
        ("Exception", "stdlib", False),
        ("PDO", "stdlib", False),
        ("strlen", "stdlib", False),
        ("vendor/autoload.php", "third_party", False),
        ("config/app.php", "internal", False),
        ("Acme\\Unknown", "internal", True),
        ("../../etc/passwd", "internal", True),
        ("has space", "internal", True),
    ],
)
def test_php_classification(php_root: Path, module: str, origin: str, conservative: bool) -> None:
    verdict = DefaultImportResolver(Language.PHP).classify_detailed(module, project_root=php_root)
    assert (verdict.origin, verdict.conservative) == (origin, conservative)


def test_a_malformed_composer_file_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "composer.json").write_text("{not json", encoding="utf-8")
    verdict = DefaultImportResolver(Language.PHP).classify_detailed("App\\X", project_root=tmp_path)
    assert (verdict.origin, verdict.conservative) == ("internal", True)


def test_ruby_require_and_require_relative_with_a_literal() -> None:
    raws = _raws(
        Language.RUBY,
        """
        require "json"
        require_relative "lib/foo"
        require_relative "../shared"
        require("net/http")
        load "x.rb"
        Kernel.require "y"
        require name
        """,
    )
    assert raws == [
        ("json", None, None, None),
        ("./lib/foo", None, None, None),
        ("../shared", None, None, None),
        ("net/http", None, None, None),
    ]


@pytest.fixture
def ruby_root(tmp_path: Path) -> Path:
    (tmp_path / "Gemfile").write_text(
        "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\ngem \"sidekiq\"\n", encoding="utf-8"
    )
    (tmp_path / "lib" / "billing").mkdir(parents=True)
    (tmp_path / "lib" / "ledger.rb").write_text("", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    ("module", "origin", "conservative"),
    [
        ("json", "stdlib", False),
        ("net/http", "stdlib", False),
        ("rails", "third_party", False),
        ("sidekiq/web", "third_party", False),
        ("ledger", "internal", False),
        ("billing/invoice", "internal", False),
        ("./lib/foo", "internal", False),
        ("../shared", "internal", False),
        ("acme_ledger", "internal", True),
        ("has space", "internal", True),
    ],
)
def test_ruby_classification(ruby_root: Path, module: str, origin: str, conservative: bool) -> None:
    verdict = DefaultImportResolver(Language.RUBY).classify_detailed(module, project_root=ruby_root)
    assert (verdict.origin, verdict.conservative) == (origin, conservative)


def test_c_includes_keep_the_angle_brackets_of_a_system_header() -> None:
    raws = _raws(Language.C, '#include <stdio.h>\n#include "util/str.h"\n#include CONFIG_HEADER\n')
    assert raws == [("<stdio.h>", None, None, None), ("util/str.h", None, None, None)]


def test_cpp_using_declarations_and_namespace_aliases() -> None:
    raws = _raws(
        Language.CPP,
        """
        #include <vector>
        using namespace std;
        using std::string;
        namespace fs = std::filesystem;
        using namespace acme::billing;
        """,
    )
    assert raws == [
        ("<vector>", None, None, None),
        ("std", "*", None, None),
        ("std", "string", None, "string"),
        ("std::filesystem", None, "fs", "fs"),
        ("acme::billing", "*", None, None),
    ]


@pytest.fixture
def c_root(tmp_path: Path) -> Path:
    (tmp_path / "include" / "acme").mkdir(parents=True)
    (tmp_path / "include" / "acme" / "ledger.h").write_text("", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    ("language", "module", "origin", "conservative"),
    [
        (Language.C, "<stdio.h>", "stdlib", False),
        (Language.C, "<sys/socket.h>", "stdlib", False),
        (Language.C, "<openssl/evp.h>", "third_party", False),
        (Language.C, "<acme/ledger.h>", "internal", False),
        (Language.C, "util/str.h", "internal", False),
        (Language.C, "<vector>", "third_party", False),
        (Language.C, "../outside.h", "internal", True),
        (Language.C, "<>", "internal", True),
        (Language.CPP, "<vector>", "stdlib", False),
        (Language.CPP, "<cstdio>", "stdlib", False),
        (Language.CPP, "<stdio.h>", "stdlib", False),
        (Language.CPP, "<boost/asio.hpp>", "third_party", False),
        (Language.CPP, "std", "stdlib", False),
        (Language.CPP, "std::filesystem", "stdlib", False),
        (Language.CPP, "acme::billing", "internal", True),
    ],
)
def test_c_and_cpp_classification(
    c_root: Path, language: Language, module: str, origin: str, conservative: bool
) -> None:
    verdict = DefaultImportResolver(language).classify_detailed(module, project_root=c_root)
    assert (verdict.origin, verdict.conservative) == (origin, conservative)


@pytest.mark.parametrize(
    "language",
    [Language.KOTLIN, Language.CSHARP, Language.PHP, Language.RUBY, Language.C, Language.CPP],
)
@given(module=st.text(max_size=80))
def test_classification_is_total_for_every_new_language(language: Language, module: str) -> None:
    root = Path(__file__).parent  # a directory with no manifests of these languages
    verdict = DefaultImportResolver(language).classify_detailed(module, project_root=root)
    assert verdict.origin in {"internal", "third_party", "stdlib"}


def test_imports_attach_to_the_symbol_table_for_php() -> None:
    parsed = parse("a.php", Language.PHP, "<?php\nuse App\\Models\\User;\n$u = new User();\n")
    table = build_symbol_table(parsed, REGISTRY.get(Language.PHP))
    attached = attach_imports(
        table, parsed, DefaultImportResolver(Language.PHP), project_root=Path(__file__).parent
    )
    assert [(ref.module, ref.bound, ref.origin) for ref in attached.imports] == [
        ("App\\Models", "User", "internal")
    ]
