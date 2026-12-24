"""Framework names stay readable in C#, PHP, Ruby and Kotlin; client names do not (I6).

A payload whose ``IActionResult``, ``halt 403`` or ``parseClaimsJws`` is a pseudonym hides the
evidence the model needs. Every snippet plants the client words ``marigold`` and ``zephyr`` beside
the public names, so a list that let a client name through would fail here too.
"""

import re
from pathlib import Path

import pytest

from codekavach.core.models import Language
from codekavach.parsing import REGISTRY, parse
from codekavach.parsing.imports import DefaultImportResolver, attach_imports, php_namespaces
from codekavach.parsing.symbols import build_symbol_table
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist
from codekavach.privacy.pseudonymise.classify import IdentifierClass, classify_all
from tests.support.rename import rename_text

CASES = {
    Language.CSHARP: (
        """using System; using Microsoft.AspNetCore.Mvc;
class MarigoldController : ControllerBase {
  public IActionResult FindZephyr([FromHeader] string marigoldName, IFormFile file) {
    if (marigoldName == null) throw new ArgumentNullException(nameof(marigoldName));
    try { return Ok(marigoldName); }
    catch (ArgumentOutOfRangeException zephyrError) { throw new ArgumentException("zephyr"); }
    return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails());
  }
}
""",
        "IActionResult FromHeader IFormFile ArgumentNullException ArgumentOutOfRangeException "
        "ArgumentException StatusCodes Status403Forbidden ProblemDetails",
    ),
    Language.PHP: (
        """<?php
namespace Marigold\\Zephyr;
use InvalidArgumentException;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
use Marigold\\Ledger\\ZephyrStore;
class MarigoldController extends Controller {
  public function findZephyr(Request $request): JsonResponse {
    if (!$request->has("a")) { throw new InvalidArgumentException("zephyr"); }
    $zephyrRows = DB::select("select 1"); abort(403);
    return response()->json(ZephyrStore::marigold($zephyrRows));
  }
}
""",
        "InvalidArgumentException Illuminate Http Request Support Facades DB select JsonResponse "
        "abort response json has",
    ),
    Language.RUBY: (
        """get "/x" do
  zephyr = params[:marigold]
  halt 403 unless marigold_allowed?
  raise ArgumentError, "zephyr" if zephyr.nil?
  content_type :json
  redirect zephyr
  render json: zephyr
end
""",
        "halt ArgumentError content_type json redirect render params",
    ),
    Language.KOTLIN: (
        """import com.marigold.zephyr.ZephyrStore
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.security.Keys
class Marigold(private val zephyrSecret: String) {
  fun find(marigoldToken: String): String {
    val zephyrKey = Keys.hmacShaKeyFor(zephyrSecret.toByteArray())
    val claims = Jwts.parserBuilder().setSigningKey(zephyrKey).build().parseClaimsJws(marigoldToken)
    if (claims.body.subject == null) throw IllegalArgumentException("zephyr")
    return ZephyrStore.marigold(claims)
  }
}
""",
        "io jsonwebtoken Jwts Keys hmacShaKeyFor parserBuilder setSigningKey parseClaimsJws body "
        "subject IllegalArgumentException",
    ),
}


@pytest.mark.privacy
@pytest.mark.parametrize("language", CASES, ids=lambda item: str(item.value))
def test_framework_names_stay_and_client_names_do_not(language: Language) -> None:
    code, public = CASES[language]
    renamed = rename_text(language, code).text
    words = set(re.findall(r"\w+", renamed))
    assert set(public.split()) <= words
    assert not re.search(r"(?i)marigold|zephyr", renamed)


@pytest.mark.privacy
def test_a_project_that_owns_a_listed_php_namespace_keeps_it_hidden(tmp_path: Path) -> None:
    code = "<?php\nuse Illuminate\\ZephyrStore;\n$x = new ZephyrStore();\n"
    parsed = parse("a.php", Language.PHP, code)
    resolver = DefaultImportResolver(Language.PHP, internal_names=frozenset({"Illuminate"}))
    table = attach_imports(
        build_symbol_table(parsed, REGISTRY.get(Language.PHP)),
        parsed,
        resolver,
        project_root=tmp_path,
    )
    result = classify_all(parsed, table)
    kinds = {d.classification for d in result.decisions if d.name == "ZephyrStore"}
    assert kinds == {IdentifierClass.INTERNAL}


@pytest.mark.privacy
def test_a_namespace_the_project_declares_below_a_public_vendor_is_hidden(tmp_path: Path) -> None:
    declared = php_namespaces(
        "<?php\nnamespace Firebase\\ZephyrLedger;\nclass Store {}\n"
        "NAMESPACE Twig\\Marigold { class A {} }\n"
    )
    assert declared == {"Firebase\\ZephyrLedger", "Twig\\Marigold"}
    resolver = DefaultImportResolver(Language.PHP, internal_names=declared)
    for module, own in {
        "Firebase\\ZephyrLedger\\Web\\Store": True,
        "\\firebase\\zephyrledger\\Store": True,
        "Twig\\Marigold": True,
        "Firebase\\JWT\\JWT": False,
        "Firebase\\ZephyrLedgerless\\Store": False,
    }.items():
        found = resolver.classify_detailed(module, project_root=tmp_path)
        assert (found.origin, found.conservative) == ("internal", not own), module


MEMBERS = {
    Language.CSHARP: "class A { bool IsValid; void SignIn() {} bool F() "
    "{ SignIn(); return this.IsValid && IsValid; } }\n",
    Language.JAVA: "import java.util.List;\n"
    "class A { int size; int f() { return this.size + size; } }\n",
    Language.KOTLIN: 'class A { val receive = "a"\n fun respondFile() = 1\n'
    " fun f() = this.receive + receive + respondFile() }\n",
}


@pytest.mark.privacy
@pytest.mark.parametrize("language", MEMBERS, ids=lambda item: str(item.value))
def test_a_member_with_a_public_name_is_written_the_same_way_everywhere(language: Language) -> None:
    code = MEMBERS[language]
    renamed = rename_text(language, code).text
    for name in ("IsValid", "SignIn", "size", "receive", "respondFile"):
        assert renamed.count(name) == code.count(name), name


def test_kotlin_reads_the_packages_of_the_java_list_and_not_its_builtins() -> None:
    kotlin = PublicAllowlist.bundled(Language.KOTLIN)
    java = PublicAllowlist.bundled(Language.JAVA)
    assert kotlin.members_of("io.jsonwebtoken") == java.members_of("io.jsonwebtoken")
    assert "listOf" in kotlin.members_of("builtins")
    assert kotlin.version().endswith(java.version())
