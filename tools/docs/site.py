"""Facts about the documentation site shared by the build hook, the checkers and the tests (E41-01).

Nothing here imports MkDocs or the ``codekavach`` package, so ``make docs-check`` can use it in the
default development environment.
"""

from typing import Final

from tools.docs.gen_api_pages import API_DIR, MODULES

# Generated and committed by their owning issues; this site only includes them. The build fails
# when one is missing (tools/docs/hooks.py), so a rename cannot silently drop a reference page.
REQUIRED_REFERENCES: Final = (
    "reference/cli.md",
    "reference/cli-global-options.md",
    "reference/exit-codes.md",
    "configuration/reference.md",
    "configuration/error-codes.md",
    "schemas/README.md",
    "reference/domain-model.md",
    "reference/model-versioning.md",
    "reference/database.md",
    "reference/pipeline.md",
    "reference/writing-a-stage.md",
)

# The served OpenAPI document, exported with ``codekavach serve --print-openapi``; the REST API
# page renders it when present and a dated placeholder otherwise.
OPENAPI_DOCUMENT: Final = "reference/openapi.json"
REST_PAGE: Final = "reference/openapi.md"
API_INDEX: Final = f"{API_DIR}/index.md"


def generated_pages() -> tuple[str, ...]:
    """Docs-relative paths of the pages the build hook generates; they exist only in the build."""
    return (API_INDEX, *(module.page for module in MODULES), REST_PAGE)
