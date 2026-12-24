# `tools/docs/`

Tooling for the documentation site (issue #291). The site is built with MkDocs and the open edition
of Material for MkDocs from `mkdocs.yml`; the pinned versions are the `docs` dependency group in
`pyproject.toml`.

| File | What it does |
|------|--------------|
| `hooks.py` | MkDocs hooks. Fails the build when a required reference page is missing, adds the generated Python API pages and the REST API summary, and turns links to repository files outside `docs/` into links to the file on GitHub. |
| `site.py` | The list of reference pages that must exist and the paths of the generated pages. |
| `gen_api_pages.py` | Writes one page per public module listed in `MODULES`, with a `:::` block that mkdocstrings fills from the docstrings. Fails if a listed name is not exported or a module has no docstring. |
| `gen_rest_page.py` | Writes the REST API summary from `docs/reference/openapi.json`, or a dated placeholder naming the owning epic when no exported document exists yet. |
| `gen_provider_page.py` | Writes `docs/reference/providers.md` from the provider registry, the presets, the terms file and the recordings under `tests/conformance/cassettes/`. A test fails while the page is out of date. |
| `build_samples.py` | Rebuilds the sample reports in `docs/samples/kavachbank` from a scan of the KavachBank sample with the offline `mock` provider. Run it after a visible change to a report. |
| `check_nav.py` | Checks that every Markdown file is in `nav` or matches a `not_in_nav` pattern with a `# reason:` line above it, and that every `nav` entry resolves. Run by `make docs-check`. |
| `assets.py` | Scans a built site for requests to external hosts (fonts, CDNs, analytics). Material's bundle names a few such hosts in code paths this site never takes; those are allow-listed with the reason. |

```console
$ make docs                                  # strict build into site/
$ make docs-serve                            # live preview
$ uv run python tools/docs/check_nav.py      # navigation check alone
$ uv run python tools/docs/assets.py site    # external-request scan of a build
```

Diagrams use Mermaid 11.17.2 (MIT), vendored at `docs/assets/javascripts/vendor/` with its licence,
so pages render with no network access. To update it, replace `mermaid.min.js` and
`mermaid.LICENSE.txt` from the npm package of the new version and change the version here and in
`RESOURCE.md`.

Adding a public module to the Python API: add an `ApiModule` to `MODULES` in `gen_api_pages.py`
and the page to the Python API section of `nav`.
