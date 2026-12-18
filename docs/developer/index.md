# Developer

For anyone changing CodeKavach or building on it.

- [How this project works](how-this-project-works.md): issues, sprints, commits and the checks
  that run before every push.
- [Architecture](../ARCHITECTURE.md) and the [threat model](../THREAT_MODEL.md): how the parts fit
  and what the privacy layer defends against.
- [Writing rules](writing-rules.md): adding a native rule with fixtures.
- [Writing a stage](../reference/writing-a-stage.md) and
  [publishing a plugin](publishing-a-plugin.md): extending the pipeline from your own package.
- [Python API](../reference/api/index.md): the public classes and functions, generated from their
  docstrings.

## Building this site

```console
$ make docs          # strict build into site/, fails on any warning
$ make docs-serve    # live preview on http://127.0.0.1:8000
```

The site is built with MkDocs and the open edition of Material for MkDocs, and works with no
network access: fonts are not fetched, search runs from a local index, and diagrams use a bundled
copy of Mermaid. `make docs-check` also checks that every page is in the navigation or excluded
with a written reason. The tools behind this are described in
[tools/docs/README.md](../../tools/docs/README.md).
