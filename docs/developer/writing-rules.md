# Writing rules

A native rule is a YAML file in a [rule pack](../glossary.md#rule-pack). It names a pattern in the
target language, the weakness it points to, and how to fix it. Every rule ships with a fixture
that proves it matches what it should and nothing else.

## Where a rule lives

```text
rules/<licence>/packs/<pack-id>/pack.yaml
rules/<licence>/packs/<pack-id>/<class>/<rule-id>.yaml
rules/<licence>/catalogues/<language>/<framework>.yaml
```

`rules/mit/` is bundled with CodeKavach. A rule's `metadata.licence` must equal the directory it
lives in, or validation fails with `CK-RULE-012`. The bundled `default` pack has one directory per
weakness class (`injection`, `xss`, `ssrf`, `path-traversal` and so on).

## A worked example

```yaml
id: python.injection.os-system
languages:
- python
message: Shell command built from variable data
severity: high
confidence: medium
metadata:
  cwe:
  - 78
  owasp:
  - A03:2021
  licence: MIT
  source: CodeKavach original
  remediation: Pass an argument list to subprocess.run and do not use a shell.
  added_in: 1.0.0
match:
  any:
  - pattern: os.system($C)
    where:
    - metavariable: $C
      is_constant: false
```

Patterns are snippets of the target language. `$X` captures one subtree, `$...X` a run of
siblings, `_` any one node and `...` any run of statements. Instead of naming a function directly,
a rule can refer to the sources, sinks and sanitisers in a [catalogue](../glossary.md#catalogue),
which also resolves imports and aliases. Every field is described in the
[rule metadata reference](../reference/rule-metadata.md), and the full matching semantics are in
[rules/README.md](../../rules/README.md).

## The fixture

Put a file at `tests/fixtures/rules/<language>/<rule-id>.<ext>`. Annotate the line before each
case:

```python
import os

def run(user_input):
    # ruleid: python.injection.os-system
    os.system("ls " + user_input)
    # ok: python.injection.os-system
    os.system("ls")
```

`# ruleid:` asserts a match on the next code line, `# ok:` asserts none, and `# todoruleid:`
records a known gap without failing. A match that no annotation covers fails the test.

## Check it

```console
$ uv run codekavach rules validate rules/mit
$ uv run codekavach rules test --rule python.injection.os-system
```

Then regenerate the [rule coverage](../reference/rule-coverage.md) page with
`uv run python -m codekavach.analysis.rules.coverage` and commit it with the rule.
