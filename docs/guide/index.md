# CodeKavach

**Privacy-preserving, LLM-assisted secure source code review.** *Kavach* means armour: CodeKavach gets you a standards-based security review of your code from a large language model, while keeping secrets and personal data on your machine and measuring how much of your business logic is disclosed.

## Start here

| I want to... | Read |
|--------------|------|
| Install it and run a first scan | [User guide](user-guide.md) |
| Check that an installation works | [Offline self-test](selftest.md) |
| Take over a delivered installation | [Hand-over](../handover.md) |
| Read a report and sign off | [Auditor guide](auditor-guide.md) |
| Approve a privacy policy, or check why a file was sent at a level | [Privacy policy guide](privacy-policy.md) |
| Deploy for a team, manage users and policy | [Admin guide](admin-guide.md) |
| Connect AgentRouter, OpenAI, Anthropic or a local model | [Provider guide](providers.md) |
| Understand the privacy approach and its limits | [Whitepaper](whitepaper.md) |
| Answer a security team's questions | [Security questions and answers](faq.md) |
| Review every pull request with the GitHub Action | [GitHub Action guide](github-action.md) |
| Scan from the editor | [VS Code extension](vscode.md) |
| Measure detection and leakage | [Evaluation guide](evaluation.md) |
| Look up a command | [Command-line reference](../reference/cli.md) |
| Call the API | [REST API](../reference/rest-api.md) |

## Quickstart

```console
$ ./setup.sh                          # Windows: .\setup.ps1; prints the address and the first password
```

or, for the command line alone, without a key:

```console
$ uv sync --all-extras
$ uv run codekavach selftest --out selftest-out
```

## Adding a guide

A guide is a page for one kind of reader with one goal, written as steps. Put it in `docs/guide/`,
add it to the Guides section of `nav` in `mkdocs.yml` and to the table above, and link the terms it
uses to the [glossary](../glossary.md). `make docs` fails if the page is missing from the
navigation.
