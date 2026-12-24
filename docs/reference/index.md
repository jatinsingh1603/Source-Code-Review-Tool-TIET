# Reference

Exact behaviour, for looking things up. Most pages here are kept in step with the code by tests:
command help, exit codes, configuration keys, error codes and JSON schemas are each checked
against what the program does.

| Topic | Pages |
|-------|-------|
| Installation | [Requirements, extras and ways to install](installation.md), [upgrading](../UPGRADING.md) |
| Command line | [Commands](cli.md), [global options](cli-global-options.md), [exit codes](exit-codes.md), [JSON output](cli-json-output.md) |
| Configuration | [Every key](../configuration/reference.md), [error codes](../configuration/error-codes.md) |
| Data model | [Domain model](domain-model.md), [schemas](../schemas/README.md), [model versioning](model-versioning.md), [database](database.md) |
| Pipeline | [Pipeline contracts](pipeline.md), [writing a stage](writing-a-stage.md) |
| Privacy | [Privacy levels](privacy-levels.md), [L4](privacy-level-l4.md), [consent](cli-consent.md) |
| Interfaces | [REST API](rest-api.md), [OpenAPI summary](openapi.md), [Python API](api/index.md) |

The Python API pages and the OpenAPI summary are generated when the site is built, so they cannot
fall behind the code.

## Vocabulary by topic

- **Pipeline:** [stage](../glossary.md#stage), [artefact key](../glossary.md#artefact-key),
  [failure policy](../glossary.md#failure-policy), [run context](../glossary.md#run-context).
- **Findings:** [candidate](../glossary.md#candidate), [finding](../glossary.md#finding),
  [evidence](../glossary.md#evidence), [taint path](../glossary.md#taint-path),
  [fingerprint](../glossary.md#fingerprint), [baseline](../glossary.md#baseline),
  [suppression](../glossary.md#suppression).
- **Privacy:** [privacy level](../glossary.md#privacy-level),
  [strictness order](../glossary.md#strictness-order), [never-send](../glossary.md#never-send),
  [typed placeholder](../glossary.md#typed-placeholder), [pseudonym](../glossary.md#pseudonym),
  [scan salt](../glossary.md#scan-salt), [slice](../glossary.md#slice),
  [vault](../glossary.md#vault), [restore](../glossary.md#restore),
  [line map](../glossary.md#line-map), [sanitised payload](../glossary.md#sanitised-payload).
- **Egress:** [egress ticket](../glossary.md#egress-ticket),
  [aggregation budget](../glossary.md#aggregation-budget), [hash chain](../glossary.md#hash-chain),
  [consent](../glossary.md#consent), [trust tier](../glossary.md#trust-tier).
- **Rules and engines:** [rule pack](../glossary.md#rule-pack),
  [catalogue](../glossary.md#catalogue), [engine adapter](../glossary.md#engine-adapter).
