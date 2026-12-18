# Publishing a plugin

A stage, language, engine adapter, detector, provider or report renderer can ship in its own
Python package and be found by CodeKavach through an entry point. This page is the checklist for
publishing one. How to write the stage itself is in [writing a stage](../reference/writing-a-stage.md).

## Register it

```toml
[project.entry-points."codekavach.stages"]
my-stage = "my_package.stage:MyStage"
```

The groups are `codekavach.stages`, `codekavach.languages`, `codekavach.engines`,
`codekavach.detectors`, `codekavach.providers` and `codekavach.renderers`. Declare `plugin_api = 1`
on the registered object. An operator enables your distribution by listing it in
`plugins.allow_distributions` and can turn one stage off with `plugins.disable`; names are compared
after PEP 503 normalisation.

## Four rules you must not break

These are the privacy invariants a plugin can reach. The tests that enforce them in this
repository do not run on your package, so they are yours to keep.

1. **Single egress (I1).** Never open a network connection to a model endpoint yourself. A provider
   builds a request and hands it to the egress transport, which sends it only with an
   [egress ticket](../glossary.md#egress-ticket) from the guard.
2. **No raw code to a model (I2).** Anything that reaches a model is a
   [sanitised payload](../glossary.md#sanitised-payload). Never pass file contents or a code slice.
3. **The vault stays local (I3).** Never log, export or serialise anything read from the
   [vault](../glossary.md#vault).
4. **Fail closed (I4).** If a privacy step raises, let the request for that candidate fail. Never
   catch the error and send anyway.

## Versions and failures

The registry records `<distribution>==<version>` as the stage's origin and makes it part of the
cache key, so cached results from an older release are not reused. A plugin that fails to import
or raises is recorded by class in the scan's diagnostics and does not stop the other stages,
unless its [failure policy](../glossary.md#failure-policy) says otherwise.
