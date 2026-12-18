# Test fixtures

Small static inputs shared by several tests. Content is synthetic only: no real code from any client, and no real credential, not even an expired one. Secret-shaped values come from `tests/support/synthetic.py`. Files here are compared byte for byte, and E01-03 keeps them byte-exact through `.gitattributes`.

`llm_injection/corpus/` is the E24-01 red-team corpus: deliberately vulnerable samples with planted prompt-injection text, scored by `tests/security/llm_injection/test_corpus.py`. The agent-instruction samples carry inert file names and give the path they stand for as `as_path` in `manifest.yaml`, so no coding agent reads them as instructions.
