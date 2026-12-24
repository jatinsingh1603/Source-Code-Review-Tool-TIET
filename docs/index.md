# CodeKavach

CodeKavach is a security review tool for source code. It runs deterministic analysis engines on
your machine, and can ask a large language model to triage what they find, while keeping secrets,
personal data and as much of your business logic as you choose on your side.

Privacy here is measured, not promised. Every request that leaves the machine passes one
[egress guard](glossary.md#egress-guard), is recorded in a hash-chained
[ledger](glossary.md#ledger), and is checked afterwards by a
[zero-leak check](glossary.md#zero-leak-check). The [privacy level](glossary.md#privacy-level)
you pick, from L0 (nothing leaves) to L4 (only abstract facts), decides what may be sent. What the
tool still cannot protect is written down in [known limits](about/known-limits.md).

## Set it up

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach
$ cd codekavach
$ ./setup.sh          # Windows: .\setup.ps1
```

The script starts the dashboard on this machine and prints its address and the first password. What
it needs and does is in [Installation](guide/install.md).

## Where to start

| You are | Start with |
|---------|------------|
| Trying it for the first time | [Getting started](getting-started/index.md) |
| Running scans or reading reports | [Guides](guide/index.md) |
| Looking up a command, setting or schema | [Reference](reference/index.md) |
| Changing or extending the code | [Developer](developer/index.md) |

The words used with a fixed meaning are in the [glossary](glossary.md). How the project is run and
what it has decided are under [About](about/index.md).
