# Getting started

This section gets CodeKavach installed and a first scan done, without a model key and without any
network access.

1. Clone the repository and run `./setup.sh`, or `.\setup.ps1` on Windows. It starts the dashboard
   with Docker or from the checkout and prints the address and the first password. The other ways
   are in [Installation](../guide/install.md).
2. Run `./setup.sh --check`. It includes the [offline self-test](../guide/selftest.md), which scans
   the bundled sample project at the default privacy level with a [stub](../glossary.md#stub)
   provider.
3. Read the sample report in [KavachBank sample](../samples/kavachbank/report.md) to see what a
   finding, its evidence and the [privacy attestation](../glossary.md#privacy-attestation) look
   like.

When that works, the [user guide](../guide/user-guide.md) covers scanning your own code and the
[provider guide](../guide/providers.md) covers connecting a model.
