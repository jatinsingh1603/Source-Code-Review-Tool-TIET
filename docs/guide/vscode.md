# VS Code extension

The extension runs the review from the editor. It calls the `codekavach` command on your machine and shows the open findings in the Problems panel and in its own tree. With no provider set, nothing leaves the machine.

## Install

You need the `codekavach` command ([Installation](install.md)) and VS Code 1.85 or newer. The extension is not on the Marketplace: build it from a checkout.

```console
$ cd extensions/vscode && npm ci && npm run build
$ npx @vscode/vsce package --no-dependencies      # writes codekavach-0.1.0.vsix
$ code --install-extension codekavach-0.1.0.vsix
```

A shield icon appears in the activity bar.

## Settings

| Setting | Default | Meaning |
|---------|---------|---------|
| `codekavach.executable` | `codekavach` | The command, found on `PATH`, or its absolute path (for example `.venv/bin/codekavach` of a checkout, written in full) |
| `codekavach.provider` | empty | Empty runs the deterministic engines only. The id of a [configured provider](providers.md) adds the model review |
| `codekavach.privacyLevel` | `L3` | The [level](user-guide.md#5-privacy-levels) of a scan |
| `codekavach.dashboardUrl` | `http://127.0.0.1:8080` | What **CodeKavach: Open Dashboard** opens |

They are read from your user settings only, so a repository you open cannot change them, and the extension runs only in a workspace you trust.

## Use

1. Run **CodeKavach: Scan Workspace** from the command palette. The findings appear in the tree by severity and in the Problems panel by file. The scan writes its state next to the project, so the folder must be writable.
2. Click a finding for its code, its CWE and OWASP references and the remediation.
3. After a scan in a terminal, run **CodeKavach: Reload Findings From Last Scan**.

## Limits

- It works through the command line. It does not connect to a CodeKavach server; the dashboard address is only opened in the browser.
- It has no quick fixes.

| Problem | What to do |
|---------|------------|
| `codekavach` is not found | Set `codekavach.executable` to the absolute path. VS Code may have another `PATH` than your terminal. |
| No findings after a scan | Run `codekavach scan DIR` in a terminal to read its messages, then reload. |
