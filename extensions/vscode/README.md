# CodeKavach for VS Code

Scans the open workspace with the local `codekavach` command and shows the open findings in the
Problems panel and in a CodeKavach tree view. Click a finding to open a detail page with the
code, taxonomy references and remediation. In a workspace with several folders each folder is
scanned on its own, one after the other. **Cancel** in the notification stops a running scan; the
findings shown before it stay.

The extension works through the command line and does not connect to a CodeKavach server. It shows
findings and never changes your code.

By default the extension runs deterministic analysis only, so nothing leaves your machine. Set
`codekavach.provider` (for example `agentrouter` or `ollama`) to add LLM review; what is sent is
governed by `codekavach.privacyLevel` (command: *CodeKavach: Set Privacy Level*) and recorded in
the egress ledger.

## Commands

| Command | What it does |
|---|---|
| CodeKavach: Scan Workspace | Runs `codekavach scan` on every folder of the workspace, then loads the findings |
| CodeKavach: Reload Findings From Last Scan | Reads the stored scan without scanning |
| CodeKavach: Set Privacy Level | Chooses the level, strictest first (saved in user settings) |
| CodeKavach: Show Finding Details | Detail webview (also opens from the tree) |
| CodeKavach: Open Dashboard | Opens the web dashboard (`codekavach.dashboardUrl`) |

## Privacy levels

The numbers are not the order. From the strictest to the most open:

| Level | What an LLM provider may receive |
|---|---|
| L0 | Nothing |
| L4 | Abstract facts and one question, no line of code |
| L3 (default) | The minimal slice around a finding, with secrets and personal data replaced and names pseudonymised |
| L2 | The whole files of a finding, replaced and pseudonymised in the same way |
| L1 | The whole files with only secrets, personal data and listed terms replaced; your own names, your logic and every business term that is not listed or recognised are visible |

Requires the `codekavach` command on the PATH (or set `codekavach.executable`). The extension
calls the CLI with `--json` and uses `codekavach findings`; it never reads the vault.

The code under review is untrusted, so the extension only runs in trusted workspaces, and
`codekavach.executable`, `codekavach.provider`, `codekavach.privacyLevel` and
`codekavach.dashboardUrl` are read from user settings only: a repo's `.vscode/settings.json` cannot change them. The executable must be a
name found on an absolute PATH entry outside the workspace, or an absolute path outside it.

## Build

From the root of the repository, `make vscode-check` installs the pinned packages, checks the types,
builds the extension and runs its tests. To make the installable file:

```bash
cd extensions/vscode
npm ci
npm run package   # builds, then produces codekavach-0.1.0.vsix (not committed)
code --install-extension codekavach-0.1.0.vsix
```
