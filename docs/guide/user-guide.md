# User guide

This guide takes you from nothing installed to a downloaded audit report. It covers the dashboard, which is how most people use CodeKavach, and the command line, which does the same work in a terminal or a CI job.

CodeKavach reviews source code for security problems with the help of a large language model (LLM) while keeping secrets and personal data on your machine, and measuring how much of your business logic is shown to the model.

## 1. Install

You need git, and either Docker with the compose plugin or a machine on which the script may install [uv](https://docs.astral.sh/uv/) in your home directory.

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach
$ cd codekavach
$ ./setup.sh          # Windows: .\setup.ps1
```

The script starts the server and prints the address of the dashboard and the first password. Open the address and sign in as `admin` with that password. You choose a new password at once; see [First sign-in](deploy.md#first-sign-in). Later you can sign in with your user name or your e-mail address.

`./setup.sh --check` tests the installation, `--stop` stops the server and `--help` lists every option; [Installation](install.md) explains them and the manual steps.

**The command line alone.** [uv](https://docs.astral.sh/uv/) installs Python 3.12 for you.

```console
$ uv sync --all-extras
$ uv run codekavach --version
$ uv run codekavach doctor              # checks your setup, prints what to fix
```

The air-gapped bundle and the deployment on a server are in [Installation](install.md) and [Deployment](deploy.md).

## 2. Check the installation

The offline self-test scans the bundled **KavachBank** sample with the built-in `mock` provider, so nothing leaves your machine and no key is needed.

```console
$ uv run codekavach selftest --out selftest-out
```

It writes a report (HTML, and PDF when the [PDF libraries](install.md#from-a-checkout-with-uv) are installed), a side-by-side page of what would have been sent to a model, and a ledger verification. Open `selftest-out/report.html`. What a passing run shows is in [Offline self-test](selftest.md).

## 3. Your first scan, in the dashboard

**Getting started** in the side navigation lists the same steps with links and shows which are done.

1. **Add a project.** A new server has none. Choose **New project** and give a name and a source: a path on the server, a git URL and ref, or an uploaded zip or tar archive.
2. **Check the provider.** Under **Providers**, press **Run health checks**. Each configured provider is asked a constant question that contains no code. `mock` runs offline; a hosted model needs a key ([Provider guide](providers.md)).
3. **Choose New scan** and set:
    - **Mode**: *Full*, or *Diff* for what changed since the last full scan or a branch, tag or commit.
    - **Privacy level**: see [section 5](#5-privacy-levels). L3 is the default. A provider may refuse the more open levels; the form says so.
    - **Provider and model.** **Test provider** asks the same constant question.
    - **Model review**: how many code findings the model reviews, all of them or only the most severe. The others keep the evidence of the engines, and you can have any of them reviewed later from its page.
    - **Look for issues no rule found**: off unless you choose a number of functions. The model is then also shown that many functions which a request, a message, a scheduled task or a command reaches and no finding covers. This sends more code and costs more requests. Its suggestions are listed on the scan's page and in the report as unconfirmed, apart from the findings. On the command line, put `discover` in `llm.tasks` and set `llm.discovery_limit`.
    - **No-send (dry run)**: when on, the scan prepares every payload and records it, and sends nothing.
4. **For real code, start with No-send on** and a person reading the payloads in **Privacy Inspect**. Start the scan again with it off when you are satisfied.
5. **Watch it run.** The scan's page shows the stages, the egress meter (payloads, bytes, secrets replaced) and a log that says which engines ran, what the model review is estimated to need, and which findings were not sent and why. You can cancel at any time.
6. **Read the findings.** For a web application the scan's page also shows the **access-control map**: every route, who may call it and what still needs a look. Put routes that anybody may call in `analysis.authz.public_routes`, for example `["/rates", "GET /catalogue/*"]`, in the user, organisation or command-line settings. A setting inside the scanned project is refused, because a project could use it to hide its own open routes.
7. **Check what left**, before you rely on the result: see [What to check after a scan](#what-to-check-after-a-scan).

## 4. Dashboard tour

| Screen | What it is for |
|--------|----------------|
| **Overview** | One project at a time: open findings by severity, the trend, the risk matrix, the privacy score and recent scans. |
| **Trends** | Posture score, open findings and mean time to remediate from scan to scan, new and fixed findings for each scan, and the most frequent weaknesses. |
| **Projects**, **Scans** | Add, edit and delete projects; start scans; every run with its status, level, provider and counts. |
| **Findings** | The list for one scan. Filter by severity, status, CWE, OWASP and free text; the filters are part of the address, so a view can be bookmarked. Select several to triage in bulk. |
| **Finding detail** | What the model saw and the real code, the path from source to sink, the model's verdict and reasoning, impact, remediation, CVSS, CWE, OWASP and compliance mappings, and the history. |
| **Privacy Centre** | What one scan disclosed: level, payloads sent and blocked, placeholders by type, the ledger's state, the zero-leak check and the attestation. |
| **Privacy Inspect** | The original next to the exact payload, with every change marked. For administrators and auditors. |
| **Egress Ledger** | Every request that was sent or blocked, in order and hash-chained. **Verify again** re-checks the chain. |
| **Policy** | The rules that decide the level of a path, a language or a rule. |
| **Providers** | The models you can use, their state, their trust tier and what their tokens cost. |
| **Reports** | The audit report in each format, and a comparison of two scans. |
| **Integrations**, **Evaluation** | GitHub issues and SARIF; the measured detection and leakage results. |
| **Settings** | Your profile, password and API tokens; for administrators also the defaults for new scans and the name on reports. |
| **Admin** | Accounts and roles, organisations, provider keys, the audit log, retention and the health of the server. |

A server can hold several **organisations**, each with its own members, projects and provider keys. If you belong to more than one, switch in the side bar; everything you see belongs to the one you act in.

Roles: **admin** does everything; **auditor** and **developer** scan and triage, and an auditor also sees the original-versus-sent pair; **viewer** reads results and downloads reports.

### Triage

On a finding, set the status: **open**, **confirmed**, **false positive**, **accepted risk** or **fixed**, add a comment and assign it. An accepted risk can have an end date: after that day the finding opens again. Every change is kept in the finding's history with who and when.

A rule that is wrong again and again, or a function that the analysis does not know, needs no click per finding: **Propose a decision** on one of them, and once a second person approves it, the findings it covers count one step less until the day you set. They stay in every report. See [Gate rules and team decisions](../configuration/gate.md).

A finding the model judged not vulnerable stays visible with its reasoning, so a person can overrule it. A verdict with low or medium confidence reads **Needs review**. How much weight to give each kind of evidence is in the [auditor guide](auditor-guide.md#how-much-to-trust-a-finding).

When you scan again, an unchanged finding keeps its status, and one that was marked fixed and is reported again opens again.

### What to check after a scan

1. **Privacy Centre**: the ledger's chain is intact and the zero-leak check found no occurrence.
2. **Egress Ledger**: read the blocked payloads. Each is a finding the model did not see.
3. Note the ledger's **head hash**. The report prints it; keep a copy where the operator of the server cannot change it.

The zero-leak check searches for recorded and listed values word for word. It does not show that nothing can be inferred from the code that was sent.

## 5. Privacy levels

From the strictest to the most open. **The numbers are not the order**: L0 is the strictest, then L4, L3, L2 and L1.

| Level | What a model provider may receive |
|-------|-------------------------|
| **L0** | Nothing: no payload is built. |
| **L4** | No code: abstract data-flow facts and one question for each finding. |
| **L3** (default) | The smallest slice of code that explains the finding, with secrets and personal data replaced by typed placeholders, identifiers by pseudonyms (`fn_3`, `param_1`), and without comments. |
| **L2** | The whole files of a finding, replaced and pseudonymised in the same way. |
| **L1** | The whole files with only secrets, personal data and [listed terms](../reference/privacy-levels.md) replaced. Your names, comments and logic are visible, and so is every business term that is not listed or [recognised](../reference/detection-extras.md#business-words). |

A stricter level gives the model less to work with. Choose the strictest level that still gives you useful findings; the [whitepaper](whitepaper.md) gives what was measured at each. From L2 on, the **egress guard** blocks a payload that still contains one of your recorded names, and at every level one that contains a recorded secret or a listed business term.

Nobody can choose a level more open than the **minimum level** of your organisation's policy. The policy can also give a path a stricter level, or `never-send`.

## 6. Reports

Open **Reports** for a scan and download any format:

| Format | Use |
|--------|-----|
| **HTML** | Read in a browser; self-contained. |
| **PDF** | The deliverable for a client or committee. |
| **DOCX** | Edit before delivery. |
| **SARIF** | Upload to GitHub code scanning or another SARIF viewer. |
| **JSON** | Machine-readable, for your own tooling. |
| **CSV / XLSX** | Triage in a spreadsheet. |
| **Markdown** | Paste into a ticket or pull request. |

The report is laid out like a professional audit: executive summary, scope and methodology, risk matrix, evidence-backed findings with impact and remediation, compliance mapping, and a privacy attestation. See the [Auditor guide](auditor-guide.md) for how to read it.

From the command line:

```console
$ uv run codekavach scan ./myproject --privacy-level L3 --provider mock --format html --format sarif
$ uv run codekavach report --scan latest --format pdf --org "Your Org" --client "Client Name"
```

## 7. The command line

```console
$ uv run codekavach init                          # write a starter codekavach.toml
$ uv run codekavach scan . --privacy-level L3 --provider agentrouter --accept-egress
$ uv run codekavach privacy inspect --scan latest # see original and sent, side by side
$ uv run codekavach privacy score --scan latest
$ uv run codekavach privacy ledger verify         # check the egress ledger
$ uv run codekavach report --scan latest --format html,pdf
$ uv run codekavach providers list
```

The exit code of `scan` reflects the `fail_on` severity gate, which makes it usable in CI. Every command and option is in the [command-line reference](../reference/cli.md); the long form of this section is the [CLI guide](cli.md).

## 8. Troubleshooting

| Symptom | What to do |
|---------|------------|
| Dashboard does not load | Run `./setup.sh --status` and `./setup.sh --check`. With Docker, `docker compose ps` should say `(healthy)`; read `docker compose logs codekavach`. More in [Installation](install.md#troubleshooting). |
| Provider **Test** fails | Check the key variable is set in `.env` and the container was recreated (`docker compose up -d`). Use `mock` meanwhile. |
| Scan finishes with 0 payloads sent | The scan ran with **No-send** on, or at L0, or the egress guard blocked the payloads; see the Privacy Centre for the blocked count and reason. |
| A payload is blocked | A recorded secret, listed domain term, registered value or original identifier was found in it. This is the guard working. Choose a stricter level, or add the path to `never-send`. |
| Findings look noisy | Triage the noise as **false positive** with a comment, so the report records why. Findings the model judged not vulnerable keep its reasoning for you to check. |
