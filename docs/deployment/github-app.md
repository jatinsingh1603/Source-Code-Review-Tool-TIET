# The GitHub App

With a GitHub App your CodeKavach server scans pull requests by itself: GitHub tells it about each
one, and it answers with a check run and with comments on the lines the change made worse. It also
scans the default branch after each push and on a schedule.

Use the [GitHub Action](../guide/github-action.md) instead when the scan can run in your own
workflows. The App suits many repositories that should not each get a workflow file, and a team that
works in the dashboard: each scan is there, and a finding that someone marks as a false positive
there does not fail the next check.

**There is no public CodeKavach App.** You register your own, private to your organisation, and
your server holds its key. Nobody else can then read your repositories, and events of any other
installation are ignored.

## What you need

- A server that runs all the time ([Deployment](../guide/deploy.md)), with `git` installed. The
  images have it.
- An address GitHub can reach over https, for one path: `/api/v1/webhooks/github`. The dashboard and
  the rest of the API can stay internal; see [Expose one path](#expose-one-path).
- An owner of the GitHub organisation, for the registration.

## 1. Register the App

On any machine with CodeKavach, write the registration page and open it in the browser where you are
signed in to GitHub:

```bash
python -m codekavach.integrations.github.app manifest \
  --server https://review.example.com --organisation example > register.html
```

Without `--organisation` the App belongs to your own account. For GitHub Enterprise Server add
`--github https://github.example.com`.

The button sends GitHub the App's name, address, permissions and events, and GitHub shows them
before it creates anything. Afterwards the browser fails to open a page at `127.0.0.1`. That is
intended: the address bar holds `code=...`, which is worth as much as the private key, so no server
should log it. Exchange it on the machine that runs the server, within an hour:

```bash
python -m codekavach.integrations.github.app exchange CODE --into /etc/codekavach
```

It writes the private key and the webhook secret to two files that only their owner can read, and
prints the settings for the next step. For GitHub Enterprise Server add
`--api-url https://github.example.com/api/v3`.

Then open the App's page on GitHub, choose **Install App** and pick the repositories. The number at
the end of the address of the installation's settings is the `installation_id`.

### Permissions and events

| Permission | Why |
| --- | --- |
| Contents: read | fetch the commit and its base, and read `.github/codekavach.yml` |
| Metadata: read | GitHub requires it |
| Pull requests: write | comment on the lines, and resolve the comments once they are settled |
| Checks: write | the check run |

The App never asks for write access to the code. For each scan the server gets one token that reads
one repository, and another that writes checks and comments there. Both end after an hour.

| Event | What happens |
| --- | --- |
| Pull request opened, reopened or with new commits | the change is scanned; a scan of the older commits ends |
| Push to the default branch | the whole repository is scanned |
| **Re-run** on a check | the same scan again |
| Installation, and repositories added | a project for each repository appears on the dashboard |
| Repositories removed, App uninstalled | what waits is cancelled; projects and results stay |

## 2. Configure the server

In the configuration file of the user the server runs as, or as
`CODEKAVACH_INTEGRATIONS__GITHUB__...` variables:

```toml
[integrations.github]
enabled = true
dry_run = false                 # true, the default: scan and write nothing to GitHub
app_id = 123456
installation_id = 7890123
app_private_key = "file:/etc/codekavach/github-app.pem"
webhook_secret = "file:/etc/codekavach/github-webhook-secret"
schedule_cron = "0 3 * * 1"     # Mondays at 03:00 UTC; leave it out for no schedule
```

Restart the server. It refuses to start when a part is missing or the key cannot be read. Set
`CODEKAVACH_PUBLIC_URL` as well, and the check run links to the scan on the dashboard.

Start with `dry_run = true` if you want to look at a few scans on the dashboard first.

| Setting | Default | Meaning |
| --- | --- | --- |
| `app_model_review` | `false` | Let the server's default provider review the scans, at its default privacy level. Off: the local engines only. A change from a fork is never sent to a model. |
| `app_comments` | `true` | Comment on the lines. Off: only a check run that says how many findings there are. |
| `app_max_concurrent_scans` | 2 | Scans of the App at a time; the others wait. The server's own number of workers is a limit too. |
| `allow_repo_config` | `true` | Read `.github/codekavach.yml` (below). |
| `public_repo_ack` | `false` | Write to a public repository. Off: its scans are on the dashboard only. |
| `max_review_comments`, `review_detail` | 20, `auto` | As for [`sync pull-request`](../reference/integrations-github.md#comments-on-a-pull-request). |

Only these settings of the operator count. Nothing in a scanned repository can change them.

### What a repository may choose

`.github/codekavach.yml` on the default branch may hold four keys:

```yaml
include: ["src/**"]
exclude: ["src/generated/**"]
profile: bank-strict        # airgapped, bank-strict, ci or offline
fail_on: high               # critical, high, medium, low, info or none
```

The file is untrusted. Every other key is refused, by name, in the scan's log, and the scan runs
without it: no key can choose a provider or a privacy level, start a program or add a rule. A
profile that is looser than your own settings is refused too. A pull request cannot change the file
for itself, because it is read from the default branch.

## 3. Decide where the private key lives

Whoever has the private key can read every repository of the installation, and the server parses code
that strangers may have written. So keep the two apart:

| Option | What it takes | What remains |
| --- | --- | --- |
| **A file on the server** (above) | Nothing more | The key is in the memory of the process that serves the API, and in job mode `local` that process parses the code too. Fine for a trial, or when only colleagues can open pull requests. |
| **Separate scan workers** | `CODEKAVACH_SERVER_JOB_MODE=queue`, and `codekavach serve --worker` in its own container that has neither the two files nor their variables | The process that parses code never has the key. The API process has it. **Use at least this for repositories with outside contributors.** |
| **A signing service** | A few lines of Python that start the server with `create_app(github_signer=...)`: a function that gets bytes and returns their RS256 signature from your key management service | The key never leaves the service. A server that is taken over can sign only until you withdraw its access. |

```python
# server.py, run with: uvicorn server:app --host 127.0.0.1 --port 8080
from codekavach.server.app import create_app


def sign(data: bytes) -> bytes:
    """Ask the key management service for an RSASSA-PKCS1-v1_5 signature with SHA-256."""
    ...


app = create_app(github_signer=sign)
```

With a signer `app_private_key` still has to name something, but it is never read. A secret given as
`env:NAME` is taken out of the server's environment as soon as it has been read, so no engine or
scan process inherits it.

To replace the key, create a new one on the App's page, replace the file, restart, and delete the
old one on GitHub.

## Expose one path

Publish only `POST /api/v1/webhooks/github`, for example with nginx:

```nginx
location = /api/v1/webhooks/github {
    client_max_body_size 5m;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_pass http://127.0.0.1:8080;
}
location / { return 404; }
```

The route has no sign-in: the signature that GitHub makes with the webhook secret is checked over the
raw body before anything of it is read. Everything else gets 401 without a reason, a body over 5 MiB
gets 413, and the server's limit of requests per client address applies. A delivery counts once: the
same one again within an hour does nothing. Refused deliveries are in the audit log as
`github.webhook`; repeated ones are counted there and not listed one by one.

## More than one team

One server serves one installation, and its scans belong to the default organisation of the server.
Run one server for each client or team that must not see the others' code, each with its own App.
Sharing one App would mean sharing its private key, which opens the repositories of all.

## When something does not work

| You see | Look at |
| --- | --- |
| No check run at all | The App's page on GitHub, **Advanced**, lists every delivery with the server's answer. 401: the webhook secret differs. 404: the App is not configured or `enabled` is false. |
| 202, but no check run | The scan on the dashboard. Its log says when nothing was written: `dry_run`, or a public repository. |
| "The review did not finish" | The scan's log. Then **Re-run** on the check. |
| The job log says `gh_http` with status 403 or 422 | The installation has not accepted new permissions, or the repository is not part of it. |

The server keeps the ten newest scans of each pull request and branch that the App made. Older ones
are removed with their copy of the code, unless they sent code to a model or a person worked on
their findings.
