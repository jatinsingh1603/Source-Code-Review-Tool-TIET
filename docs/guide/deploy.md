# Deploying the dashboard

Owning epic: E39 (issue E39-02). Inventory, measured sizes and what the image contains: [`deploy/README.md`](../../deploy/README.md). First-time installation: [`install.md`](install.md).

The dashboard, the REST API (`/api/v1`) and the CLI ship as one image built from [`deploy/docker/Dockerfile.server`](../../deploy/docker/Dockerfile.server). It listens on port 8080, keeps all state under `/data` and runs as user 10001 with a read-only root filesystem.

## Build the image

```console
$ make image-server                          # = docker build -f deploy/docker/Dockerfile.server -t codekavach:local .
$ make images                                # the cli, full and server images (deploy/docker/build.sh)
$ docker build -f deploy/docker/Dockerfile.server -t registry.example/codekavach:0.1.0 \
    --build-arg VERSION=0.1.0 --build-arg REVISION=$(git rev-parse --short HEAD) .
```

Build arguments:

| Argument | Default | Effect |
|----------|---------|--------|
| `OPENGREP_VERSION` | `1.33.1` | Opengrep release binary in `/usr/local/bin`; empty leaves it out |
| `BANDIT_VERSION` | `1.9.4` | Bandit in the image's environment; empty leaves it out |
| `VERSION`, `REVISION` | `0.1.0.dev0`, `unknown` | OCI labels |
| `NODE_IMAGE`, `PYTHON_IMAGE`, `UV_IMAGE` | digest-pinned | Base images; `deploy/docker/refresh-digests.sh` re-pins them |

The build context is filtered by [`.dockerignore`](../../.dockerignore). It excludes `.env`, state directories (`.codekavach/`), vaults, ledgers, key files, caches, tests and `ui/node_modules`; a test (`tests/unit/repo/test_deploy_files.py`) pins each exclusion. Do not weaken it: what reaches the context can reach a layer.

## Run with Docker Compose

```console
$ cp .env.example .env     # optionally set the AgentRouter key
$ docker compose up -d --build
$ docker compose ps        # STATUS shows (healthy) once /api/v1/health answers
$ docker compose logs codekavach   # the first password of admin, shown once
```

### First sign-in

No password is built in. At its first start the server creates the account `admin` with the password in `CODEKAVACH_ADMIN_PASSWORD` or in the file that `CODEKAVACH_ADMIN_PASSWORD_FILE` names. With neither it generates one, prints it once in its log and keeps it in `/data/initial-admin-password`, readable by the server's user only, until `admin` has chosen another password:

```console
$ docker compose exec codekavach cat /data/initial-admin-password
```

The first sign-in asks for a new password, and nothing else works before that. The same holds for every password somebody else chose: an account that an administrator creates or resets, and `codekavach serve init-admin`. `CODEKAVACH_FORCE_PASSWORD_CHANGE=0` turns the rule off, for example when a secret store owns the passwords. Accounts that sign in with Google or OpenID Connect have no password here and are not asked.

Lost the password of every administrator? Whoever may read the data volume can set a new temporary one; it ends the sessions and revokes the API tokens of that account:

```console
$ docker compose exec codekavach codekavach admin reset-password
```

Releases before this one created `admin` with a published password. The first start after the upgrade replaces it if it is still in use, as at a first start, and revokes that account's sessions and API tokens.

| Setting in `.env` | Meaning |
|-------------------|---------|
| `CODEKAVACH_ADMIN_PASSWORD` | First password of the `admin` account; empty has the server generate one ([First sign-in](#first-sign-in)) |
| `CODEKAVACH_ORG_NAME` | Your organisation's name, printed as "Prepared by" on reports and shown in the dashboard until one is saved there (Settings, Organisation defaults). Empty: reports name nobody |
| `CODEKAVACH_SERVER_SAMPLE_PROJECT` | `1` adds the bundled KavachBank sample project. It is added once; deleted, it stays deleted. The dashboard offers it on request either way |
| `CODEKAVACH_AGENTROUTER_API_KEY` | Key for the `agentrouter` provider; empty keeps the stack offline |
| `CODEKAVACH_VAULT_PASSPHRASE` | Derives the pseudonym vault key. Empty: the server generates one in the data volume (`/data/vault.passphrase`). Keep it, or old vaults become unreadable |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` and others, `GITHUB_TOKEN` | Keys of hosted providers ([below](#hosted-providers)) and of GitHub; none sends anything by itself |
| `CODEKAVACH_OLLAMA_MODEL` | Model of the provider `ollama` |
| `CODEKAVACH_BIND`, `CODEKAVACH_PORT` | Host address and port; the default `127.0.0.1:8080` is reachable from this machine only |

The service runs with `read_only: true`, `no-new-privileges` and all capabilities dropped; `/data` (named volume) and `/tmp` (tmpfs) are the only writable paths.

### Hosted providers

AgentRouter needs its key only. Any other hosted provider needs two things: its key in `.env` (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` or `GOOGLE_API_KEY`, `XAI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `TOGETHER_API_KEY`, `FIREWORKS_API_KEY`, `DEEPSEEK_API_KEY`, `DASHSCOPE_API_KEY`, `ZAI_API_KEY`, `MOONSHOT_API_KEY`, `AZURE_OPENAI_API_KEY`, `VERTEX_ACCESS_TOKEN`, or the three `AWS_*` variables), and its definition in a second git-ignored file, `.env.providers`:

```bash
# .env.providers: a provider named "claude" at the vendor's own endpoint
CODEKAVACH_LLM__PROVIDERS__CLAUDE__PRESET=anthropic
CODEKAVACH_LLM__PROVIDERS__CLAUDE__MODEL=claude-sonnet-5-5

# a gateway of your own; its host also goes into CODEKAVACH_PROVIDER_HOST_ALLOWLIST in .env
CODEKAVACH_LLM__PROVIDERS__GATEWAY__KIND=openai-compatible
CODEKAVACH_LLM__PROVIDERS__GATEWAY__BASE_URL=https://llm.example.org/v1
CODEKAVACH_LLM__PROVIDERS__GATEWAY__MODEL=qwen2.5-coder-32b
CODEKAVACH_LLM__PROVIDERS__GATEWAY__API_KEY=env:OPENAI_API_KEY
```

Keep the keys in `.env`: a key variable written in `.env.providers` is ignored, because the compose file sets each of them from `.env`. Run `docker compose up -d` again. The provider appears on the Providers page, where **Run health checks** sends a constant test request. Which hosts are permitted without being listed is in the [provider guide](providers.md#configuring-any-provider). `GITHUB_TOKEN` in `.env` lets the server read private repositories and post findings.

### Local model (profile `local-llm`)

```console
$ echo 'CODEKAVACH_OLLAMA_MODEL=qwen2.5-coder:7b' >> .env
$ docker compose --profile local-llm up -d
$ docker compose exec ollama ollama pull qwen2.5-coder:7b
```

The provider is called `ollama`. Its container has no published port; CodeKavach reaches it at `http://ollama:11434` on the compose network, under the [plain HTTP rule](providers.md#a-model-server-on-your-own-network). It sets `OLLAMA_NO_CLOUD=1` because model tags ending in `-cloud` or `:cloud` run on the vendor's servers while the client still talks to the local daemon; Ollama reads that variable from version 0.17 on. On a CPU a 7B model may need minutes for one answer: raise `CODEKAVACH_LLM__TIMEOUT_SECONDS` in `.env.providers`, or choose a smaller model.

### No network at all (profile `airgapped`)

```console
$ docker compose --profile airgapped up -d      # dashboard on http://127.0.0.1:8081
$ docker compose exec codekavach-airgapped codekavach selftest --out /data/selftest-out
```

| Service | Networks | What it does |
|---------|----------|--------------|
| `codekavach-airgapped` | `airgap` | The same image as `codekavach`, with `CODEKAVACH_PROFILE=airgapped`, no provider key and its own data volume |
| `ollama-airgapped` | `airgap` | A model server that answers to the name `ollama` and reads the models pulled with the `local-llm` profile |
| `airgapped-proxy` | `airgap`, default | Forwards port 8081 (`CODEKAVACH_AIRGAPPED_PORT`) to the dashboard, and nothing else |

`airgap` is an internal network: it has no default route, so nothing on it can open a connection to the outside, and Docker cannot publish a port on it. The proxy is the one container on both networks. It listens and forwards to one fixed address; it does not route.

**Reviewing with the local model.** The `airgapped` profile uses privacy level L0, at which no payload is built, so no model is asked, not even the local one. To let the model on the closed network review findings, pull it with the `local-llm` profile first, then set `CODEKAVACH_OLLAMA_MODEL` and `CODEKAVACH_AIRGAPPED_LEVEL=L3` in `.env`. Payloads are then redacted and pseudonymised as for a hosted provider, and stay on that network.

For a machine that is never connected, use the bundle ([`install.md`](install.md#air-gapped-bundle)). It carries the server image; bring the `ollama/ollama` and `caddy` images, and the `ollama-models` volume, over with `docker save` in the same way if you want the profile above.

### One-off scans (profile `scan`)

```console
$ make images                                       # builds codekavach-full:local
$ SCAN_SOURCE=/path/to/code docker compose --profile scan run --rm scan scan /src
```

The full CLI image with every bundled engine, no network interface (`network_mode: none`) and the source mounted read-only. Without `SCAN_SOURCE` it scans the KavachBank sample.

`deploy/docker/compose-smoke.sh` starts the default, `local-llm` and `airgapped` services under another project name, checks both dashboards and the model server, and checks that the airgapped server cannot connect out. CI runs it on every change.

### Behind a reverse proxy

The server speaks plain HTTP. For anybody but yourself put a proxy with TLS in front of it and tell the server two things:

| Variable | Meaning |
|---|---|
| `CODEKAVACH_PUBLIC_URL` | The address people open, for example `https://kavach.example.edu`. |
| `CODEKAVACH_SERVER_TRUSTED_PROXIES` | The address or network the proxy connects from, for example `172.18.0.0/16`; several are separated by commas. |

Only a request from one of these addresses may say in `X-Forwarded-For` and `X-Forwarded-Proto` whom it stands for. Without the second variable the server takes the proxy for the client: everybody then shares one allowance of wrong passwords, and the audit log names the proxy. List the proxy only, never a network that clients are in: whoever is trusted can claim any address. The proxy must set the two headers itself instead of passing on what a client sent.

### Keep the keys away from the data

Two keys open what the server stores: the vault passphrase opens the pseudonym vaults of the scans, and the server key opens the provider keys saved on the dashboard. A server that is told nothing makes both and writes them into its data directory, `vault.passphrase` and `server.key`. That is enough to try the product. It also means that whoever copies the directory has the keys; the server says so at every start and under Admin, System.

| Variable | Meaning |
|---|---|
| `CODEKAVACH_SERVER_VAULT_PASSPHRASE_FILE`, `CODEKAVACH_SERVER_KEY_FILE` | A file outside the data directory that holds the key, for example a mounted secret under `/run/secrets`. |
| `CODEKAVACH_SERVER_VAULT_PASSPHRASE`, `CODEKAVACH_SERVER_KEY` | The key itself, when your secret store can only set variables. Compose takes the first from `CODEKAVACH_VAULT_PASSPHRASE` in `.env`. The server key is 64 hexadecimal characters. |
| `CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS` | `1` makes the server refuse to start while either key lies in the data directory. Set it wherever client code is reviewed. |

On a server that already runs, move the two files and name their new place; do not make new keys, or the vaults and saved provider keys of before no longer open.

### Backup and upgrade

```console
$ docker run --rm -v codekavach_codekavach-data:/data:ro -v "$PWD":/backup busybox tar czf /backup/codekavach-data.tgz --exclude=./vault.passphrase --exclude='./*.key' --exclude=./initial-admin-password -C /data .
$ docker run --rm -v codekavach_codekavach-data:/data:ro -v "$PWD":/backup busybox sh -c 'umask 077; cd /data && tar czf /backup/codekavach-keys.tgz $(ls | grep -E "^vault[.]passphrase$|[.]key$")'
$ git pull && docker compose up -d --build     # the volume is kept
```

[Upgrading](../UPGRADING.md) says what happens to the data and how to go back. The first archive holds vaults, ledgers and reports, which contain client code: store it with the classification of that code. The second holds the keys; store it in another place, such as your password safe, because the two together open everything. Without the keys a restored server cannot open its old vaults and saved provider keys. The second archive also holds the key that signs reports (`report-signing.key`); if that file is lost, the server makes another key and recipients need the new public key.

## Google sign-in

Optional and off by default. With no `CODEKAVACH_GOOGLE_*` variable set the login page shows no Google button, the two Google routes answer 404 and the server contacts no Google host.

| Variable | Meaning |
|---|---|
| `CODEKAVACH_GOOGLE_CLIENT_ID` | OAuth 2.0 client ID (type "Web application") from the Google Cloud console. Not a secret. |
| `CODEKAVACH_GOOGLE_CLIENT_SECRET` | The client secret. A secret value: keep it in `.env` or a secret store, never in git. `CODEKAVACH_GOOGLE_CLIENT_SECRET_FILE` may name a file that holds it instead. |
| `CODEKAVACH_GOOGLE_ALLOWED_DOMAINS` | Comma list of e-mail domains that may sign in, for example `example.org`. The domain must be managed in Google Workspace or Cloud Identity: a personal Google account that somebody opened under a company address is refused, because it outlives their employment. For a domain that is not managed there, list the addresses instead. |
| `CODEKAVACH_GOOGLE_ALLOWED_EMAILS` | Comma list of single addresses that may sign in. One of the two lists is required. An entry `*` in either admits any Google account with a verified e-mail address: every such person becomes a user of the server and reads what the default role reads. |
| `CODEKAVACH_GOOGLE_DEFAULT_ROLE` | Role of an account created by a first sign-in: `viewer` (default), `developer`, `auditor` or `admin`. |
| `CODEKAVACH_PUBLIC_URL` | The URL people open the dashboard at, for example `https://kavach.example.edu`. Set it behind a reverse proxy or TLS terminator; without it the server uses the scheme and host of the request. |

Sign-in is on only when the client ID and the client secret are set and somebody is allowed. With credentials but both lists empty it stays off, and the start-up banner says why. In the Google Cloud console (APIs & Services, Credentials, the OAuth client) register:

- **Authorised redirect URI**: `<base>/api/v1/auth/google/callback`, where `<base>` is `CODEKAVACH_PUBLIC_URL` or the address in the browser. For compose on this machine that is `http://localhost:8080/api/v1/auth/google/callback`. It must match exactly, including scheme and port; `localhost` and `127.0.0.1` are different origins to Google.
- **Authorised JavaScript origin**: `<base>` (for example `http://localhost:8080`). The sign-in of the server does not need it.

Role mapping: a person's first sign-in creates a local account whose user name is their e-mail address, with the default role and no local password. An administrator changes the role under Admin, Users and roles; later sign-ins keep it. A local account whose user name is already that e-mail address is reused with its role. Disabling the account blocks Google sign-in too. Every sign-in, refusal and created account is in the audit log.

The flow is OpenID Connect authorisation code with PKCE, `state` and `nonce`; the browser receives the same session cookie as at a password login. The server calls `oauth2.googleapis.com` once per sign-in and the browser visits `accounts.google.com`. That is identity traffic: it carries a person's name and e-mail address, never source code, does not go through the egress transport and is not written to the egress ledger, which records only what is sent to an LLM provider. The `airgapped` profile cannot reach Google, so leave the variables empty there.

## OpenID Connect sign-in

Optional and off by default. It works with any standard issuer (Microsoft Entra ID, Okta, Keycloak and others) through the authorisation-code flow with PKCE, and checks the ID token's signature against the issuer's published keys.

| Variable | Meaning |
|---|---|
| `CODEKAVACH_OIDC_ISSUER` | The issuer's `https://` URL, exactly as its discovery document states it. |
| `CODEKAVACH_OIDC_CLIENT_ID` | The client ID registered with the issuer. Not a secret. |
| `CODEKAVACH_OIDC_CLIENT_SECRET` | The client secret. A secret value; `CODEKAVACH_OIDC_CLIENT_SECRET_FILE` may name a file that holds it instead. |
| `CODEKAVACH_OIDC_ALLOWED_DOMAINS` | Comma list of e-mail domains that may sign in. Required. `*` admits everyone the issuer vouches for: right for an issuer that serves your organisation alone, wrong for one that serves the public. |
| `CODEKAVACH_OIDC_DEFAULT_ROLE` | Role of an account created by a first sign-in: `viewer` (default), `developer`, `auditor` or `admin`. |
| `CODEKAVACH_OIDC_NAME` | The name on the sign-in button. |
| `CODEKAVACH_PUBLIC_URL` | As for Google sign-in. |

While the issuer, the client ID, the client secret or the list of domains is missing, sign-in stays off; when only the list is missing, the start-up banner says so. Register `<base>/api/v1/auth/oidc/callback` as the redirect URI with the issuer. An identity is linked to a local account by issuer and subject, and an administrator changes its role as for any other account. The server contacts the issuer for its discovery document, its keys and the code exchange: identity traffic that carries no source code and is not in the egress ledger.

Both compose files read these variables from `.env`. With Helm, put the plain values under `env`, the client secrets in the Secret named by `secrets.existingSecret`, and the issuer's addresses under `networkPolicy.providerEgress`, or the network policy blocks the exchange.

## Run on Kubernetes (Helm)

The chart [`deploy/helm/codekavach`](../../deploy/helm/codekavach) was linted and rendered with Helm 3.17.

```console
$ kubectl create namespace codekavach
$ kubectl -n codekavach create secret generic codekavach-secrets \
    --from-literal=CODEKAVACH_ADMIN_PASSWORD='choose-one' \
    --from-literal=CODEKAVACH_SERVER_VAULT_PASSPHRASE="$(openssl rand -hex 32)" \
    --from-literal=CODEKAVACH_SERVER_KEY="$(openssl rand -hex 32)" \
    --from-literal=CODEKAVACH_AGENTROUTER_API_KEY='...'
$ helm install codekavach deploy/helm/codekavach -n codekavach \
    --set image.repository=registry.example/codekavach --set image.tag=0.1.0
$ kubectl -n codekavach port-forward svc/codekavach 8080:8080
```

`CODEKAVACH_ADMIN_PASSWORD` is optional: without it the server generates the first password, as described under [First sign-in](#first-sign-in).

What the chart sets up:

- One replica with the `Recreate` strategy (the server keeps SQLite state on a ReadWriteOnce volume), readiness and liveness probes on `/api/v1/health`.
- Pod security: non-root user 10001, read-only root filesystem, all capabilities dropped, `RuntimeDefault` seccomp, no service-account token.
- A PVC for `/data` with `helm.sh/resource-policy: keep`, so uninstalling does not delete vaults and ledgers.
- A NetworkPolicy that denies all egress except DNS and the CIDRs listed per provider host in `networkPolicy.providerEgress`. NetworkPolicy matches addresses, not host names: list the CIDRs that serve `agentrouter.org`, or translate the entries into FQDN rules if your CNI supports them (for example Cilium). With no CIDRs, remote providers cannot be reached, which is the air-gapped behaviour.
- An optional Ingress (`ingress.enabled=true`).
- An optional model server in the namespace (`localModel.enabled=true`, `localModel.model=<name>`): the pod gets the provider `ollama`, its host on the egress allow-list and a network rule for it. It is a `private` provider unless you set `localModel.trustTier=local`.

Secrets are read only from the Secret named in `secrets.existingSecret`; the chart has no field that takes a secret value (checked by `tests/unit/repo/test_deploy_files.py`).

## Engines in a container

Opengrep and Bandit run as subprocesses inside the CodeKavach container, under the engine sandbox of the analyse-engines stage. No Docker socket is mounted and no Docker-in-Docker is needed. Mounting a Docker socket into the container would give it control of the host and is not supported.
