# Checkpoints and resuming a scan

A scan can be interrupted by Ctrl-C, a closed laptop, a CI time limit or a crash. `run_scan` keeps a checkpoint so that the scan can continue under the same scan id.

## The checkpoint

`<state_dir>/scans/<scan_id>/checkpoint.json` (mode `0o600`) is written before the first stage, after every stage that finishes, fails or is skipped, and when the scan ends. A killed process therefore leaves a checkpoint with status `running`.

| Field | Content |
|---|---|
| `v` | Format version, `1` |
| `scan_id` | The scan |
| `status` | `running`, `cancelled`, `failed`, `completed` or `completed_with_errors` |
| `codekavach_version` | Version that ran the scan |
| `settings_fingerprint` | Fingerprint of the result-affecting settings |
| `salt_fingerprint` | One-way fingerprint of the scan salt |
| `target_digest` | `sha256` of the target string |
| `order` | Stage names in plan order |
| `completed` | Recorded stage runs: `stage`, `outcome`, `stage_key`; cancelled stages are left out |
| `updated_at` | Time of the last write |

The checkpoint holds no salt, no target path, no client code and no vault material. The target is stored as a digest because a path can contain a user or client name.

## Resuming

`run_scan(..., resume="latest")` continues the newest scan whose checkpoint is `running`, `cancelled` or `failed`; `resume="<scan id>"` names one. The checks run in this order and the first failure raises `ResumeMismatchError` with the field name, before any stage runs:

1. `checkpoint`: a checkpoint exists
2. `status`: the scan is not `completed`
3. `codekavach_version`
4. `settings_fingerprint`
5. `salt_fingerprint`
6. `target_digest`

A resume under another salt or other settings is refused, because half of the payloads would carry different pseudonyms than the other half (I5). The messages name the field and do not print fingerprints.

A resumed scan keeps its scan id, its database row and the start time of its first attempt. It runs the plan again with the stage cache on:

- Outputs of stages that the checkpoint does not list as `succeeded` or `cached` are discarded first. A stage interrupted by a hard kill may have written part of its outputs; a resumed run does not consume them (I4).
- INGEST runs again, because the working tree may have changed. Changed digests make downstream stages recompute.
- Cacheable stages that completed before the interruption are cache hits.
- PRIVACY, LLM and RESTORE stages always run again. With the same salt and settings their payloads are byte-identical to the first attempt.

## Interrupting a scan

With `run_scan(..., handle_sigint=True)` the first SIGINT (Ctrl-C) or SIGTERM cancels the scan cooperatively: no new stage starts, the running stage stops at its next cancellation check and its outputs are discarded, and the manifest and the checkpoint are written with status `cancelled`. A second signal exits the process at once with status 130. The checkpoint then stays at `running`, which is resumable; a temporary file may remain inside the state directory. The previous signal handlers are restored when `run_scan` returns.

How fast the first signal takes effect depends on the running stage: a stage that checks for cancellation stops within one unit of work, and one that does not is abandoned when its timeout expires. SIGTERM is skipped on platforms where it cannot be registered.

## From the command line

`codekavach scan` lets the pipeline handle the signals. After the first Ctrl-C (or SIGTERM) it prints where the scan stopped and how to continue, and exits 130:

```text
scan scan_01J9Z3K7Q2 cancelled after stage 'parse'
resume with: codekavach scan . --resume scan_01J9Z3K7Q2
```

With `--json` the envelope has `exit_code: 130`, one error with code `cancelled` and `data: {"scan_id": "...", "resumable": true}`.

| Option | Effect |
|---|---|
| `--resume SCAN_ID` | Continue that scan. `--resume` without a value (written last, or before another option) means the newest interrupted scan |
| `--no-cache` | Run every stage again; cannot be combined with `--resume` (`resume_no_cache_conflict`) |
| `--refresh-stage NAME` (repeatable) | Run that stage or group again even if its result is cached |

A refused resume exits 2 with one of these codes:

| Code | Reason |
|---|---|
| `resume_not_found` | No such scan, or no interrupted scan |
| `resume_not_cancelled` | The scan already finished |
| `resume_config_changed` | The result-affecting configuration or the CodeKavach version changed |
| `resume_salt_changed` | The scan salt is not the one the scan started with |
| `resume_target_mismatch` | The scan was started for another target |

| `resume_salt_unavailable` | The vault does not open, so the salt of the scan cannot be found |

## Where the salt comes from

A resumed scan needs the salt of its first attempt, or the same name would get two pseudonyms in one scan. The vault holds one sealed salt per project, and the salt of a scan is derived from it and the scan id (HMAC-SHA256), so nothing is stored per scan. It follows that

- `codekavach vault rotate` does not end resumability: the project salt moves with the vault;
- `codekavach vault destroy` does. The scan is refused with `resume_salt_unavailable`, and once another scan has made a new vault, with `resume_salt_changed`;
- when the vault does not open while a new scan starts, the scan gets a random salt, sends nothing to a model and cannot be resumed. Its cancellation message says so, and the JSON has `"resumable": false`;
- a scan without a model (`llm.enabled = false`) has no pseudonyms, opens no vault and is resumed without one;
- whoever can open the vault can compute the salt of any scan of the project, also of one whose mappings `privacy.vault.retention_days` has deleted. The salt alone names nothing: it lets its holder test whether a guessed name gives a pseudonym that was sent.

## Known limit

A resumed scan prepares the same payloads as its first attempt. The answers the first attempt accepted come from the response cache (`llm.cache`), so only what was not answered is sent; with the cache off, the provider is called and billed again for the same payloads.
