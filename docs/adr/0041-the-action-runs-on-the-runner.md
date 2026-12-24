# ADR-0041: The GitHub Action runs on the runner and not in a container

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | CodeKavach maintainers |
| Issue | #276 |
| Affects | `action/`, `docs/ARCHITECTURE.md` section 9 |

## Context and problem statement

The architecture said that the GitHub Action wraps the command line in a container. The action that was built is a composite action: it sets up Python on the runner, installs CodeKavach from the pinned commit with `pip` and calls it. One of the two has to give way.

## Decision drivers

- A client pins the action to a commit. That pin should fix what runs.
- The action must work without a registry account and on self-hosted runners.
- What the scan reads and writes are files of the checkout, and a later step uses them.
- The job holds the client's token and provider key.

## Considered options

1. A container action with a published image. The image fixes every dependency, and the scan is apart from the runner. It runs on Linux runners with Docker only, the client has to trust and mirror a registry beside the repository, and the pin of the commit does not fix the image unless each release writes the digest into the action. The container gets the same token, key and checkout, so it protects nothing that matters here.
2. A container action that builds the Dockerfile on each run. No registry, and some minutes for each job; the same limits as option 1 otherwise.
3. A composite action. Chosen.

## Decision outcome

The action stays a composite action, and the architecture says so. The commit in the client's workflow names the action, `run.sh` and the source of CodeKavach together.

A client who wants the container uses it without the action: the images of `deploy/docker` run `codekavach scan` in a job with `container:` or with `docker run`, with the same options.

### Consequences (positive, negative, neutral)

- Positive: runs on every runner that has Python or can install it; nothing to pull but Python packages; paths in the outputs are paths of the runner.
- Negative: the installation takes part of each job, and the versions of the dependencies are the newest that `pyproject.toml` allows, not those of `uv.lock`. A client who needs them fixed uses the image.
- Negative: the scan shares the runner with the other steps. External engines run on the runner too when `engines` names them.
- Neutral: Python runs isolated (`-I`) in every command of the action, because the working directory is the checkout under review.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/integrations/test_action_entrypoint.py` runs `run.sh` with the real command line and compares the inputs and outputs of `action.yml` with the script and the README. `tests/unit/repo/test_published_action_pin.py` compares the action at the published pin with the current one.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. Both forms run the same command line, and the sanitised payload is the only thing that leaves for a model.

## Links

- [`action/README.md`](../../action/README.md)
- [ADR-0033](0033-release-contents-versions-and-distribution.md): what a release contains
