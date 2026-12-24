# CodeKavach task runner. CI calls the same targets, so local results match CI results.
#
# Why a Makefile and not a justfile: make is already present on macOS (GNU make 3.81) and on
# every Linux CI runner, whereas just would be one more tool to install before the first command
# works. Windows contributors use the devcontainer (E01-29) or WSL2. This is a developer-
# convenience choice, not an architectural one, so it has no ADR; do not re-open it without one.
#
# Rules: stay compatible with GNU make 3.81 (no .ONESHELL, no grouped targets, no $(file ...));
# every recipe goes through uv run; logic belongs in tools/dev/ where it can be tested; check never
# rewrites files; clean deletes only named build and cache artefacts and never touches .venv/,
# .codekavach/, vaults or ledgers. Later issues add: changelog-draft (E01-22),
# docs-check (E01-23), licences (E01-30), telemetry-check (E01-31), prepush (E01-34).

.DEFAULT_GOAL := help
PYTEST_ARGS ?=

.PHONY: help setup fmt fmt-check lint type contracts test test-unit test-integration test-e2e \
	test-privacy test-security test-fuzz fuzz hostile privacy privacy-nightly privacy-record release-tag cov cov-privacy perf vscode-check check lock-check build adr clean hooks hooks-update schemas schemas-check licences telemetry-check \
	security security-offline security-snapshot security-tools notices \
	release-environment release-prepare release-check release-dashboard release-artefacts release-dry-run \
	changelog-draft changelog-check docs-check docs docs-serve claims prepush

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "} {printf "  %-18s %s\n", $$1, $$2}'

setup: ## Create the development environment and install git hooks
	uv sync --all-extras
	uv run pre-commit install

fmt: ## Format code and apply safe lint fixes
	uv run ruff format .
	uv run ruff check --fix .

fmt-check: ## Check formatting without changing files
	uv run ruff format --check .

lint: ## Run the linter
	uv run ruff check .

type: ## Run mypy in strict mode
	uv run mypy

contracts: ## Check the import contracts
	uv run lint-imports

test: ## Run the test suite (narrow it with PYTEST_ARGS="...")
	uv run pytest $(PYTEST_ARGS)

test-unit: ## Run the unit tier
	uv run pytest -m unit $(PYTEST_ARGS)

test-integration: ## Run the integration tier
	uv run pytest -m integration $(PYTEST_ARGS)

test-e2e: ## Run the end-to-end tier
	uv run pytest -m e2e $(PYTEST_ARGS)

test-privacy: ## Run the privacy invariant tier
	uv run pytest -m privacy $(PYTEST_ARGS)

test-security: ## Run the security conformance tier
	uv run pytest -m security $(PYTEST_ARGS)

test-fuzz: ## Run the fuzz tier: a short run of every target and the crash corpus replay
	uv run pytest -m fuzz $(PYTEST_ARGS)

fuzz: ## Fuzz every target for FUZZ_SECONDS each (default 60); Atheris when installed
	uv run python -m tests.fuzz.runner --seconds $(or $(FUZZ_SECONDS),60)

hostile: ## Run the hostile-repository and hostile-input suites
	uv run pytest tests/integration/test_hostile_repository.py tests/security/test_hostile_inputs.py tests/security/test_regex_budget.py tests/security/test_engine_sandbox.py tests/unit/support/test_hostile_builders.py -m "security or integration or unit" $(PYTEST_ARGS)

privacy: ## Run the privacy invariant tier with the ci hypothesis profile (the pre-push gate)
	HYPOTHESIS_PROFILE=ci uv run pytest -m privacy $(PYTEST_ARGS)

privacy-nightly: ## Run the privacy invariant tier with the deep nightly hypothesis profile
	HYPOTHESIS_PROFILE=nightly uv run pytest -m privacy $(PYTEST_ARGS)

privacy-record: ## Run the privacy tier and record the result for a release (RUN_URL=where it ran)
	HYPOTHESIS_PROFILE=ci uv run pytest -m privacy --junitxml=build/privacy-suite.xml $(PYTEST_ARGS)
	uv run python tools/dev/release_gate.py record --junit build/privacy-suite.xml --run-url "$(RUN_URL)"

release-tag: ## Tag TAG=vX.Y.Z, refused unless the privacy suite record is green at HEAD
	uv run python tools/dev/release_gate.py tag "$(TAG)"

# Coverage tracing slows the code the performance budgets time (E01-34: two budgets failed under
# make cov on a clean Linux machine), so cov uses the factor CI uses unless one is already set.
cov: ## Run the tests with branch coverage (terminal, XML and HTML reports)
	CODEKAVACH_PERF_FACTOR=$${CODEKAVACH_PERF_FACTOR:-3.0} uv run pytest --cov --cov-report=term-missing --cov-report=xml --cov-report=html $(PYTEST_ARGS)

cov-privacy: ## Check the 95 per cent floor of codekavach.privacy in the coverage.xml of make cov
	uv run python tools/dev/check_package_coverage.py --xml coverage.xml --package codekavach/privacy --floor 95

# The budgets are timed without coverage: tracing made CPU-bound code 6 to 7 times slower on the
# Linux runners (detect 31 ms to 215 ms, classification 15 ms to 84 ms, 2026-11-05 and 2026-11-07),
# well past the factor of 3. CI runs this after the coverage step, which deselects perf.
perf: ## Run the performance budget tests without coverage (factor 3.0 unless one is set)
	CODEKAVACH_PERF_FACTOR=$${CODEKAVACH_PERF_FACTOR:-3.0} uv run pytest -m "perf and not network" $(PYTEST_ARGS)

vscode-check: ## Install, type-check, build and test the VS Code extension (needs Node 22)
	cd extensions/vscode && npm ci --no-audit --no-fund && npm run typecheck && npm run build && npm test

check: fmt-check lint type contracts test ## Run every gate CI runs, stopping at the first failure

hooks: ## Run every pre-commit hook on all files
	uv run pre-commit run --all-files --show-diff-on-failure

hooks-update: ## Update pre-commit hook revisions to their latest tags
	uv run pre-commit autoupdate

schemas: ## Re-export the JSON Schemas of the core models into docs/schemas
	uv run python -m codekavach.core.models.export

schemas-check: ## Check docs/schemas for drift and the models for missing migration steps
	uv run python -m codekavach.core.models.export --check --check-migrations

telemetry-check: ## Check uv.lock for telemetry packages against the deny list in pyproject.toml
	uv run python tools/dev/check_no_telemetry.py

licences: ## Check dependency licences against the policy in pyproject.toml, and NOTICE.md
	uv run python tools/dev/check_licences.py
	uv run python -m tools.release.notices --check

notices: ## Write NOTICE.md again (after npm ci in ui/); read the diff
	uv run python -m tools.release.notices

# OSV-Scanner is a single executable for linux x86_64; elsewhere install it and set OSV_SCANNER.
OSV_SCANNER ?= build/tools/osv-scanner
OSV_SNAPSHOT ?= build/osv

security: ## Audit our own supply chain: pins, licences, advisories (online) and the workflow files
	uv run python tools/dev/check_pins.py --write-export build/requirements.txt
	$(MAKE) licences
	uv run python tools/dev/audit_dependencies.py --export build/requirements.txt \
		--osv-scanner "$(OSV_SCANNER)" $(AUDIT_ARGS)
	uv run --group audit zizmor --offline .github action action/examples/*.yml

security-offline: ## The same audit against the local copy of the advisories; no connection
	$(MAKE) security AUDIT_ARGS="--snapshot $(OSV_SNAPSHOT)"

security-snapshot: ## Renew the local copy of the advisories (about 265 MB) and audit against it
	uv run python tools/dev/check_pins.py --write-export build/requirements.txt
	uv run python tools/dev/audit_dependencies.py --export build/requirements.txt \
		--osv-scanner "$(OSV_SCANNER)" --snapshot $(OSV_SNAPSHOT) --fetch

security-tools: ## Download OSV-Scanner into build/tools and check it against its pinned digest
	mkdir -p build/tools
	url="$$(uv run python tools/install_pinned.py --pin tools/dev/osv-scanner.toml --url)" && \
		curl --fail --silent --show-error --location --output build/tools/download "$$url"
	uv run python tools/install_pinned.py --pin tools/dev/osv-scanner.toml build/tools/download build/tools

lock-check: ## Check that uv.lock matches pyproject.toml
	uv lock --check

docs-check: ## Check Markdown links, anchors and style offline, the ADR index and the site navigation
	uv run python tools/dev/check_docs.py
	uv run python tools/dev/new_adr.py --check
	uv run python tools/docs/check_nav.py

docs: ## Build the documentation site into site/ (strict: any warning fails), then scan it for external requests
	NO_MKDOCS_2_WARNING=1 uv run --group docs mkdocs build --strict --site-dir site
	uv run python tools/docs/assets.py site

docs-serve: ## Preview the documentation site on http://127.0.0.1:8000
	NO_MKDOCS_2_WARNING=1 uv run --group docs mkdocs serve --dev-addr 127.0.0.1:8000

claims: ## List lines with claim words for review: make claims files="README.md docs/PLAN.md"
	@if [ -z "$(files)" ]; then echo "usage: make claims files=\"README.md docs/PLAN.md\"" >&2; exit 2; fi
	uv run python tools/dev/check_docs.py --claims $(files)

changelog-draft: ## Print the upcoming changelog section; changes no file
	uv run towncrier build --draft --version Unreleased

changelog-check: ## Check the names of the changelog fragments
	uv run python tools/dev/check_changelog_fragments.py

# The six parts run one after another in the documented order, even under make -j: the hooks can
# rewrite files that check reads, and a failure should name the first broken gate.
.NOTPARALLEL: prepush
prepush: check hooks docs-check changelog-check licences telemetry-check ## Run check, hooks, docs-check, changelog-check, licences and telemetry-check in that order

release-prepare: ## Set VERSION=X.Y.Z in every file and write the changelog; read the diff and commit it
	uv run python -m tools.release.prepare "$(VERSION)" $(PREPARE_ARGS)
	uv lock --check
	$(MAKE) helm-goldens

# The licences and the bill of materials are read from the installed packages of every extra.
release-environment: ## Install the locked packages of every extra
	uv sync --quiet --locked --all-extras

release-check: release-environment lock-check schemas-check docs-check licences ## Say what TAG=vX.Y.Z still needs; tags nothing
	uv run python tools/dev/release_gate.py check "$(TAG)"

RELEASE_DIR ?= build/release
release-dashboard: ## Build the dashboard that the wheel carries
	npm --prefix ui ci --no-audit --no-fund
	npm --prefix ui run build

release-artefacts: release-environment release-dashboard ## Build the files of a release into RELEASE_DIR and check them
	uv run python -m tools.release.notices --check
	uv run python -m tools.release.build build "$(RELEASE_DIR)" $(RELEASE_ARGS)
	cp NOTICE.md "$(RELEASE_DIR)/NOTICE.md"
	uv run python -m tools.release.sbom "$(RELEASE_DIR)"
	uv run python -m tools.release.sbom "$(RELEASE_DIR)" --spec spdx
	uv run python -m tools.release.build manifest "$(RELEASE_DIR)"
	uv run python -m tools.release.verify "$(RELEASE_DIR)"

release-dry-run: release-artefacts ## Do what a release does without publishing: build, check, install, scan
	uv run python -m tools.release.tryout "$(RELEASE_DIR)"

build: ## Build the wheel and the sdist
	uv build

adr: ## Create the next ADR: make adr title="Title of decision"
	@if [ -z "$(title)" ]; then echo "usage: make adr title=\"Title of decision\"" >&2; exit 2; fi
	uv run python tools/dev/new_adr.py "$(title)"

clean: ## Remove build artefacts and tool caches
	rm -rf dist build htmlcov coverage.xml .coverage .coverage.* .pytest_cache .mypy_cache .ruff_cache .hypothesis .import_linter_cache

# --- E39-02: container image, compose stack, Helm chart and air-gapped bundle ----------------
# These recipes drive docker and helm, which are not Python tools, so they do not go through uv.
.PHONY: images image-server up down logs bundle bundle-verify helm-lint helm-goldens
IMAGE ?= codekavach:local
# Host network for the build steps: the default bridge stalls npm on WSL 2 and some VPNs.
DOCKER_BUILD_FLAGS ?= --network host

images: ## Build the cli, full and server images for this machine: make images [IMAGES="cli server"]
	DOCKER_BUILD_FLAGS="$(DOCKER_BUILD_FLAGS)" deploy/docker/build.sh $(IMAGES)

image-server: ## Build only the server image as $(IMAGE) (dashboard, API, CLI), as before
	docker build $(DOCKER_BUILD_FLAGS) -f deploy/docker/Dockerfile.server -t $(IMAGE) \
		--build-arg REVISION=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown) .

up: ## Start the local stack with docker compose and print the dashboard URL
	docker compose up -d --build codekavach
	@echo "dashboard: http://127.0.0.1:$${CODEKAVACH_PORT:-8080}  (user admin)"

down: ## Stop the local stack; the data volume is kept
	docker compose down

logs: ## Follow the server log of the local stack
	docker compose logs -f codekavach

bundle: ## Build the air-gapped bundle in deploy/bundle/out (server image, wheels for 3.12 and 3.13)
	deploy/bundle/build-bundle.sh --image $(IMAGE)

bundle-verify: ## Verify an unpacked bundle: make bundle-verify BUNDLE=deploy/bundle/out/codekavach-airgapped-<v>
	uv run python tools/bundle/verify_bundle.py $(BUNDLE)

helm-goldens: ## Record the Helm golden renderings in tests/golden/helm (read the diff)
	CODEKAVACH_UPDATE_SNAPSHOTS=1 uv run pytest -q tests/unit/repo/test_helm_golden.py

helm-lint: ## Lint and render the Helm chart
	helm lint deploy/helm/codekavach
	helm template codekavach deploy/helm/codekavach > /dev/null
