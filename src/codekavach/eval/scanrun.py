"""Run one scan of a dataset at one privacy level and collect what the evaluations need (#278).

The scan is the real pipeline (``run_scan``), on a copy of the dataset without its answer key
(``Dataset.truth_files``) and without the names and comments that give the answers away
(``Dataset.tell_tales``), in a throw-away state directory with a random vault passphrase. The
payload texts are read back from the egress ledger, the only place that holds them (I3).

**The controls of an ordinary scan apply** (#279). Settings come from the user configuration, the
environment (organisation policy included) and the command line, as for ``codekavach scan``; the
harness sets only what defines an arm (level, provider, LLM on or off) and what keeps the run
self-contained (state directory, report directory, vault passphrase). ``authorise`` runs before the
first scan: it loads the settings of every arm, so a policy floor stops the run before anything is
sent, and a remote provider is used only when remote providers are allowed and
``RunControls.approve`` has returned a consent decision.

**The privacy layer is not given the answer key.** ``dictionary`` says what it is told of the
business terms planted in the dataset. ``none``, the default, is the blind arm: nothing. The
harness lists no term, and a configuration, file or variable that lists a planted one is refused.
Terms that are not planted stay in effect: the arm never sends more than the configuration allows.
``supplied`` is the arm of a client who listed the terms. It is measured on request, under its own
label.
"""

import os
import secrets
import shutil
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal, get_args

from codekavach.config import ConfigError, LoadedConfig, Settings, load_settings
from codekavach.config.merge import deep_merge
from codekavach.config.models.llm import ProviderSettings, builtin_hint
from codekavach.core.models import PrivacyLevel
from codekavach.core.models.disclosure import PayloadStub
from codekavach.core.models.finding import Finding
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.eval.attack_model import LiveScan
from codekavach.eval.controls import EgressRequest, RunControls
from codekavach.eval.corpus import PayloadCorpus, PayloadView, ScanFacts
from codekavach.eval.datasets.layouts import Dataset
from codekavach.eval.decontaminate import Decontaminator
from codekavach.eval.errors import EvaluationError, PrivacyRefusal
from codekavach.eval.exposure import Disclosed
from codekavach.privacy.detect.terms import fold

EVAL_SALT_HEX: Final = "5e" * 32  # pragma: allowlist secret
PASSPHRASE_VARIABLE: Final = "CODEKAVACH_EVAL_PASSPHRASE"  # noqa: S105 - a variable name
DEFAULT_LEVELS: Final = ("L1", "L2", "L3", "L4")
Dictionary = Literal["none", "supplied"]
"""What the privacy layer is told of the planted business terms: nothing, or all of them."""
DICTIONARIES: Final[tuple[Dictionary, ...]] = get_args(Dictionary)
TERMS_VARIABLE: Final = "CODEKAVACH_PRIVACY__DOMAIN_TERMS_FILE"


# Left out of the copy: what an earlier scan of the dataset directory itself wrote there.
TOOL_DIRECTORIES: Final = frozenset({".git", ".codekavach", "codekavach-report"})
# Without these stages an arm with a model review measures the engines and nothing else.
REVIEW_STAGES: Final = frozenset(
    {StageCategory.PRIVACY.value, StageCategory.LLM.value, StageCategory.RESTORE.value}
)
# The value of each setting a variant may change that can show a reader more of the code. The sink
# window is one of them: it is the narrowest cut, but on KavachBank it covered more lines.
SHOWS_MORE: Final[Mapping[str, Any]] = {
    "privacy.literals.numeric_mode": "keep",
    "privacy.literals.enum_mode": "keep",
    "privacy.literals.security_vocabulary_keeplist": True,
    "privacy.pseudonym.role_hints": True,
    "privacy.redact.label_detail": "exact",
    "privacy.pseudonym.link_mode": "per_scan",
    "privacy.slice.default_strategy": "sink_window",
    "privacy.perturb.normalise_layout": False,
    "privacy.perturb.reorder_independent_statements": False,
    "privacy.perturb.elide_dead_context": False,
    "privacy.perturb.inline_neutral_helpers": False,
    "privacy.perturb.outline_neutral_blocks": False,
}
NOT_PERMITTED: Final = "the configuration or an organisation policy does not permit this setting"
SHOWS_REAL_CODE: Final = (
    "it would send more of code that is not synthetic to a remote provider than the configuration "
    "allows"
)


class ScanFailedError(EvaluationError):
    """A scan failed, or a stage without which its arm would measure something else."""

    def __init__(self, stages: Iterable[str]) -> None:
        super().__init__(
            f"the scan failed in stage {', '.join(stages) or 'unknown'}, so this arm has no result",
            code="scan_failed",
            hint="run codekavach scan on the dataset with the same options to see why",
        )


@dataclass
class ScanArtifacts:
    """Findings, payloads and local ground truth of one scan."""

    level: str
    provider: str
    scan_id: str
    findings: list[Finding] = field(default_factory=list, repr=False)
    payloads: list[PayloadView] = field(default_factory=list)
    llm_enabled: bool = True
    duration_s: float = 0.0
    settings: Settings | None = None
    facts: ScanFacts = field(default_factory=ScanFacts, repr=False)
    original_path: Callable[[str], str] = field(default=lambda path: path, repr=False)
    tell_tales_removed: int = 0
    prepared: int = 0
    """The candidates a payload was prepared for, so that the model could review them."""
    disclosed: Disclosed = field(default_factory=Disclosed)
    dictionary: Dictionary = "none"
    """What the privacy layer was told of the planted business terms."""
    missing: int = 0
    """Payloads whose text the ledger did not keep, so that nothing could be searched in them."""
    sources: dict[str, str] = field(default_factory=dict, repr=False)
    """The text of each scanned source file. Client code: memory only."""
    live: LiveScan | None = field(default=None, repr=False)
    """The state of the scan, while the ``work_dir`` that the caller gave still exists."""
    passphrase: str = field(default="", repr=False)
    """Opens the vault and the ledger of ``live``; random, and worth nothing without them."""

    def code(self) -> list[str]:
        """The lines the payloads were made from, one text per run of lines."""
        spans = sorted({span for payload in self.payloads for span in payload.basis})
        return [
            "\n".join(self.sources[path].split("\n")[start - 1 : end])
            for path, start, end in spans
            if path in self.sources
        ]


def _overrides(
    controls: RunControls,
    level: str | None,
    provider: str,
    llm: bool,
    extra: Mapping[str, Any] | None,
) -> dict[str, Any]:
    arm: dict[str, Any] = {
        # Always explicit: with a user configuration, ``auto`` could pick a hosted provider.
        # An arm measures one provider, and only that one was agreed to: nobody judges beside it,
        # and no model of the user's own sees files at L0, whose payloads an attacker would read.
        "llm": {
            "enabled": llm,
            "default_provider": provider,
            "consensus_models": [],
            "local_provider": None,
            "routing": "by_level",
        },
        "project": {"state_dir": ".codekavach"},
        "reporting": {"output_dir": "codekavach-report"},
    }
    if level is not None:
        arm["privacy"] = {"level": level}
    if provider == "replay":
        arm["llm"]["providers"] = {"replay": {"kind": "replay"}}
    return deep_merge(deep_merge(controls.overrides, arm), extra or {})


def arm_settings(
    root: Path,
    controls: RunControls,
    *,
    level: str | None,
    provider: str = "mock",
    llm: bool = True,
    extra: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> LoadedConfig:
    """The effective configuration of one arm; ``level`` ``None`` keeps the configured level.

    Raises:
        ConfigError: the arm is not permitted, for example by the floor of an organisation policy.
    """
    environment = dict(os.environ if controls.env is None else controls.env)
    environment.update(env or {})
    return load_settings(
        target=root,
        config_file=controls.config_file,
        profile=controls.profile,
        cli_overrides=_overrides(controls, level, provider, llm, extra),
        env=environment,
        use_user_config=controls.use_user_config,
        trust_project_config=controls.trust_project_config,
    )


def project_settings(target: Path, controls: RunControls) -> LoadedConfig:
    """The configuration ``codekavach`` would use in ``target``, unchanged by the harness."""
    return load_settings(
        target=target,
        config_file=controls.config_file,
        profile=controls.profile,
        cli_overrides=controls.overrides,
        env=dict(os.environ if controls.env is None else controls.env),
        use_user_config=controls.use_user_config,
        trust_project_config=controls.trust_project_config,
    )


def _provider_of(settings: Settings) -> tuple[str, ProviderSettings]:
    provider_id, provider = settings.llm.selected_provider()
    if not provider.enabled:
        raise EvaluationError(f"provider '{provider_id}' is disabled", code="provider_disabled")
    if not settings.llm.permits_command(provider):
        raise PrivacyRefusal(
            f"provider '{provider_id}' runs a command, and command providers are not allowed",
            code="command_providers_not_allowed",
            hint="set llm.allow_command_providers = true in your user configuration",
        )
    if provider.is_remote and not settings.llm.allow_remote:
        raise PrivacyRefusal(
            f"provider '{provider_id}' is remote and remote providers are not allowed in this run",
            code="remote_not_allowed",
            hint="drop --offline or set llm.allow_remote = true, or evaluate a local provider",
        )
    return provider_id, provider


def check_provider(dataset: Dataset, controls: RunControls, name: str) -> None:
    """Refuse a provider id that the configuration does not define, naming the ones it does.

    Raises:
        EvaluationError: ``provider_not_configured`` or ``unknown_provider``.
    """
    known = arm_settings(dataset.root, controls, level=None).settings.llm.providers
    if name in known or name == "replay":
        return
    hint = builtin_hint(name)
    if hint is not None:
        raise EvaluationError(
            f"provider '{name}' is built in but not configured",
            code="provider_not_configured",
            hint=hint,
        )
    raise EvaluationError(
        f"unknown provider '{name}'",
        code="unknown_provider",
        hint=f"providers: {', '.join(sorted(known))}",
    )


def levels_for(
    dataset: Dataset, controls: RunControls, provider: str, asked: Sequence[str] = ()
) -> tuple[str, ...]:
    """The levels to evaluate with ``provider``.

    The levels asked for, else the global ``--privacy-level``. Otherwise every level the policy
    floor permits, for a synthetic dataset or a local provider, and only the configured level when
    real code would go to a remote provider: sending it at L1 must be asked for by name.
    """
    if asked:
        return tuple(asked)
    if controls.level is not None:
        return (controls.level,)
    check_provider(dataset, controls, provider)
    settings = arm_settings(dataset.root, controls, level=None, provider=provider).settings
    _, chosen = settings.llm.selected_provider()
    configured = (settings.privacy.level.value,)
    if chosen.is_remote and not dataset.synthetic:
        return configured
    floor = settings.privacy.min_level
    return tuple(lv for lv in DEFAULT_LEVELS if PrivacyLevel(lv).at_least(floor)) or configured


def authorise(
    dataset: Dataset, controls: RunControls, arms: Iterable[tuple[str, str]], *, note: str = ""
) -> dict[str, ConsentDecision | None]:
    """Check every ``(provider, level)`` arm and establish consent, before any scan has run.

    ``note`` says what else than one scan per level the evaluation sends, for the person who
    approves it. Returns the consent decision per provider, ``None`` for one that sends nothing
    off the machine.

    Raises:
        ConfigError: an arm the configuration or an organisation policy forbids.
        EvaluationError: a provider that cannot be used.
        PrivacyRefusal: a remote provider in an offline run, or without consent.
    """
    by_provider: dict[str, list[tuple[PrivacyLevel, Settings]]] = {}
    for name, level in arms:
        if name not in by_provider:
            check_provider(dataset, controls, name)
        settings = arm_settings(dataset.root, controls, level=level, provider=name).settings
        _provider_of(settings)
        by_provider.setdefault(name, []).append((settings.privacy.level, settings))
    consents: dict[str, ConsentDecision | None] = {}
    for name, checked in by_provider.items():
        provider_id, provider = _provider_of(checked[0][1])
        sending = [(level, s) for level, s in checked if not level.sends_nothing_external]
        if not provider.is_remote or not sending:
            consents[name] = None
            continue
        weakest = next(
            settings
            for level, settings in sending
            if all(other.at_least(level) for other, _ in sending)
        )
        decision = None
        if controls.approve is not None:
            decision = controls.approve(
                EgressRequest(
                    dataset=dataset.name,
                    synthetic=dataset.synthetic,
                    provider_id=provider_id,
                    provider=provider,
                    levels=tuple(level for level, _ in sending),
                    settings=weakest,
                    note=note,
                )
            )
        if decision is None or not decision.granted:
            raise PrivacyRefusal(
                f"remote provider '{provider_id}' has not been approved for this evaluation",
                code="consent_required",
                hint="pass --accept-egress, or grant consent on a terminal",
            )
        consents[name] = decision
    return consents


def _leaves(tree: Mapping[str, Any], prefix: tuple[str, ...] = ()) -> Iterable[tuple[str, Any]]:
    for key, value in tree.items():
        if isinstance(value, Mapping):
            yield from _leaves(value, (*prefix, key))
        else:
            yield ".".join((*prefix, key)), value


def _setting(settings: Settings, dotted: str) -> Any:
    value: Any = settings.model_dump(mode="json")
    for part in dotted.split("."):
        value = value[part]
    return value


def variant_refusal(
    dataset: Dataset,
    controls: RunControls,
    *,
    level: str,
    provider: str,
    extra: Mapping[str, Any],
) -> str | None:
    """Why an arm that changes the settings by ``extra`` may not run, or ``None`` when it may.

    An organisation policy can lock a setting, and then either refuses the arm or quietly puts the
    locked value back, which would measure the configuration under the name of the variant. And
    code that is not synthetic never goes to a remote provider with a setting that shows more of
    it than the user's configuration does: nobody asked for that by naming an evaluation.
    """
    own = arm_settings(dataset.root, controls, level=level, provider=provider).settings
    try:
        changed = arm_settings(
            dataset.root, controls, level=level, provider=provider, extra=extra
        ).settings
    except ConfigError:
        return NOT_PERMITTED
    if any(_setting(changed, key) != value for key, value in _leaves(extra)):
        return NOT_PERMITTED
    _, chosen = own.llm.selected_provider()
    if chosen.is_remote and not dataset.synthetic:
        for key, value in _leaves(extra):
            if SHOWS_MORE.get(key) == value and _setting(own, key) != value:
                return SHOWS_REAL_CODE
    return None


def copy_dataset(dataset: Dataset, root: Path) -> Decontaminator:
    """Copy the code under test to ``root``, without answers; says how to map a path back.

    A symbolic link is left out, as a scan leaves it out: followed, it would bring a file from
    outside the dataset, or the answer key under another name, into the scanned project. Anything
    that is neither a file nor a directory is left out too, and so is the output of earlier scans.
    """

    def ignored(directory: str, names: list[str]) -> set[str]:
        here = Path(directory)
        base = here.relative_to(dataset.root)
        return {
            name
            for name in names
            if name in TOOL_DIRECTORIES
            or (here / name).is_symlink()
            or not ((here / name).is_file() or (here / name).is_dir())
            or dataset.is_truth((base / name).as_posix())
        }

    if root.exists():
        shutil.rmtree(root)
    shutil.copytree(dataset.root, root, ignore=ignored)
    cleaner = Decontaminator(dataset.tell_tales)
    cleaner.apply(root)
    (root / ".git").mkdir(exist_ok=True)
    return cleaner


def _harness_env(dataset: Dataset, work: Path, dictionary: Dictionary) -> dict[str, str]:
    env = {
        "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
        "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
    }
    # Only the terms of the dataset, and only when asked. Never a planted secret, and never a value
    # the harness adds itself: a listed one would hide a detector that does not find it.
    listed = [canary.value for canary in dataset.canaries if canary.category == "term"]
    if dictionary == "supplied" and listed:
        terms = work / "terms.txt"
        terms.write_text("\n".join(listed) + "\n", encoding="utf-8")
        env[TERMS_VARIABLE] = str(terms)
    return env


def _check_blind(settings: Settings, dataset: Dataset) -> None:
    """Refuse a blind arm whose configuration lists a term that would reveal a planted value."""
    planted = [fold(canary.value) for canary in dataset.canaries]
    known = [form for term in settings.privacy.domain_terms if len(form := fold(term)) >= 4]
    if any(form in value for form in known for value in planted):
        raise EvaluationError(
            "the configuration lists a business term that is planted in this dataset, so the "
            "privacy layer would have been told the answer",
            code="blind_arm_has_terms",
            hint="remove it from privacy.domain_terms, or use --no-user-config, or measure the "
            "other arm with --dictionary supplied",
        )


def _read(root: Path, found: "ScanArtifacts") -> dict[str, str]:
    """The source files of the scanned copy, and every file a payload was made from."""
    paths = {path for payload in found.payloads for path, _, _ in payload.basis}
    paths |= set(found.facts.line_counts)
    return {
        path: (root / path).read_text(encoding="utf-8", errors="replace")
        for path in sorted(paths)
        if (root / path).is_file()
    }


@contextmanager
def unlocked(passphrase: str) -> Iterator[None]:
    """Within the block, the vault and the ledger of the scan with ``passphrase`` can be opened."""
    previous = os.environ.get(PASSPHRASE_VARIABLE)
    os.environ[PASSPHRASE_VARIABLE] = passphrase
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(PASSPHRASE_VARIABLE, None)
        else:
            os.environ[PASSPHRASE_VARIABLE] = previous


def scan_dataset(
    dataset: Dataset,
    *,
    level: str,
    provider: str = "mock",
    llm: bool = True,
    extra: Mapping[str, Any] | None = None,
    keep_payloads: bool = True,
    work_dir: Path | None = None,
    inject: Mapping[str, str] | None = None,
    controls: RunControls | None = None,
    consent: ConsentDecision | None = None,
    dictionary: Dictionary = "none",
) -> ScanArtifacts:
    """Scan ``dataset`` once. ``inject`` adds files (relative path to text) to the scanned copy.

    ``consent`` is the decision ``authorise`` returned for ``provider``. Without one a remote
    provider is refused here too, so a caller that skipped ``authorise`` cannot send anything.
    """
    controls = controls or RunControls()
    own = work_dir is None
    work = work_dir or Path(tempfile.mkdtemp(prefix="kavach-eval-"))
    try:
        root = work / "project"
        cleaner = copy_dataset(dataset, root)
        for rel, text in (inject or {}).items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        passphrase = secrets.token_hex(24)
        with unlocked(passphrase):
            loaded = arm_settings(
                root,
                controls,
                level=level,
                provider=provider,
                llm=llm,
                extra=extra,
                env=_harness_env(dataset, work, dictionary),
            )
            if dictionary == "none":
                _check_blind(loaded.settings, dataset)
            if llm:
                provider_id, chosen = _provider_of(loaded.settings)
                if chosen.is_remote and not (consent is not None and consent.granted):
                    raise PrivacyRefusal(
                        f"remote provider '{provider_id}' needs consent before a dataset is sent",
                        code="consent_required",
                    )
            started = time.monotonic()
            outcome = run_scan(
                loaded,
                str(root),
                salt=ScanSalt.from_hex(EVAL_SALT_HEX),
                persist=False,
                no_send=not llm,
                consent=consent if llm else None,
            )
            elapsed = time.monotonic() - started
            failed = outcome.result.failed_stages()
            if outcome.result.status.value == "failed" or (llm and REVIEW_STAGES & set(failed)):
                raise ScanFailedError(failed)
            layout = StateLayout(outcome.state_dir)
            scan_id = str(outcome.scan.id)
            store = OnDiskArtefactStore.open_existing(layout, scan_id)
            found = ScanArtifacts(
                level,
                provider,
                scan_id,
                store.get_list(keys.FINDINGS, Finding) if store.has(keys.FINDINGS) else [],
                llm_enabled=llm,
                duration_s=elapsed,
                settings=loaded.settings,
                original_path=cleaner.original,
                tell_tales_removed=cleaner.removed,
                dictionary=dictionary,
                prepared=len(
                    {stub.candidate_id for stub in store.get_list(keys.PAYLOAD_INDEX, PayloadStub)}
                    if store.has(keys.PAYLOAD_INDEX)
                    else ()
                ),
            )
            if keep_payloads and llm:
                corpus = PayloadCorpus.from_ledger(
                    layout, scan_id=scan_id, settings=loaded.settings
                )
                found.payloads = list(corpus)
                found.missing = corpus.missing
                found.facts = ScanFacts.from_store(layout, scan_id)
                found.sources = _read(root, found)
                asked = next((payload.provider for payload in found.payloads), None)
                found.disclosed = Disclosed.from_store(layout, scan_id, asked)
            if not own:
                found.live = LiveScan(layout.root, scan_id, loaded.settings)
                found.passphrase = passphrase
            return found
    finally:
        if own:
            shutil.rmtree(work, ignore_errors=True)
