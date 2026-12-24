"""Which detectors a scan runs: the one place that builds a detector set.

Owning epic: E08.

The prepare stage, the egress guard, the report masking and the secret analysis all need "the
detectors", and a list written twice drifts: a detector added to one side and not to the other is
a leak or a false alarm. :func:`build_detectors` is the only code under ``src/`` that makes a
:class:`~codekavach.privacy.detect.registry.DetectorRegistry` (a test enforces it), and the set it
returns is handed from the prepare stage to the guard, so both run the same objects.

A set holds, in every case, the built-in secret detectors, the personal-data formats of
``privacy.pii_locales`` and the domain-term detector. Three optional layers add to them; none can
take a built-in detector away:

* **plugins** of the ``codekavach.detectors`` entry-point group that ``[plugins]`` allows;
* the **name recogniser** of ``privacy.detect.ner``;
* the **external engines** of ``privacy.detect.external``, which ran once over the files and are
  represented here by the values they found.

**The guard's view.** The guard runs the same detectors again over the whole request, instruction
text included. A detector that reads prose statistically (the name recogniser) would find names in
the instructions; it declares ``slice_only = True`` and is left out of the guard's view. A plugin
may declare the same.

**What is missing is said.** ``states`` holds one word per optional layer (``off``, ``ready``,
``library missing``, ``failed``); the prepare stage writes them into the scan's disclosure record,
which the attestation prints. ``missing`` names each layer that the settings call required and
that could not be used: the prepare stage then sends nothing.
"""

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from codekavach.config.models.root import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import PlaceholderKind
from codekavach.core.plugins.registry import PluginRegistry, registry_from_environment
from codekavach.privacy.detect.base import Detector
from codekavach.privacy.detect.pii.builtin import register_pii_detectors
from codekavach.privacy.detect.pii.ner import NerDetector
from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.detect.secrets.adapters import (
    AdapterError,
    DetectSecretsEngine,
    EngineScan,
    ExternalSecretEngine,
    ExternalValueDetector,
    GitleaksEngine,
)
from codekavach.privacy.detect.secrets.builtin import register_secret_detectors
from codekavach.privacy.detect.terms import DomainTermDetector, MinedTermDetector

_log = get_logger("codekavach.privacy.detect")

READY: Final = "ready"
OFF: Final = "off"
NOT_INSTALLED: Final = "not installed"
FAILED: Final = "failed"
NER: Final = "ner"

_ENGINES: Final[dict[str, type[GitleaksEngine] | type[DetectSecretsEngine]]] = {
    "gitleaks": GitleaksEngine,
    "detect-secrets": DetectSecretsEngine,
}


def slice_only(detector: Detector) -> bool:
    """Whether ``detector`` reads slices only and takes no part in the guard's check."""
    return getattr(detector, "slice_only", False) is True


@dataclass(frozen=True, slots=True, repr=False)
class DetectorSet:
    """The detectors of one scan and the state of its optional layers."""

    registry: DetectorRegistry
    states: tuple[tuple[str, str], ...] = ()
    missing: tuple[str, ...] = ()
    degraded: tuple[str, ...] = ()
    """The optional layers that were asked for, are not required, and could not be used."""
    guard_only: tuple[Detector, ...] = ()
    """Detectors that search a finished request and redact nothing."""

    def __repr__(self) -> str:
        return f"DetectorSet({len(self.registry.all())} detectors)"

    def residual(self, kind: PlaceholderKind) -> DetectorRegistry:
        """The detectors that look for ``kind`` in a finished request: the same objects."""
        shared = [d for d in self.registry.for_kind(kind) if not slice_only(d)]
        return DetectorRegistry([*shared, *(d for d in self.guard_only if kind in d.kinds)])

    def rows(self) -> tuple[tuple[str, str], ...]:
        """The states as disclosure rows (``detector_ner``: ``ready``): words and counts only."""
        return tuple((f"detector_{name.replace('-', '_')}", state) for name, state in self.states)


@dataclass(frozen=True, slots=True, repr=False)
class ExternalRun:
    """What the external engines found in one scan, and which of them did not finish."""

    scans: tuple[EngineScan, ...] = ()
    states: tuple[tuple[str, str], ...] = ()
    unusable: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return f"ExternalRun({len(self.scans)} engines)"


def external_engine(name: str) -> ExternalSecretEngine:
    """The adapter of the engine ``name`` (a value of ``privacy.detect.external``)."""
    return _ENGINES[name]()


def run_external(
    settings: Settings,
    paths: Collection[str],
    root: Path,
    *,
    engines: Iterable[tuple[str, ExternalSecretEngine]] | None = None,
) -> ExternalRun:
    """Run each engine of ``privacy.detect.external`` once over ``paths`` below ``root``.

    An engine that is not installed, fails, times out or returns something unreadable is recorded
    and logged by name; :func:`build_detectors` decides what that means.
    """
    if engines is None:
        engines = [(name, external_engine(name)) for name in settings.privacy.detect.external]
    scans: list[EngineScan] = []
    states: list[tuple[str, str]] = []
    for name, engine in engines:
        if not engine.available():
            state = NOT_INSTALLED
        else:
            try:
                scan = engine.scan(sorted(paths), workdir=root)
            except (AdapterError, OSError):
                state = FAILED
            else:
                scans.append(scan)
                states.append((name, READY))
                states.append((f"{name}_values", str(len(scan.values))))
                states.append((f"{name}_unmapped", str(scan.unmapped)))
                continue
        _log.warning("external_engine_unavailable", engine=name, state=state)
        states.append((name, state))
    unusable = tuple(name for name, state in states if state in {NOT_INSTALLED, FAILED})
    return ExternalRun(tuple(scans), tuple(states), unusable)


def build_detectors(
    settings: Settings,
    *,
    plugins: PluginRegistry | None = None,
    ner: NerDetector | None = None,
    external: ExternalRun | None = None,
    mined: Collection[str] | None = None,
) -> DetectorSet:
    """The detectors ``settings`` enable, with the state of every optional layer.

    ``plugins`` and ``ner`` replace what is installed (tests); ``external`` is the result of
    :func:`run_external` for this scan; ``mined`` are the business words of this repository, which
    are redacted or only refused by the guard, as ``privacy.domain_miner.apply`` says.
    """
    registry = register_secret_detectors(DetectorRegistry())
    register_pii_detectors(registry, tuple(sorted(settings.privacy.pii_locales)))
    registry.register(DomainTermDetector(settings.privacy.domain_terms))

    if plugins is None:
        plugins = registry_from_environment(settings)
    added, skipped = registry.add_plugins(plugins)
    states: list[tuple[str, str]] = [("plugins", str(added)), ("plugins_failed", str(skipped))]
    missing: list[str] = []
    degraded: list[str] = ["plugins"] if skipped else []

    mode = settings.privacy.detect.ner
    if mode == OFF:
        states.append((NER, OFF))
    else:
        detector = ner or NerDetector()
        state = detector.load()
        states.append((NER, state))
        if state == READY:
            registry.register(detector)
        else:
            (missing if mode == "required" else degraded).append(NER)

    if external is not None:
        for scan in external.scans:
            registry.register(ExternalValueDetector(scan))
        states.extend(external.states)
        required = settings.privacy.detect.external_required
        (missing if required else degraded).extend(external.unusable)
    guard_only: tuple[Detector, ...] = ()
    apply = settings.privacy.domain_miner.apply
    if mined is not None and apply != OFF:
        words = MinedTermDetector(mined)
        states.append(("mined_words", str(len(words))))
        if apply == "redact":
            registry.register(words)
        else:
            guard_only = (words,)
    return DetectorSet(registry, tuple(states), tuple(missing), tuple(degraded), guard_only)


def reporting_registry() -> DetectorRegistry:
    """The built-in secret detectors for a caller that reports each hit as a credential.

    Base64 lines of unknown content (``secret.fragment``) can be a certificate or an image: they
    are redacted, not reported.
    """
    return register_secret_detectors(DetectorRegistry(), fragments=False)


def masking_registry() -> DetectorRegistry:
    """The built-in secret detectors, for masking text that stays on this machine."""
    return register_secret_detectors(DetectorRegistry())


__all__ = [
    "READY",
    "DetectorSet",
    "ExternalRun",
    "build_detectors",
    "external_engine",
    "masking_registry",
    "reporting_registry",
    "run_external",
    "slice_only",
]
