"""``build_detectors``: one place that builds a detector set, and what each layer adds to it."""

import re
from pathlib import Path
from typing import Any

import pytest
from structlog.testing import capture_logs

from codekavach.config.models.root import Settings
from codekavach.core.models import Confidence, Language, PlaceholderKind, PrivacyLevel, RawCode
from codekavach.core.plugins.discovery import PluginSpec
from codekavach.core.plugins.registry import PluginRegistry
from codekavach.privacy.detect.build import (
    build_detectors,
    reporting_registry,
    run_external,
    slice_only,
)
from codekavach.privacy.detect.pii import ner
from codekavach.privacy.detect.pii.ner import NerDetector
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.detect.secrets.adapters import AdapterError, EngineScan, ExternalValue
from codekavach.privacy.egress.models import EgressMeta
from codekavach.privacy.egress.scanners import DomainTermScanner, default_scanners
from codekavach.privacy.slicing.metrics import ScanDisclosure
from codekavach.report.render.html import DISCLOSURE_LABELS

SRC = Path(__file__).resolve().parents[4] / "src" / "codekavach"
SECRET, PII, TERM = PlaceholderKind.SECRET, PlaceholderKind.PII, PlaceholderKind.TERM
NO_PLUGINS = PluginRegistry([])
META = EgressMeta(provider="hosted", model="m", level=PrivacyLevel.L3, payload_hash="0" * 64)


def settings(**detect: Any) -> Settings:
    return Settings.model_validate({"privacy": {"detect": detect}})


def fake_plugins(*names: str) -> PluginRegistry:
    module = "tests.support.fake_detectors"
    return PluginRegistry(
        [
            PluginSpec("codekavach.detectors", name, f"{module}:make_{name}", "third-party", "1")
            for name in names
        ]
    )


class FakeEngine:
    """An external engine that is, is not, or fails to be there."""

    def __init__(self, found: EngineScan | Exception | None) -> None:
        self.id = "gitleaks"
        self.found = found
        self.asked: list[str] = []

    def available(self) -> bool:
        return self.found is not None

    def scan(self, paths: Any, *, workdir: Path) -> EngineScan:
        self.asked.extend(paths)
        if isinstance(self.found, Exception):
            raise self.found
        assert self.found is not None
        return self.found


FOUND = EngineScan(
    "gitleaks",
    values=(ExternalValue("Zq9-client-9qZ", "generic_credential", Confidence.LOW),),
    unmapped=1,
)


def test_no_other_module_makes_a_registry() -> None:
    makers = {
        path.relative_to(SRC).as_posix()
        for path in SRC.rglob("*.py")
        if re.search(r"(?<!class )\bDetectorRegistry\(", path.read_text(encoding="utf-8"))
    }
    assert makers == {"privacy/detect/build.py"}


def test_the_default_set_is_every_built_in_detector() -> None:
    detectors = build_detectors(Settings(), plugins=NO_PLUGINS)
    ids = {detector.id for detector in detectors.registry.all()}
    assert {
        "secret.pattern", "secret.assignment", "secret.entropy", "secret.composed",
        "secret.context", "secret.fragment", "term.domain",
    } <= ids  # fmt: skip
    assert any(name.startswith("pii.") for name in ids) and "pii.ner" not in ids
    assert detectors.rows() == (
        ("detector_plugins", "0"),
        ("detector_plugins_failed", "0"),
        ("detector_ner", "off"),
    )
    assert detectors.missing == detectors.degraded == ()


def test_no_setting_takes_a_built_in_detector_away() -> None:
    base = {d.id for d in build_detectors(Settings(), plugins=NO_PLUGINS).registry.for_kind(SECRET)}
    for detect in ({"ner": "on"}, {"external": ["gitleaks"]}, {"min_confidence": "high"}):
        built = build_detectors(settings(**detect), plugins=NO_PLUGINS)
        assert base <= {d.id for d in built.registry.all()}


def test_the_reporting_registry_leaves_out_what_is_not_a_credential() -> None:
    assert "secret.fragment" not in {d.id for d in reporting_registry().all()}


def test_a_plugin_joins_the_set_and_the_guards_view() -> None:
    detectors = build_detectors(Settings(), plugins=fake_plugins("valid"))
    plugin = next(d for d in detectors.registry.all() if d.id == "plugin.valid")
    kind = next(iter(plugin.kinds))
    assert plugin in detectors.residual(kind).all()
    assert dict(detectors.rows())["detector_plugins"] == "1"


def test_a_broken_plugin_is_reported_and_the_rest_still_runs() -> None:
    with capture_logs() as events:
        detectors = build_detectors(Settings(), plugins=fake_plugins("without_detect", "valid"))
    assert dict(detectors.rows())["detector_plugins_failed"] == "1"
    assert detectors.degraded == ("plugins",)
    assert [e["plugin"] for e in events if e["event"] == "detector_plugin_skipped"] == [
        "without_detect"
    ]


@pytest.mark.parametrize(
    ("mode", "missing", "degraded"), [("on", (), ("ner",)), ("required", ("ner",), ())]
)
def test_an_absent_recogniser_degrades_or_stops_as_the_setting_says(
    mode: str, missing: tuple[str, ...], degraded: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ner, "module_present", lambda name: False)
    detectors = build_detectors(settings(ner=mode), plugins=NO_PLUGINS)
    assert (detectors.missing, detectors.degraded) == (missing, degraded)
    assert dict(detectors.rows())["detector_ner"] == "library missing"
    assert "pii.ner" not in {d.id for d in detectors.registry.all()}


def test_the_recogniser_reads_slices_and_not_the_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ner, "ner_status", lambda model=ner.DEFAULT_MODEL: "ready")
    recogniser = NerDetector(loader=lambda model: lambda text: None)
    detectors = build_detectors(settings(ner="required"), plugins=NO_PLUGINS, ner=recogniser)
    assert recogniser in detectors.registry.all() and slice_only(recogniser)
    assert recogniser not in detectors.residual(PII).all()
    assert detectors.missing == ()


def test_the_guard_searches_with_the_objects_that_redacted() -> None:
    detectors = build_detectors(Settings(), plugins=fake_plugins("valid"))
    scanners = {
        s.id: s for s in default_scanners(ScanDisclosure(repo_lines=1), detectors=detectors)
    }
    for name, kind in (("residual_secret", SECRET), ("residual_pii", PII)):
        held = scanners[name]._registry.all()  # type: ignore[attr-defined]
        wanted = [d for d in detectors.registry.for_kind(kind) if not slice_only(d)]
        assert [id(d) for d in held] == [id(d) for d in wanted] and held


def test_an_engines_values_are_redacted_and_searched_for_by_the_guard(tmp_path: Path) -> None:
    engine = FakeEngine(FOUND)
    configured = settings(external=["gitleaks"])
    external = run_external(configured, ["b.py", "a.py"], tmp_path, engines=[("gitleaks", engine)])
    assert engine.asked == ["a.py", "b.py"]
    detectors = build_detectors(configured, plugins=NO_PLUGINS, external=external)
    rows = dict(detectors.rows())
    assert rows["detector_gitleaks"] == "ready"
    assert rows["detector_gitleaks_values"] == "1" and rows["detector_gitleaks_unmapped"] == "1"
    text = 'connect("Zq9-client-9qZ")'
    for registry in (detectors.registry, detectors.residual(SECRET)):
        (span,) = detect_all(
            RawCode(text), path="a.py", language=Language.PYTHON, settings=configured,
            registry=registry,
        )  # fmt: skip
        assert text[span.start_byte : span.end_byte] == "Zq9-client-9qZ"


@pytest.mark.parametrize("found", [None, AdapterError("timeout"), OSError("disk")])
@pytest.mark.parametrize("required", [False, True])
def test_an_engine_that_did_not_finish_degrades_or_stops(
    found: Exception | None, required: bool, tmp_path: Path
) -> None:
    configured = settings(external=["gitleaks"], external_required=required)
    external = run_external(
        configured, ["a.py"], tmp_path, engines=[("gitleaks", FakeEngine(found))]
    )
    detectors = build_detectors(configured, plugins=NO_PLUGINS, external=external)
    assert detectors.missing == (("gitleaks",) if required else ())
    assert detectors.degraded == (() if required else ("gitleaks",))
    state = dict(detectors.rows())["detector_gitleaks"]
    assert state == ("not installed" if found is None else "failed")


@pytest.mark.parametrize(("apply", "count"), [("redact", 1), ("guard", 0), ("off", 0)])
def test_mined_words_are_redacted_or_only_refused_as_the_setting_says(
    apply: str, count: int
) -> None:
    chosen = Settings.model_validate({"privacy": {"domain_miner": {"apply": apply}}})
    detectors = build_detectors(chosen, plugins=NO_PLUGINS, mined=["overdraft"])
    text = RawCode("def overdraft_fee(): ...")
    spans = detect_all(
        text, path="a.py", language=Language.PYTHON, settings=chosen, registry=detectors.registry
    )
    assert len(spans) == count
    scanner = DomainTermScanner(detectors)
    scanner.bind(None, chosen)
    assert bool(scanner.scan(text.expose().encode(), META)) is (apply != "off")
    assert dict(detectors.rows()).get("detector_mined_words") == (None if apply == "off" else "1")
    assert "overdraft" not in repr(detectors) + repr(detectors.rows())


def test_the_report_has_a_label_for_every_state_a_layer_can_record() -> None:
    names = {f"detector_{name}" for name in ("plugins", "plugins_failed", "ner", "mined_words")}
    for engine in ("gitleaks", "detect-secrets"):
        row = f"detector_{engine.replace('-', '_')}"
        names |= {row, f"{row}_values", f"{row}_unmapped"}
    assert names <= set(DISCLOSURE_LABELS)
