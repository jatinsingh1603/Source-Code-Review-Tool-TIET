"""A fixed twelve-finding report document for the export goldens (E31-03).

Every id, fingerprint and timestamp is fixed so each format renders byte-identically; the
findings cover a taint path, a secret, a dependency finding and a suppressed finding. All
values are synthetic.
"""

from codekavach.config import Settings
from codekavach.core.models.enums import FindingStatus, Language, Severity
from codekavach.core.models.evidence import Evidence
from codekavach.core.models.finding import EngineRef, Finding
from codekavach.core.models.ids import FindingId
from codekavach.core.models.text import RawCode
from codekavach.report.model import build_report_document
from codekavach.report.model.document import ReportDocument
from tests.support.factories import FIXED_NOW, make_finding, make_location, make_scan

SYNTHETIC_KEY = "AKIAIOSFODNN7EXAMPLE"

_SPECS: tuple[tuple[Severity, str, tuple[int, ...]], ...] = (
    (Severity.CRITICAL, "SQL built from request input", (89,)),
    (Severity.HIGH, "-rm -rf / reaches a shell", (78,)),
    (Severity.HIGH, "Path traversal in download handler", (22,)),
    (Severity.MEDIUM, "=HYPERLINK title from a crafted rule", (79,)),
    (Severity.MEDIUM, "Open redirect after login", (601,)),
    (Severity.MEDIUM, "Ping @octocat about #42 | pipes", (352,)),
    (Severity.LOW, "Weak hash for session tokens", (327,)),
    (Severity.LOW, "Verbose error page", (209,)),
    (Severity.INFO, "Debug flag left on", (489,)),
)


def _finding(index: int, **overrides: object) -> Finding:
    overrides.setdefault("id", FindingId(f"find_01ARYZ6S41{index:016d}"))
    overrides.setdefault("fingerprint", f"ckfp1:{index:032x}")
    return make_finding(**overrides)


def findings() -> tuple[Finding, ...]:
    """The twelve findings, in no particular order."""
    items = [
        _finding(i, severity=sev, title=title, cwe=cwe)
        for i, (sev, title, cwe) in enumerate(_SPECS, start=1)
    ]
    location = make_location(path="config/settings.py", start_line=2, end_line=2, symbol=None)
    source = RawCode(f'x = 1\naws_key = "{SYNTHETIC_KEY}"\n')
    evidence = Evidence.from_source(source, location, language=Language.PYTHON)
    items.append(
        _finding(
            10,
            title="Hard-coded credential",
            severity=Severity.HIGH,
            cwe=(798,),
            locations=(location,),
            evidence=(evidence,),
            taint_path=None,
        )
    )
    base = _finding(11, title="Vulnerable dependency requests 2.19.0", severity=Severity.HIGH)
    items.append(
        base.evolve(
            cwe=(1395,),
            taint_path=None,
            evidence=(),
            locations=(make_location(path="requirements.txt", start_line=3, end_line=3),),
            provenance=base.provenance.model_copy(
                update={"engines": (EngineRef(engine="osv", rule_id="GHSA-x84v-xcm2-53pg"),)}
            ),
        )
    )
    items.append(
        _finding(
            12,
            title="Suppressed SQL string",
            severity=Severity.MEDIUM,
            status=FindingStatus.SUPPRESSED,
        )
    )
    return tuple(items)


def document(*items: Finding) -> ReportDocument:
    """The fixed document over ``items``, the twelve findings by default."""
    doc = build_report_document(
        make_scan(),
        items or findings(),
        Settings(),
        project_name="KavachBank",
        prepared_for="Example Bank",
    )
    return doc.model_copy(update={"generated_at": FIXED_NOW})
