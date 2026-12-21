"""The pseudonymisation technique report: one row per technique, measured or not (E26-02).

Owning epic: E26.

Each technique of E26-02 changes what a payload shows: number bucketing, enumeration tokens, the
security vocabulary keep-list, the structure perturbations and role hints. The report states, per
technique, the configuration of its two arms (on and off) and, once the detection harness (E36)
and a live provider have measured it, precision, recall, F1, the verdict-flip rate and the change
in the deterministic disclosure figures. Until then every row says plainly that it is not
measured, so the report never implies a result that does not exist. The rows are regenerated, not
hand-edited: ``codekavach eval techniques`` and ``tools/research/technique_report.py`` both write
``docs/research/notes/pseudonymisation-techniques.md`` from ``TECHNIQUES``.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

REPORT_PATH: Final = Path("docs/research/notes/pseudonymisation-techniques.md")
NOT_MEASURED: Final = "not measured"


@dataclass(frozen=True, slots=True)
class Technique:
    """One technique: its arms as configuration overrides, and what it costs and buys."""

    id: str
    title: str
    on: dict[str, Any]
    off: dict[str, Any]
    buys: str
    costs: str
    covered: bool = True


def _literals(**values: Any) -> dict[str, Any]:
    return {"privacy": {"literals": values}}


def _perturb(name: str, value: bool) -> dict[str, Any]:
    return {"privacy": {"perturb": {name: value}}}


TECHNIQUES: Final[tuple[Technique, ...]] = (
    Technique(
        "number-buckets",
        "Number bucketing",
        _literals(numeric_mode="bucket"),
        _literals(numeric_mode="keep"),
        "business thresholds and rates are not sent as written",
        "a finding whose evidence is a specific threshold cannot be judged by the model",
    ),
    Technique(
        "enum-tokens",
        "Enumeration tokens",
        _literals(enum_mode="pseudonymise"),
        _literals(enum_mode="keep"),
        "role and status vocabulary is not sent; equal values still compare equal",
        "authorisation findings lose the meaning of a role name",
    ),
    Technique(
        "security-keeplist",
        "Security vocabulary keep-list",
        _literals(security_vocabulary_keeplist=True),
        _literals(security_vocabulary_keeplist=False),
        "admin, owner and similar generic words help authorisation triage",
        "a deliberate disclosure of the client's role vocabulary where it is generic",
    ),
    Technique(
        "role-hints",
        "Role hints in pseudonyms",
        {"privacy": {"pseudonym": {"role_hints": True}}},
        {"privacy": {"pseudonym": {"role_hints": False}}},
        "the model sees which names carry credentials or tainted data",
        "analysis-derived roles disclose what the local analysis concluded",
    ),
    Technique(
        "normalise-layout",
        "Layout normalisation",
        _perturb("normalise_layout", True),
        _perturb("normalise_layout", False),
        "removes the author's indentation and spacing style",
        "none expected for detection; to be measured",
    ),
    Technique(
        "reorder-statements",
        "Reordering independent statements",
        _perturb("reorder_independent_statements", True),
        _perturb("reorder_independent_statements", False),
        "breaks statement-order fingerprints outside the candidate's own code",
        "context lines move, which may confuse a model reading the slice top to bottom",
    ),
    Technique(
        "elide-dead-context",
        "Eliding dead context",
        _perturb("elide_dead_context", True),
        _perturb("elide_dead_context", False),
        "less unrelated code leaves the machine",
        "not implemented: needs the candidate's taint path in the payload",
        covered=False,
    ),
    Technique(
        "inline-helpers",
        "Inlining neutral helpers",
        _perturb("inline_neutral_helpers", True),
        _perturb("inline_neutral_helpers", False),
        "the number and arity of small helpers stop being a fingerprint",
        "not implemented: needs the candidate's taint path in the payload",
        covered=False,
    ),
    Technique(
        "outline-blocks",
        "Outlining neutral blocks",
        _perturb("outline_neutral_blocks", True),
        _perturb("outline_neutral_blocks", False),
        "a distinctive block shape stops being a fingerprint",
        "not implemented: needs the candidate's taint path in the payload",
        covered=False,
    ),
)


def render_report(measured: dict[str, dict[str, float]] | None = None) -> str:
    """The Markdown report; a technique without a measurement says so in every column."""
    measured = measured or {}
    lines = [
        "# Pseudonymisation techniques: what each costs and buys",
        "",
        "Written by `codekavach eval techniques`; do not edit by hand. A row reads "
        f'"{NOT_MEASURED}" until the detection harness (E36) has run both arms of the '
        "technique on a live provider. Rows marked not implemented have no arm to run yet.",
        "",
        "| Technique | Status | Precision | Recall | F1 | Verdict flips | Disclosure change |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in TECHNIQUES:
        row = measured.get(item.id)
        status = "not implemented" if not item.covered else ("measured" if row else NOT_MEASURED)
        cells = (
            [f"{row[key]:.3f}" for key in ("precision", "recall", "f1", "flip_rate", "disclosure")]
            if row
            else [NOT_MEASURED] * 5
        )
        lines.append(f"| {item.title} | {status} | " + " | ".join(cells) + " |")
    lines.append("")
    for item in TECHNIQUES:
        lines += [
            f"## {item.title}",
            "",
            f"Buys: {item.buys}. Costs: {item.costs}.",
            "",
            f"Arm on: `{item.on}`; arm off: `{item.off}`.",
            "",
        ]
    return "\n".join(lines)


def run_technique_report(*, out: str | None = None) -> dict[str, Any]:
    """Write the report and return what ``codekavach eval techniques`` prints.

    No measurement exists yet, so nothing is run and every row says so; the command exists so
    the harness of E36 can fill the rows in without changing its grammar.
    """
    target = Path(out) if out else REPORT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_report(), encoding="utf-8", newline="\n")
    return {
        "report": str(target),
        "techniques": len(TECHNIQUES),
        "measured": 0,
        "not_implemented": sum(1 for item in TECHNIQUES if not item.covered),
    }
