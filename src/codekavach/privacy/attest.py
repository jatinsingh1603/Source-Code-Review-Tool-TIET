"""The per-scan privacy score: named components, each measured or indicative (E28-03).

There is no single headline number that stands for "how private": the components are reported
individually and ``score`` is only a documented summary of them (``docs/privacy/score.md``).

Components (value is always points 0 to 100, higher is better; ``raw`` is the unscaled figure):

=====================  ==========  ================================================================
component              kind        meaning
=====================  ==========  ================================================================
``level_strength``     indicative  the weakest level any payload was prepared at (L1 25 ... L0 100)
``disclosure_volume``  measured    union share of the repository disclosed: 100 - 4 * pct
``residual_terms``     measured    configured domain terms found verbatim in ledger payloads
``linkability``        measured    placeholder tokens shared by more than one payload
``budget_usage``       measured    disclosed share against the aggregation ceiling (if set)
``ledger_integrity``   measured    the hash chain verifies
``placeholders_applied``  measured  placeholders by subtype across the scan (a count, no points)
``public_surface``     indicative  distinct names sent in clear and their share of payload tokens
``naming_channel_index``  indicative  how much clear context surrounds each pseudonym (0 to 1)
``identifier_recovery`` and five more  not_computed  attacker metrics of the leakage harness
=====================  ==========  ================================================================

Summary: ``score = round(0.35 level + 0.30 disclosure + 0.25 residual + 0.10 linkability)``, then
capped at 40 when a residual term was found and at 50 when the ledger chain is broken. A budget
over its ceiling caps the score at 60. A scan that sent nothing into an intact ledger scores 100.
When there is no ledger entry to verify at all (``chain_ok`` is ``None``) no summary is given: the
components are still listed, but nothing independent of the scan's own word backs them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from codekavach.core.models import PrivacyLevel
from codekavach.core.models.payload import PLACEHOLDER_PATTERN

Kind = Literal["measured", "indicative", "not_computed"]

LEVEL_POINTS: Final[dict[PrivacyLevel, int]] = {
    PrivacyLevel.L1: 25,
    PrivacyLevel.L2: 50,
    PrivacyLevel.L3: 75,
    PrivacyLevel.L4: 90,
    PrivacyLevel.L0: 100,
}
WEIGHTS: Final = {
    "level_strength": 0.35,
    "disclosure_volume": 0.30,
    "residual_terms": 0.25,
    "linkability": 0.10,
}
# Metrics the score does not compute, named so that a reader sees what is missing rather than a
# blank (E28-03). Each is measured by an attacker in the leakage harness (E37), not per scan.
HARNESS_METRICS: Final[dict[str, str]] = {
    "identifier_recovery": "a model guessing original names from pseudonymised code",
    "reconstruction_similarity": "how close a model's reconstruction is to the original code",
    "domain_inference": "a model naming the business domain from the payloads",
    "re_identification": "linking payloads back to a known repository",
    "authorship_attribution": "naming the author or team from coding style",
    "one_guess_leakage": "what a single best guess recovers about a secret value",
}
FORMULA: Final = (
    "score = round(0.35*level_strength + 0.30*disclosure_volume + 0.25*residual_terms "
    "+ 0.10*linkability); capped at 40 when a residual term is found, at 50 when the ledger "
    "chain is broken, at 60 when the aggregation budget is exceeded; no score is given when "
    "there is no ledger entry to verify."
)


class ScoreComponent(BaseModel):
    """One named figure of the score."""

    model_config = ConfigDict(frozen=True)

    name: str
    value: float | None = Field(
        description="points 0..100; None when not computed or when the component is a count"
    )
    raw: str = ""
    unit: str = "points"
    kind: Kind
    basis: str


class PrivacyScore(BaseModel):
    """The components, the summary and the formula that produced it."""

    model_config = ConfigDict(frozen=True)

    score: int | None = Field(ge=0, le=100, description="None when there was no ledger to verify")
    components: tuple[ScoreComponent, ...]
    formula: str = FORMULA
    caps: tuple[str, ...] = ()

    def component(self, name: str) -> ScoreComponent:
        """The component called ``name``."""
        return next(c for c in self.components if c.name == name)


@dataclass(frozen=True, slots=True)
class ScoreInputs:
    """Everything the score needs, already extracted from the scan (no code, no paths)."""

    payload_levels: tuple[PrivacyLevel, ...]
    repo_pct: float
    budget_ceiling_pct: float
    residual_checked: bool
    residual_occurrences: int
    tokens_total: int
    tokens_shared: int
    chain_ok: bool | None  # None: there was no ledger entry to verify
    placeholders_by_subtype: tuple[tuple[str, int], ...] = ()
    clear_names: int = 0
    clear_token_share: float = 0.0
    # Mean distinct clear names co-occurring with each pseudonym, before normalisation; None when
    # no payload carried a pseudonym.
    naming_cooccurrence: float | None = None


# The co-occurrence mean at which the naming-channel index reaches 1 (E28-03): a pseudonym
# surrounded by this many distinct public names carries as much context as the indicator shows.
NAMING_SATURATION: Final = 20.0


_WORD: Final = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_PSEUDONYM: Final = re.compile(
    r"^(?:fn|cls|var|param|field|mod|const|file)_[1-9][0-9]*"
    r"(?:_(?:cred|authz|sanitised|tainted|sink_arg))?$"
)
_PLACEHOLDER: Final = re.compile(PLACEHOLDER_PATTERN)
# Words too common across languages to say anything about a stack (keywords and literals).
_COMMON: Final = frozenset(
    {
        "and",
        "as",
        "async",
        "await",
        "break",
        "case",
        "catch",
        "class",
        "const",
        "continue",
        "def",
        "default",
        "del",
        "do",
        "elif",
        "else",
        "enum",
        "except",
        "export",
        "extends",
        "false",
        "final",
        "finally",
        "for",
        "from",
        "func",
        "function",
        "go",
        "if",
        "import",
        "in",
        "instanceof",
        "interface",
        "is",
        "let",
        "lambda",
        "new",
        "nil",
        "none",
        "not",
        "null",
        "or",
        "package",
        "pass",
        "private",
        "protected",
        "public",
        "raise",
        "return",
        "self",
        "static",
        "struct",
        "super",
        "switch",
        "this",
        "throw",
        "throws",
        "true",
        "try",
        "type",
        "var",
        "void",
        "while",
        "with",
        "yield",
    }
)


def surface_of(text: str) -> tuple[frozenset[str], frozenset[str], float]:
    """``(clear names, pseudonyms, clear-name token share)`` of one payload's text.

    A clear name is a word of three or more characters that is neither a pseudonym, a placeholder
    nor a common keyword: at L2 and above what the allow-list kept as public API, at L1 every
    name. Only counts leave the attestation; the names themselves are never returned beyond it.
    """
    words = _WORD.findall(_PLACEHOLDER.sub(" ", text))
    pseudonyms = frozenset(w for w in words if _PSEUDONYM.match(w))
    clear = [w for w in words if len(w) >= 3 and w not in pseudonyms and w.lower() not in _COMMON]
    return frozenset(clear), pseudonyms, (len(clear) / len(words) if words else 0.0)


def count_words(count: int, word: str, plural: str | None = None) -> str:
    """``"0 occurrences"``, ``"1 occurrence"``: a count with its noun, for display."""
    return f"{count} {word if count == 1 else plural or word + 's'}"


def _ledger_component(chain_ok: bool | None) -> ScoreComponent:
    if chain_ok is None:
        return ScoreComponent(
            name="ledger_integrity",
            value=None,
            raw="no ledger entry to verify",
            kind="not_computed",
            basis="hash-chain verification",
        )
    return ScoreComponent(
        name="ledger_integrity",
        value=100.0 if chain_ok else 0.0,
        raw="verified" if chain_ok else "BROKEN",
        kind="measured",
        basis="hash-chain verification",
    )


def _components(inputs: ScoreInputs) -> tuple[list[ScoreComponent], bool]:
    """Every component, and whether the disclosed share is over its ceiling."""
    parts: list[ScoreComponent] = []
    if inputs.payload_levels:
        weakest = min(inputs.payload_levels)
        level = float(LEVEL_POINTS[weakest])
        raw = weakest.value
    else:
        level, raw = 100.0, "no payload"
    parts.append(
        ScoreComponent(
            name="level_strength",
            value=level,
            raw=raw,
            kind="indicative",
            basis="weakest level in use; a level is a policy, not a proof",
        )
    )
    disclosure = max(0.0, 100.0 - 4.0 * inputs.repo_pct)
    parts.append(
        ScoreComponent(
            name="disclosure_volume",
            value=round(disclosure, 1),
            raw=f"{inputs.repo_pct:.2f}% of repository lines",
            kind="measured",
            basis="union of disclosed lines over inventory lines",
        )
    )
    if not inputs.payload_levels:
        residual, raw = 100.0, "no payload to search"
    elif inputs.residual_checked:
        residual = 100.0 if inputs.residual_occurrences == 0 else 0.0
        raw = count_words(inputs.residual_occurrences, "occurrence")
    else:
        residual, raw = 50.0, "not checked"
    parts.append(
        ScoreComponent(
            name="residual_terms",
            value=residual,
            raw=raw,
            kind="measured",
            basis="verbatim search of ledger payloads for configured terms",
        )
    )
    shared = inputs.tokens_shared / inputs.tokens_total if inputs.tokens_total else 0.0
    parts.append(
        ScoreComponent(
            name="linkability",
            value=round(100.0 * (1 - shared), 1),
            raw=(
                f"{inputs.tokens_shared} of {inputs.tokens_total} placeholders shared"
                if inputs.tokens_total
                else "no placeholders to link"
            ),
            kind="measured",
            basis="placeholder tokens appearing in 2+ payloads",
        )
    )
    over = inputs.budget_ceiling_pct < 100.0 and inputs.repo_pct > inputs.budget_ceiling_pct
    if inputs.budget_ceiling_pct < 100.0:
        used = min(100.0, inputs.repo_pct / inputs.budget_ceiling_pct * 100.0)
        parts.append(
            ScoreComponent(
                name="budget_usage",
                value=round(100.0 - used, 1),
                raw=f"{used:.0f}% of the {inputs.budget_ceiling_pct:g}% ceiling",
                kind="measured",
                basis="aggregation budget",
            )
        )
    else:
        parts.append(
            ScoreComponent(
                name="budget_usage",
                value=None,
                raw="no ceiling configured",
                kind="not_computed",
                basis="privacy.egress.aggregation_budget_pct",
            )
        )
    parts.append(_ledger_component(inputs.chain_ok))
    applied = sorted(inputs.placeholders_by_subtype, key=lambda item: (-item[1], item[0]))
    parts.append(
        ScoreComponent(
            name="placeholders_applied",
            value=None,
            raw=", ".join(f"{kind} {count}" for kind, count in applied) or "none",
            unit="count",
            kind="measured",
            basis="placeholders written into the recorded payloads, by subtype",
        )
    )
    parts.append(
        ScoreComponent(
            name="public_surface",
            value=None,
            raw=(
                f"{count_words(inputs.clear_names, 'name')} in clear, "
                f"{100.0 * inputs.clear_token_share:.1f}% of payload tokens"
            ),
            unit="count",
            kind="indicative",
            basis="names kept as public API; a set of libraries can fingerprint a stack",
        )
    )
    if inputs.naming_cooccurrence is None:
        parts.append(
            ScoreComponent(
                name="naming_channel_index",
                value=None,
                raw="no pseudonym in any payload",
                kind="not_computed",
                basis="needs at least one pseudonymised payload",
            )
        )
    else:
        index = min(1.0, max(0.0, inputs.naming_cooccurrence / NAMING_SATURATION))
        parts.append(
            ScoreComponent(
                name="naming_channel_index",
                value=round(100.0 * (1.0 - index), 1),
                raw=f"index {index:.2f}",
                kind="indicative",
                basis=(
                    "mean distinct public names beside each pseudonym, over "
                    f"{NAMING_SATURATION:g}; not an identifier-recovery rate, which the "
                    "leakage harness measures"
                ),
            )
        )
    parts.extend(
        ScoreComponent(
            name=name,
            value=None,
            raw="leakage harness",
            kind="not_computed",
            basis=f"needs an attacker model: {meaning}",
        )
        for name, meaning in HARNESS_METRICS.items()
    )
    return parts, over


def compute_privacy_score(inputs: ScoreInputs) -> PrivacyScore:
    """Compute the components and the summary score from ``inputs``."""
    parts, over = _components(inputs)
    values = {c.name: c.value for c in parts}
    total = sum(weight * float(values[name] or 0.0) for name, weight in WEIGHTS.items())
    score = round(total)
    caps: list[str] = []
    if inputs.residual_checked and inputs.residual_occurrences:
        score, caps = min(score, 40), [*caps, "residual term found (cap 40)"]
    if inputs.chain_ok is None:
        caps.append("no ledger entry to verify (no score)")
        return PrivacyScore(score=None, components=tuple(parts), caps=tuple(caps))
    if inputs.chain_ok is False:
        score, caps = min(score, 50), [*caps, "ledger chain broken (cap 50)"]
    if over:
        score, caps = min(score, 60), [*caps, "aggregation budget exceeded (cap 60)"]
    return PrivacyScore(score=max(0, min(100, score)), components=tuple(parts), caps=tuple(caps))
