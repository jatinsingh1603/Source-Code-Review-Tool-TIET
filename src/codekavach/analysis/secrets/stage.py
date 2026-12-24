"""``AnalyseSecretsStage``: hard-coded credentials as masked CWE-798 candidates (E19, issue 236).

The privacy layer's secret detectors (provider patterns, credential assignments, entropy) find the
values; this stage turns each hit into a ``Candidate`` that says *what* was found and *where*,
never *what it was*. The value is read once to derive a masked preview and its entropy and is then
dropped: it is not stored in the candidate, its properties, its message or its fingerprint (the
fingerprint hashes the line with the value replaced by its type, so a rotated credential keeps its
identity for baselines).

Verification-free: nothing here contacts a provider to test whether a credential is live.

Every file that ingest read is searched, but for third-party directories. A minified script is full
of strings that look random, so in one only the detectors that know what they found count.

``CODEKAVACH_SECRETS_HISTORY=1`` also scans the added lines of the repository's history
(``history.py``). Candidates carry ``engine="codekavach-secrets"`` and ``rule_id="secret.<type>"``.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from codekavach.config.keys import is_secret_ref
from codekavach.config.models.root import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, Confidence, Language, Location, RawCode, Severity
from codekavach.core.models.enums import CandidateKind
from codekavach.core.models.fingerprint import FingerprintParts, fingerprint_fields, snippet_hash
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.stage import StageCategory
from codekavach.ingest.models import SourceFile, is_bundle
from codekavach.privacy.detect.build import reporting_registry
from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.detect.secrets.entropy import shannon_entropy

SECRETS_ENGINE: Final = "codekavach-secrets"
_ENTROPY: Final = "high_entropy_string"
HISTORY_ENV: Final = "CODEKAVACH_SECRETS_HISTORY"
_log = get_logger("codekavach.analysis.secrets")

# Severity by what the secret gives an attacker (the CVSS of a secret finding follows it):
# a private key or a cloud or payment secret is full access, a scoped token is serious, a public
# identifier (a Razorpay key id is shipped to browsers by design) is only a lead.
_CRITICAL_SUBTYPES: Final = frozenset(
    {
        "private_key_block",
        "ssh_private_key",
        "aws_secret_key",
        "gcp_service_account_key",
        "azure_storage_connection_string",
        "azure_client_secret",
        "stripe_secret_key",
        "razorpay_key_secret",
        "paytm_merchant_key",
        "connection_string",
    }
)
_HIGH_SUBTYPES: Final = frozenset(
    {
        "aws_access_key",
        "gcp_api_key",
        "github_token",
        "slack_token",
        "slack_webhook",
        "stripe_restricted_key",
        "jwt",
        "basic_auth_url",
        "npm_token",
        "pypi_token",
        "docker_registry_auth",
        "twilio_api_key",
        "sendgrid_api_key",
        "anthropic_api_key",
        "gitlab_token",
        "huggingface_token",
        "openai_api_key",
        "vault_token",
    }
)
_PUBLIC_SUBTYPES: Final = frozenset({"razorpay_key_id"})


def searches_history(settings: Settings) -> bool:
    """Whether a scan also reads the added lines of past commits."""
    return settings.secrets.history or os.environ.get(HISTORY_ENV) == "1"


def mask_preview(value: str) -> str:
    """A preview that cannot reconstruct ``value``: two leading characters and the length."""
    if len(value) < 12:
        return f"{'*' * 4} ({len(value)} chars)"
    return f"{value[:2]}{'*' * 6} ({len(value)} chars)"


def severity_for(subtype: str, confidence: Confidence) -> Severity:
    """The severity of one secret from its type and the detector's confidence.

    Live private keys and cloud or payment secrets are critical, provider tokens high, public
    identifiers low; generic and entropy-only hits are medium, low when the detector is unsure.
    A low-confidence provider match is one step lower than its type.
    """
    if subtype in _PUBLIC_SUBTYPES:
        return Severity.LOW
    unsure = confidence < Confidence.MEDIUM
    if subtype in _CRITICAL_SUBTYPES:
        return Severity.HIGH if unsure else Severity.CRITICAL
    if subtype in _HIGH_SUBTYPES:
        return Severity.MEDIUM if unsure else Severity.HIGH
    return Severity.LOW if unsure else Severity.MEDIUM


_WORDS: Final = {
    "aws": "AWS", "gcp": "GCP", "api": "API", "id": "ID", "jwt": "JWT", "npm": "npm",
    "pypi": "PyPI", "ssh": "SSH", "github": "GitHub", "slack": "Slack", "stripe": "Stripe",
    "google": "Google", "azure": "Azure", "razorpay": "Razorpay", "paytm": "Paytm",
    "sendgrid": "SendGrid", "twilio": "Twilio", "openai": "OpenAI", "anthropic": "Anthropic",
    "gitlab": "GitLab", "huggingface": "Hugging Face", "vault": "Vault",
}  # fmt: skip


def subtype_words(subtype: str) -> str:
    """``aws_access_key`` as ``AWS access key``: a detector subtype in words for a title."""
    words = [_WORDS.get(part, part) for part in subtype.split("_") if part]
    if subtype == "private_key_block":
        words = ["private", "key"]
    if subtype == "jwt":
        return "JSON Web Token"
    return " ".join(words) or "secret"


def secret_title(subtype: str) -> str:
    """``Hard-coded credential: AWS access key``; a generic hit is just a hard-coded credential."""
    if subtype in {"generic_credential", ""}:
        return "Hard-coded credential"
    return f"Hard-coded credential: {subtype_words(subtype)}"


def cwes_for(subtype: str) -> tuple[int, ...]:
    """CWE-798 for every secret; private keys also CWE-321."""
    return (798, 321) if subtype == "private_key_block" else (798,)


@dataclass
class SecretHit:
    """One masked hit; built from derived facts only, so it holds no value."""

    subtype: str
    confidence: Confidence
    detector: str
    line: int
    end_line: int
    column: int
    preview: str
    entropy: float
    length: int
    masked_line: str


def hits_in(
    text: str, path: str, language: Language, settings: Settings, registry: DetectorRegistry
) -> list[SecretHit]:
    """The masked hits of ``text``; the values exist only inside this function."""
    spans = detect_all(
        RawCode(text), path=path, language=language, settings=settings, registry=registry
    )
    data = text.encode("utf-8", errors="surrogatepass")
    hits: list[SecretHit] = []
    for span in spans:
        if span.kind.value != "SECRET":
            continue
        value = data[span.start_byte : span.end_byte].decode("utf-8", errors="replace")
        if is_secret_ref(value):
            # ``env:NAME``, ``keyring:...`` or ``file:/path`` names where a key is kept (the
            # configuration's own reference syntax, as in the starter file); it is not a key.
            continue
        line = data.count(b"\n", 0, span.start_byte) + 1
        line_start = data.rfind(b"\n", 0, span.start_byte) + 1
        line_end = data.find(b"\n", span.end_byte)
        line_end = len(data) if line_end < 0 else line_end
        before = data[line_start : span.start_byte].decode("utf-8", errors="replace")
        after = data[span.end_byte : line_end].decode("utf-8", errors="replace")
        hits.append(
            SecretHit(
                subtype=span.subtype,
                confidence=span.confidence,
                detector=span.detector,
                line=line,
                end_line=line + value.count("\n"),
                column=len(before) + 1,
                preview=mask_preview(value),
                entropy=round(shannon_entropy(value), 2),
                length=len(value),
                masked_line=f"{before}<SECRET:{span.subtype}>{after}",
            )
        )
    return hits


def candidates_for(
    path: str,
    language: Language,
    hits: list[SecretHit],
    *,
    extra: tuple[tuple[str, str], ...] = (),
    rule_suffix: str = "",
) -> list[Candidate]:
    """Candidates for one file's (or commit's) hits."""
    parts = [
        FingerprintParts(
            engine=SECRETS_ENGINE,
            rule_id=f"secret.{hit.subtype}{rule_suffix}",
            path=path,
            snippet_hash=snippet_hash([hit.masked_line]),
            start_line=hit.line,
        )
        for hit in hits
    ]
    found: list[Candidate] = []
    for hit, identity in zip(hits, fingerprint_fields(parts), strict=True):
        if hit.end_line == hit.line:
            location = Location(
                path=path,
                start_line=hit.line,
                end_line=hit.line,
                start_col=hit.column,
                end_col=hit.column + 1,
            )
        else:
            location = Location(path=path, start_line=hit.line, end_line=hit.end_line)
        found.append(
            Candidate.create(
                rule_id=f"secret.{hit.subtype}{rule_suffix}",
                engine=SECRETS_ENGINE,
                engine_version="1",
                cwe=cwes_for(hit.subtype),
                locations=(location,),
                engine_severity=severity_for(hit.subtype, hit.confidence),
                engine_confidence=hit.confidence,
                **identity,
                kind=CandidateKind.SECRET,
                language=language,
                message=(
                    f"{secret_title(hit.subtype)} "
                    f"(masked preview {hit.preview}, entropy {hit.entropy} bits per character)."
                ),
                properties=(
                    ("secret.type", hit.subtype),
                    ("secret.preview", hit.preview),
                    ("secret.entropy", str(hit.entropy)),
                    ("secret.length", str(hit.length)),
                    ("secret.detector", hit.detector),
                    *extra,
                ),
            )
        )
    return found


def secret_registry() -> DetectorRegistry:
    """The built-in secret detectors that find a credential (no PII, no domain terms)."""
    return reporting_registry()


class AnalyseSecretsStage:
    """Reports every detected hard-coded credential as a masked candidate."""

    name = "analyse-secrets"
    version = "3"
    requires = frozenset({keys.FILES})
    provides = frozenset({keys.CANDIDATES_RAW})
    category = StageCategory.ANALYSE
    # With ``secrets.history`` it reads the git history, which grows while the files stay the same.
    cacheable = False

    def run(self, ctx: RunContext) -> None:
        """Publish this stage's part of ``candidates.raw``."""
        if not ctx.config.engines.native.secrets:
            ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, [])
            return
        registry = secret_registry()
        files = sorted(ctx.artefacts.get_list(keys.FILES, SourceFile), key=lambda f: f.path)
        found: list[Candidate] = []
        for done, file in enumerate(files, start=1):
            ctx.check_cancelled()
            if file.is_vendored:
                continue
            try:
                raw = (ctx.source_root / file.path).read_bytes()
            except OSError:
                ctx.fail_item(f"file:{file.sha256[:16]}", "unreadable")
                continue
            if b"\x00" in raw[:4096]:
                continue
            text = raw.decode(file.encoding or "utf-8", errors="replace")
            try:
                hits = hits_in(text, file.path, file.language, ctx.config, registry)
            except Exception:  # noqa: BLE001 - one file must not lose the others
                _log.warning("secrets_file_failed", file=file.sha256[:16])
                ctx.fail_item(f"file:{file.sha256[:16]}", "detector_failed")
                continue
            if is_bundle(file):
                hits = [hit for hit in hits if hit.subtype != _ENTROPY]
            found.extend(candidates_for(file.path, file.language, hits))
            if done % 100 == 0:
                ctx.emit_progress(done, len(files), "files")
        if searches_history(ctx.config):
            from codekavach.analysis.secrets.history import scan_history  # noqa: PLC0415

            found.extend(
                scan_history(
                    Path(ctx.source_root),
                    ctx.config,
                    registry,
                    max_commits=ctx.config.secrets.history_max_commits,
                )
            )
        ctx.emit_progress(len(files), len(files), "files")
        ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, found)
