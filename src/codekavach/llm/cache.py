"""LLM cache: answers to sanitised payloads, keyed by what determines the answer (E22-03).

Owning epic: E22 to E24. Normative layout: docs/ARCHITECTURE.md section 3.

A question about the same payload may be asked again: in a resumed scan, or in a later scan that
keeps its salt (``privacy.pseudonym.link_mode = per_engagement``), whose payloads are then the same
(I5). The cache answers it from disk instead: no egress, no ledger entry, no tokens. The key is
SHA-256 over the provider entry and its kind, the whole address, the model, the account of the
credential, the task, the prompt version and hash, the schema of the answer, the payload hash, the
facts stated beside the payload, the variant hash, the request settings and the sample index, so
changing any of them is a miss. The address counts as a whole because one host can serve several
model servers, projects or tenants by port or path. The entry counts because each of
``llm.consensus_models`` has to give an answer of its own. The payload hash covers the code alone:
two rules that flag the same function ask different questions about it. The variant hash covers what
a request says beyond the payload (the review perspective, the earlier answer a follow-up task
builds on, and the notice that no further context is available), so two requests about one payload
that ask different things never share an answer. The request settings are those that can change an
accepted answer: temperature, effort and structured-output mode. Exact and coarse placeholder labels
(``privacy.redact.label_detail``) are kept apart too.

**Whose answers.** The key also holds the scope of the scan's ``AnswerSeal``, which stands for the
salt of its pseudonyms: an answer is never served to a scan with another salt.

**What is stored** is the provider's response body for a 2xx answer that parsed as a verdict: text
in pseudonym space, the same class of data as the payload bodies of the ledger, and it is encrypted
like them. It lives in the state directory (``<state>/llm-cache``), next to the vault whose
salt produced the pseudonyms, with owner-only permissions. A failed, refused or unparseable
answer is never cached, and neither is one the output defence rejects: ``ManagedSession`` holds an
answer back until the reviewer accepts it.

**How long.** An answer older than ``llm.cache_ttl_days`` is not served, and the file is deleted;
``core.store.admin`` deletes those that nothing asks for again.
"""

import contextlib
import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import astuple, dataclass, field
from pathlib import Path
from typing import Final

from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.store.layout import StateLayoutError, atomic_write_bytes
from codekavach.privacy.egress.answers import AnswerSeal

SECONDS_PER_DAY: Final = 86_400
DEFAULT_TTL_DAYS: Final = 30
_VERSION: Final = 5


@dataclass(frozen=True, slots=True)
class CacheKey:
    """The inputs that determine an answer."""

    kind: str
    url: str
    model: str
    task: str
    prompt_version: str
    prompt_hash: str
    payload_hash: str
    provider: str = ""  # the id of the settings entry
    facts: str = ""  # what the prompt states beside the payload (``facts_digest``)
    sample: int = 0
    variant: str = ""
    labels: str = ""  # how much a placeholder says (``privacy.redact.label_detail``)
    settings: str = ""  # the request settings that can change an answer (``settings_key``)
    schema: str = ""  # the digest of the schema the answer had to follow
    # whose credential asked: a digest, never the key
    account: str = field(default="", repr=False)
    scope: str = ""  # whose pseudonyms the payload has (``AnswerSeal.scope``)

    @property
    def digest(self) -> str:
        """The file name of the entry."""
        material = json.dumps([_VERSION, *astuple(self)], separators=(",", ":"))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()


def facts_digest(payload: SanitisedPayload) -> str:
    """What a prompt states about ``payload`` besides its text: the rule, the CWE and so on."""
    facts = None if payload.facts is None else payload.facts.model_dump(mode="json")
    material = json.dumps([payload.level.value, facts], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class CachedResponse:
    """A stored answer."""

    status: int
    body: bytes


class ResponseCache:
    """Answers on disk below ``directory``, one file per key.

    ``seal`` encrypts them; without one they are readable, as with
    ``privacy.egress.encrypt_at_rest = false``.
    """

    def __init__(
        self,
        directory: Path,
        seal: AnswerSeal | None = None,
        *,
        ttl_days: int = DEFAULT_TTL_DAYS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._dir = directory
        self._seal = seal or AnswerSeal("", None)
        self._ttl = ttl_days * SECONDS_PER_DAY
        self._clock = clock
        self.hits = 0
        self.misses = 0

    @property
    def scope(self) -> str:
        """Whose answers this cache serves; part of every key."""
        return self._seal.scope

    def _path(self, digest: str) -> Path:
        return self._dir / digest[:2] / digest

    def get(self, key: CacheKey) -> CachedResponse | None:
        """The stored answer for ``key``, or ``None``; an old or unreadable entry is a miss."""
        digest = key.digest
        path = self._path(digest)
        found = None
        try:
            opened = self._seal.open(digest, path.read_bytes())
            document = json.loads(opened) if opened is not None else {}
            if 0 <= self._clock() - float(document["at"]) < self._ttl:
                found = CachedResponse(int(document["status"]), document["body"].encode("utf-8"))
            else:
                path.unlink(missing_ok=True)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            found = None
        self.hits += found is not None
        self.misses += found is None
        return found

    def put(self, key: CacheKey, status: int, body: bytes) -> None:
        """Store an answer; a failure to write is ignored (the cache is an optimisation)."""
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return
        entry = {"at": round(self._clock(), 3), "status": status, "body": text}
        document = json.dumps(entry, separators=(",", ":")).encode("utf-8")
        digest = key.digest
        with contextlib.suppress(OSError, StateLayoutError):
            atomic_write_bytes(self._path(digest), self._seal.seal(digest, document))
