"""The ``[eval]`` section: where evaluation corpora are cached and whether any may be fetched.

Owning epic: E36 (section conventions: E03); consumed by ``codekavach.eval.datasets``.

Every key is inert by default: no cache directory is created until one is named, nothing is ever
downloaded, and a corpus that is not already on disk is refused with a message naming the
setting. The download keys are restricted, so an untrusted project configuration cannot turn a
scan of that project into a fetch from a host it chose. ``allow_remote_attacker`` is restricted as
well: a model attack sends the payloads of a scan a second time, to be read by an adversary.
"""

from pathlib import Path

from pydantic import Field

from codekavach.config.models.base import SectionModel, StrList, restricted


class EvalSettings(SectionModel):
    """Evaluation corpora."""

    cache_dir: Path | None = Field(
        default=None,
        description="Directory of verified corpora; unset uses the user cache directory.",
    )
    allow_download: bool = Field(
        default=False,
        description="Allow fetching a registered corpus; off refuses every download.",
        json_schema_extra=restricted(),
    )
    download_hosts: StrList = Field(
        default_factory=list,
        description="Hosts a corpus may be fetched from; empty refuses every host.",
        json_schema_extra=restricted(),
    )
    offline_only: bool = Field(
        default=True,
        description="Use only corpora already on disk, even when downloads are allowed.",
        json_schema_extra=restricted(),
    )
    allow_remote_attacker: bool = Field(
        default=False,
        description="Allow a remote provider as the attacker of `eval leakage`, on synthetic or "
        "registered public code only.",
        json_schema_extra=restricted(),
    )
    attacker_max_calls: int = Field(
        default=200,
        ge=1,
        description="Requests one model attack may make at one level; the rest goes unasked.",
    )
    attacker_max_tokens: int = Field(
        default=2_000_000,
        ge=1,
        description="Estimated tokens one model attack may use at one level.",
    )
