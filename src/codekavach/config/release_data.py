"""The data files that ship with a release, and what to say when one is missing.

Owning epic: E22 (used by E05, E29 and E32).

They are found next to the code, or in the directory that ``CODEKAVACH_DATA_DIR`` names. Such a
directory replaces the whole of ``data/``: a file it lacks is missing, not taken from the release,
so that an operator who pins the tables of an audit cannot get others without noticing.
"""

import os
from pathlib import Path
from typing import Final

from codekavach.config.errors import ConfigError, ConfigErrorCode

DATA_DIR_ENV: Final = "CODEKAVACH_DATA_DIR"
PROVIDER_TERMS: Final = "llm/providers.yaml"
RELEASE_FILES: Final = (
    "SOURCES.yaml",
    "compliance/controls.yaml",
    "cwe/assignments.yaml",
    "cwe/catalogue.yaml",
    "cwe/families.yaml",
    "cwe/mitre.json",
    PROVIDER_TERMS,
    "standards/cwe-kev-top10.yaml",
    "standards/opencre.yaml",
    "standards/owasp-api-top10.yaml",
    "standards/owasp-bla-top10.yaml",
    "standards/owasp-cicd-top10.yaml",
    "standards/owasp-llm-top10.yaml",
    "standards/owasp-masvs.yaml",
    "standards/owasp-mobile-top10.yaml",
    "standards/owasp-proactive-controls.yaml",
    "standards/owasp-wstg.yaml",
    "standards/sei-cert.yaml",
    "taxonomy/owasp-asvs.yaml",
    "taxonomy/owasp-top10-2021.yaml",
    "taxonomy/owasp-top10-2025.yaml",
)
"""What a scan, its report and the server read; ``cwe/research-view.yaml`` is for evaluations."""


def data_file(name: str) -> Path:
    """The file ``name`` of the release: in ``$CODEKAVACH_DATA_DIR``, else beside the code."""
    override = os.environ.get(DATA_DIR_ENV)
    if override:
        return Path(override) / name
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "data" / name
        if candidate.is_file():
            return candidate
    return here.parents[3] / "data" / name


def missing_files() -> tuple[str, ...]:
    """The files of ``RELEASE_FILES`` that are not there."""
    return tuple(name for name in RELEASE_FILES if not data_file(name).is_file())


def missing_message(names: tuple[str, ...]) -> tuple[str, str]:
    """The sentence and the hint for files that are not there."""
    listed, files = ", ".join(names), "file" if len(names) == 1 else "files"
    if os.environ.get(DATA_DIR_ENV):
        return (
            f"the directory that {DATA_DIR_ENV} names lacks the data {files} {listed}",
            f"copy the missing {files} from data/ of this release into it, or unset {DATA_DIR_ENV}",
        )
    return (
        f"this installation lacks the data {files} {listed}",
        "this installation of CodeKavach is incomplete; install the release again",
    )


def read_data_file(name: str) -> str:
    """The text of ``name``.

    Raises:
        ConfigError: CK-CFG-005, naming the file, when it is missing or cannot be read.
    """
    try:
        return data_file(name).read_text(encoding="utf-8")
    except FileNotFoundError:
        message, hint = missing_message((name,))
    except (OSError, ValueError):
        message, hint = f"the data file {name} cannot be read", "check its owner and its mode"
    raise ConfigError.single(ConfigErrorCode.CK_CFG_005, message, hint=hint)
