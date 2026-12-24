"""Measure for how many findings of three public projects no code can be shown to a model.

Usage::

    uv run python tools/research/review_reach.py [--archives DIR] [--out DIR]

Each project is a published open-source application, pinned by commit and by the digest of its
archive. It is scanned as a client would scan it, with the default settings, at L1, L2 and L3 and
with the offline ``mock`` provider, so nothing is sent and no code of the project is run. What is
counted is what the scan itself records: the findings with code, how many of them reached the
provider, and for each other one the reason.

``--archives`` names a directory that holds the archives; without it they are downloaded from GitHub
into the evaluation cache. The results hold counts only, no source text.
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, Final, NamedTuple

from codekavach.config import Settings
from codekavach.config.loader import load_settings
from codekavach.core.models import Candidate
from codekavach.core.models.enums import Language
from codekavach.core.notices import SETTLED, reason_words
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.eval.datasets.cache import ensure
from codekavach.eval.datasets.registry import DatasetArtefact, DatasetSpec
from codekavach.eval.intervals import proportion, rate_text
from codekavach.eval.provenance import provenance, provenance_line
from codekavach.eval.scanrun import EVAL_SALT_HEX, PASSPHRASE_VARIABLE, unlocked
from codekavach.privacy.restore.models import RestoredVerdict
from codekavach.risk.stage import WITHOUT_CODE

ROOT: Final = Path(__file__).resolve().parents[2]
TARGET: Final = ROOT / "docs" / "research" / "results" / "public-projects"
LEVELS: Final = ("L1", "L2", "L3")
NO_LIMIT: Final = 10_000  # reviews: a limit of the budget is no limit of what can be shown


class Project(NamedTuple):
    """A public application: where it is, the commit, its licence and the digest of its archive."""

    name: str
    repository: str
    commit: str
    licence: str
    languages: tuple[Language, ...]
    size_bytes: int
    sha256: str

    def spec(self) -> DatasetSpec:
        """The pinned corpus the evaluation cache fetches, verifies and unpacks."""
        folder = f"{self.repository.rsplit('/', 1)[-1]}-{self.commit}"
        return DatasetSpec(
            id=f"project-{self.name}",
            title=self.name,
            languages=self.languages,
            spdx_licence=self.licence,
            distribution="fetch",
            homepage=self.repository,
            artefacts=(
                DatasetArtefact(
                    url=f"{self.repository}/archive/{self.commit}.tar.gz",
                    sha256=self.sha256,
                    size_bytes=self.size_bytes,
                    member_prefix=folder,
                ),
            ),
            public_code=True,
            paired=False,
            synthetic=False,
            has_vulnerability_truth=False,
            adapter="none",
        )


PROJECTS: Final = (
    Project(
        "healthchecks",
        "https://github.com/healthchecks/healthchecks",
        # pragma: allowlist nextline secret
        "54c16e9243a4e43a695ca24b1d547f266aa7fe17",
        "BSD-3-Clause",
        (Language.PYTHON,),
        5351021,
        # pragma: allowlist nextline secret
        "27ae10276843a2849c60cb01c0453820fe41b0240b64e79fc4a7a1ea6b8c1bf6",
    ),
    Project(
        "thelounge",
        "https://github.com/thelounge/thelounge",
        # pragma: allowlist nextline secret
        "c28b5bc746d0fef48fdb27bdc126dd9a4c3d95a1",
        "MIT",
        (Language.TYPESCRIPT,),
        573919,
        # pragma: allowlist nextline secret
        "832f148116b2440a08552307d1f9b3888e3625920badbc109edfa6951b28f117",
    ),
    Project(
        "spring-petclinic",
        "https://github.com/spring-projects/spring-petclinic",
        # pragma: allowlist nextline secret
        "3be767b4d6ebde5e331302c546d31a3e6884737c",
        "Apache-2.0",
        (Language.JAVA,),
        465374,
        # pragma: allowlist nextline secret
        "1ac44a6cf8cfe07c7e2b7682a5eb0a5de4d75fc4c5a50c1ea9481953ac0e21e2",
    ),
)


def form_of(candidate: Candidate) -> str:
    """The kind of file a finding is in: its extension, or its name when it has none."""
    path = PurePosixPath(candidate.locations[0].path)
    return path.suffix.removeprefix(".").lower() or path.name


def reach(
    candidates: Iterable[Candidate], failures: Mapping[str, str], reviewed: Iterable[str]
) -> dict[str, Any]:
    """How many findings with code reached the provider, and why each other one did not."""
    seen = frozenset(reviewed)
    code = [
        each
        for each in candidates
        if each.kind not in WITHOUT_CODE and failures.get(str(each.id)) not in SETTLED
    ]
    reasons: dict[str, Counter[str]] = defaultdict(Counter)
    for each in code:
        if str(each.id) not in seen:
            reasons[failures.get(str(each.id), "no_answer")][form_of(each)] += 1
    blocked = sum(forms.total() for forms in reasons.values())
    return {
        "findings": len(code),
        "forms": dict(sorted(Counter(map(form_of, code)).items())),
        "blocked": proportion(blocked, len(code)),
        "reasons": {
            reason: dict(sorted(forms.items())) for reason, forms in sorted(reasons.items())
        },
    }


def measure(source: Path, level: str) -> dict[str, Any]:
    """Scan ``source`` at ``level`` with the default settings and count what could be shown."""
    with tempfile.TemporaryDirectory(prefix="kavach-reach-") as room:
        target = Path(room, source.name)  # a scan leaves its state, and the next is a new one
        shutil.copytree(source, target, symlinks=True)
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": room,
            "CODEKAVACH_HOME": str(Path(room, "home")),
            "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
            "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
        }
        overrides: dict[str, object] = {
            "privacy": {"level": level},
            "llm": {
                "default_provider": "mock",
                "tasks": ["triage"],
                "verify": "off",
                "review_limit": NO_LIMIT,
                "defence": {"max_candidates_per_scan": NO_LIMIT},
            },
        }
        with unlocked(secrets.token_hex(24)):
            loaded = load_settings(target=target, env=env, cli_overrides=overrides)
            outcome = run_scan(loaded, str(target), salt=ScanSalt.from_hex(EVAL_SALT_HEX))
        store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
        verdicts = store.get_list(keys.VERDICTS_RESTORED, RestoredVerdict)
        return reach(
            store.get_list(keys.CANDIDATES, Candidate),
            {str(item.item_id): item.error_code for item in outcome.result.item_failures},
            (str(each.candidate_id) for each in verdicts if not each.verdict_dropped),
        )


def markdown(results: Mapping[str, Any]) -> str:
    """The results as a page that says what was counted."""
    lines = [
        "# Findings that could not be shown to a model, in three public projects",
        "",
        "Each project was scanned with the default settings and the offline `mock` provider. "
        "Nothing was sent. *Findings* are those with code: a secret and a vulnerable dependency "
        "have none to show and are not counted. *Blocked* are those of which nothing would have "
        "left, with the 95% interval; each keeps its rating from the analysis alone.",
        "",
        provenance_line(results["provenance"]),
        "",
        "| Project | Level | Findings | Blocked |",
        "| --- | --- | ---: | --- |",
    ]
    why = []
    for name, project in results["projects"].items():
        for level, entry in project["levels"].items():
            lines.append(
                f"| {name} | {level} | {entry['findings']} | {rate_text(entry['blocked'])} |"
            )
            why += [
                f"| {name} | {level} | {reason_words(reason)} | `{reason}` | "
                f"{sum(forms.values())} | {', '.join(f'{form} {n}' for form, n in forms.items())} |"
                for reason, forms in entry["reasons"].items()
            ]
    lines += ["", "## Why they were blocked", ""]
    if why:
        lines += [
            "| Project | Level | Reason | Code | Findings | Files |",
            "| --- | --- | --- | --- | ---: | --- |",
            *why,
        ]
    else:
        lines.append("None was blocked.")
    lines += [
        "",
        "## The projects",
        "",
        "| Project | Commit | Licence | Findings by kind of file |",
        "| --- | --- | --- | --- |",
    ]
    for name, project in results["projects"].items():
        first = next(iter(project["levels"].values()))
        forms = ", ".join(f"{form} {n}" for form, n in first["forms"].items()) or "none"
        lines.append(
            f"| [{name}]({project['homepage']}) | `{project['commit'][:12]}` | "
            f"{project['licence']} | {forms} |"
        )
    return "\n".join([*lines, ""])


def run(projects: Sequence[Project], out: Path, archives: Path | None = None) -> dict[str, Any]:
    """Measure ``projects`` and write ``results.json`` and ``summary.md`` to ``out``."""
    evaluation: dict[str, Any] = {
        "allow_download": archives is None,
        "offline_only": archives is not None,
        "download_hosts": ["github.com", "codeload.github.com"],
    }
    found: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="kavach-projects-") as room:
        if archives is not None:
            evaluation["cache_dir"] = room
            for project in projects:
                place = Path(room, f"project-{project.name}", "downloads")
                place.mkdir(parents=True)
                source = archives / f"{project.commit}.tar.gz"
                (place / source.name).write_bytes(source.read_bytes())
        settings = Settings.model_validate({"eval": evaluation})
        for project in projects:
            corpus = ensure(project.spec(), settings=settings)
            found[project.name] = {
                "homepage": project.repository,
                "commit": project.commit,
                "licence": project.licence,
                "levels": {level: measure(corpus.path, level) for level in LEVELS},
            }
    block = provenance(
        "python tools/research/review_reach.py", seeds={"scan_salt": "fixed evaluation salt"}
    )
    block["dataset_sha256"] = hashlib.sha256(
        "".join(project.sha256 for project in projects).encode("ascii")
    ).hexdigest()
    results = {
        "schema_version": "1",
        "kind": "review_reach",
        "projects": found,
        "provenance": block,
    }
    out.mkdir(parents=True, exist_ok=True)
    text = json.dumps(results, indent=2, sort_keys=True) + "\n"
    (out / "results.json").write_text(text, encoding="utf-8")
    (out / "summary.md").write_text(markdown(results), encoding="utf-8")
    return results


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archives", type=Path, help="a directory with <commit>.tar.gz files")
    parser.add_argument("--out", type=Path, default=TARGET)
    arguments = parser.parse_args(argv)
    run(PROJECTS, arguments.out, arguments.archives)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
