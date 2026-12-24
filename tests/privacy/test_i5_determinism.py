"""I5 across processes: the same salt gives byte-identical payloads, another salt does not (#256).

``test_pseudonym_determinism.py`` proves the pseudonymiser's own determinism in one process. This
module runs the whole pipeline twice in two separate interpreters on the same fixture and the same
salt, and once more with another salt, and compares the payloads the scans prepared.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SALT_A = "5e" * 32  # pragma: allowlist secret
SALT_B = "a7" * 32  # pragma: allowlist secret

_SCRIPT = """
import hashlib, json, logging, sys
logging.disable(logging.CRITICAL)
import codekavach.eval.scanrun as scanrun
from codekavach.eval.datasets.layouts import resolve_dataset
scanrun.EVAL_SALT_HEX = sys.argv[1]
art = scanrun.scan_dataset(resolve_dataset("kavachbank").limited(3), level="L3")
print(json.dumps(sorted(hashlib.sha256(p.text.encode()).hexdigest() for p in art.payloads)))
"""


def _payload_hashes(salt: str, *, hash_seed: int) -> list[str]:
    # A different PYTHONHASHSEED per process: set and dict order must not reach a payload.
    env = {**os.environ, "PYTHONHASHSEED": str(hash_seed)}
    done = subprocess.run(
        [sys.executable, "-c", _SCRIPT, salt],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )
    hashes: list[str] = json.loads(done.stdout.strip().splitlines()[-1])
    return hashes


def test_two_processes_with_one_salt_prepare_identical_payloads_and_another_salt_does_not() -> None:
    first = _payload_hashes(SALT_A, hash_seed=1)
    second = _payload_hashes(SALT_A, hash_seed=2)
    assert first, "the fixture must yield payloads"
    assert first == second, "the same salt in two processes must give byte-identical payloads"
    other = _payload_hashes(SALT_B, hash_seed=1)
    # A payload is listed once for each question asked about it, and the mock provider's verdict,
    # which decides whether a second look is asked, depends on the payload: compare what was
    # prepared, not how often it was sent.
    assert len(set(other)) == len(set(first))
    assert set(other) != set(first), "another salt must change the payloads"
