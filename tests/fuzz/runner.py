"""Run the fuzzing targets for a time budget with Atheris or, failing that, hypothesis (E40-01).

``python -m tests.fuzz.runner [--target NAME|all] [--seconds N]`` prints which engine it used,
then runs each target for ``--seconds``. Atheris is coverage-guided and is used when it can be
imported; it is not available for every platform and interpreter, so the fallback draws random
bytes and splices of the seed inputs with hypothesis. A crash is a defect: copy the printed input
into ``tests/fuzz/corpus/<target>/`` with a one-line note, so the default suite replays it.
"""

import argparse
import importlib.util
import sys
import time
from collections.abc import Sequence

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.fuzz.targets import SEEDS, TARGETS, Target

BATCH = 200


def engine() -> str:
    """``atheris`` when it can be imported, else ``hypothesis``."""
    return "atheris" if importlib.util.find_spec("atheris") is not None else "hypothesis"


def inputs(name: str) -> st.SearchStrategy[bytes]:
    """Random bytes, and seed inputs with a random range replaced by random bytes."""
    seeds = SEEDS.get(name, ())
    if not seeds:
        return st.binary(max_size=4096)

    @st.composite
    def spliced(draw: st.DrawFn) -> bytes:
        seed = draw(st.sampled_from(seeds))
        start = draw(st.integers(0, len(seed)))
        end = draw(st.integers(start, len(seed)))
        return seed[:start] + draw(st.binary(max_size=64)) + seed[end:]

    return st.one_of(st.binary(max_size=4096), spliced(), st.sampled_from(seeds))


def run_hypothesis(name: str, target: Target, *, examples: int) -> None:
    """Run ``target`` on ``examples`` inputs; an assertion or crash propagates."""

    @settings(
        max_examples=examples,
        deadline=None,
        database=None,
        suppress_health_check=list(HealthCheck),
    )
    @given(data=inputs(name))
    def check(data: bytes) -> None:
        target(data)

    check()


def run_atheris(target: Target, seconds: int) -> None:  # pragma: no cover - needs atheris
    atheris = importlib.import_module("atheris")

    atheris.Setup([sys.argv[0], f"-max_total_time={seconds}"], target)
    atheris.Fuzz()


def _say(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", default="all", choices=["all", *TARGETS])
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args(argv)
    chosen = engine()
    _say(f"fuzz engine: {chosen}")
    names = list(TARGETS) if args.target == "all" else [args.target]
    for name in names:
        target = TARGETS[name]
        started = time.monotonic()
        rounds = 0
        if chosen == "atheris":
            run_atheris(target, args.seconds)
        else:
            while time.monotonic() - started < args.seconds:
                run_hypothesis(name, target, examples=BATCH)
                rounds += 1
        elapsed = time.monotonic() - started
        _say(
            f"{name}: {rounds * BATCH} hypothesis inputs in {elapsed:.0f}s"
            if rounds
            else f"{name}: done in {elapsed:.0f}s"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
