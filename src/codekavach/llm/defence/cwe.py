"""The check of the CWE numbers in a model's answer (E24).

A model may name a CWE it has invented, one that an injected instruction asked for, or one that
says next to nothing, such as the pillar CWE-284. A number is kept when the deterministic rule
itself reported it for the candidate, or when the published CWE List has it and MITRE's guidance
lets it name a weakness. One that the guidance replaces by a single other entry becomes that entry;
every other number is dropped from the verdict, never from the finding.
"""

from codekavach.core.cwe import load_cwe_list


def filter_cwes(proposed: tuple[int, ...], *, trusted: tuple[int, ...] = ()) -> tuple[int, ...]:
    """The usable numbers of ``proposed``, in order; only ``trusted`` ones without the CWE List."""
    published = load_cwe_list()
    seen: list[int] = []
    for number in proposed:
        used: int | None = number
        if number not in trusted:
            used = published.nearest_mappable(number) if published is not None else None
        if used is not None and used not in seen:
            seen.append(used)
    return tuple(seen)
