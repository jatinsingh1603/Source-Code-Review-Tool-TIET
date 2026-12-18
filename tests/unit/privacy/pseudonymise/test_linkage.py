"""Link modes, their salts and the linkability measure (E26-01)."""

import pytest

from codekavach.config import Settings
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator, PseudonymKind
from codekavach.privacy.pseudonymise.linkage import (
    SALT_MODES,
    LinkMode,
    linkability_of_token_sets,
    pseudonyms_in,
    request_nonce,
    requires_fresh_mappings,
    salt_for,
)

SALT = ScanSalt(b"s" * 32)


def test_the_setting_and_the_enum_name_the_same_three_modes() -> None:
    for mode in LinkMode:
        settings = Settings.model_validate({"privacy": {"pseudonym": {"link_mode": mode.value}}})
        assert settings.privacy.pseudonym.link_mode == mode.value
    assert set(SALT_MODES) == set(LinkMode)
    assert SALT_MODES[LinkMode.PER_ENGAGEMENT] == "project"
    assert SALT_MODES[LinkMode.PER_SCAN] == SALT_MODES[LinkMode.PER_REQUEST] == "scan"


def test_per_request_without_a_request_id_raises_instead_of_falling_back() -> None:
    with pytest.raises(ValueError, match="request id"):
        salt_for(LinkMode.PER_REQUEST, project_salt=SALT, scan_id="scan-1")
    with pytest.raises(ValueError, match="request id"):
        request_nonce("scan-1", "")


def test_salts_are_deterministic_per_mode_and_per_request_ones_differ() -> None:
    for mode in (LinkMode.PER_SCAN, LinkMode.PER_ENGAGEMENT):
        assert salt_for(mode, project_salt=SALT, scan_id="a").fingerprint() == SALT.fingerprint()
    one = salt_for(LinkMode.PER_REQUEST, project_salt=SALT, scan_id="a", request_id="r1")
    again = salt_for("per_request", project_salt=SALT, scan_id="a", request_id="r1")
    other = salt_for(LinkMode.PER_REQUEST, project_salt=SALT, scan_id="a", request_id="r2")
    other_scan = salt_for(LinkMode.PER_REQUEST, project_salt=SALT, scan_id="b", request_id="r1")
    assert one.fingerprint() == again.fingerprint()
    assert len({one.fingerprint(), other.fingerprint(), other_scan.fingerprint()}) == 3
    assert one.fingerprint() != SALT.fingerprint()


def test_salt_for_is_the_derivation_the_generator_uses_per_request() -> None:
    names = ["alpha", "beta", "gamma", "delta"]
    direct = PseudonymGenerator(
        salt_for(LinkMode.PER_REQUEST, project_salt=SALT, scan_id="a", request_id="r1")
    )
    derived = PseudonymGenerator(SALT).for_request(request_nonce("a", "r1"))
    direct.prepare(PseudonymKind.FN, names)
    derived.prepare(PseudonymKind.FN, names)
    assert direct.assignments() == derived.assignments()


def test_only_per_request_needs_fresh_mappings() -> None:
    assert requires_fresh_mappings("per_request")
    assert not requires_fresh_mappings(LinkMode.PER_SCAN)
    assert not requires_fresh_mappings(LinkMode.PER_ENGAGEMENT)


def test_pseudonyms_in_finds_tokens_and_ignores_lookalikes() -> None:
    text = "def fn_1(var_2):\n    return fn_10(var_2_authz) + refn_3 + var_0 + LINE_4"
    assert pseudonyms_in(text) == {"fn_1", "var_2", "fn_10"}


def test_known_answers() -> None:
    report = linkability_of_token_sets([{"fn_1", "var_1"}, {"fn_1", "var_2"}, {"cls_1"}])
    assert report.payloads == 3
    assert report.pseudonyms == 4
    assert report.shared_fraction == pytest.approx(1 / 4)  # fn_1 alone is shared
    assert report.linked_pairs == 1  # payloads 0 and 1
    assert report.linked_pair_fraction == pytest.approx(1 / 3)
    assert report.co_occurrences == 2  # (fn_1, var_1) and (fn_1, var_2)


def test_disjoint_payloads_measure_zero() -> None:
    report = linkability_of_token_sets([{"fn_1", "var_1"}, {"fn_2", "var_2"}, set()])
    assert (report.shared_fraction, report.linked_pairs, report.co_occurrences) == (0.0, 0, 0)
    empty = linkability_of_token_sets([])
    assert (empty.payloads, empty.pseudonyms, empty.linked_pair_fraction) == (0, 0, 0.0)


def test_per_request_generators_of_one_scan_share_no_token() -> None:
    scan = PseudonymGenerator(SALT)
    previous: PseudonymGenerator | None = None
    sets = []
    for request in ("c1", "c2", "c3"):
        after = previous.high_water() if previous is not None else None
        gen = scan.for_request(request_nonce("scan", request), after=after)
        sets.append({gen.token(PseudonymKind.FN, "transfer"), gen.token(PseudonymKind.VAR, "x")})
        previous = gen
    report = linkability_of_token_sets(sets)
    assert (report.shared_fraction, report.linked_pairs, report.co_occurrences) == (0.0, 0, 0)
    one = PseudonymGenerator(SALT)
    shared = [
        {one.token(PseudonymKind.FN, "transfer"), one.token(PseudonymKind.VAR, n)} for n in "ab"
    ]
    assert linkability_of_token_sets(shared).linked_pairs == 1
