"""The posture score's documented scale."""

from codekavach.server.insights import posture_score


def test_posture_score_weights_and_floor() -> None:
    assert posture_score({}) == 100
    assert posture_score({"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 9}) == 70
    assert posture_score({"critical": 50}) == 0
