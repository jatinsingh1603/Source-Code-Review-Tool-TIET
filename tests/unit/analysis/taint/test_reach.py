"""Which functions an entry point reaches (issue 247, discovery)."""

from codekavach.analysis.taint.reach import reached


def key(name: str) -> tuple[str, str]:
    return ("app/a.py", name)


def test_every_function_on_a_way_from_an_entry_point_is_reached() -> None:
    graph = {
        key("page"): {key("load"), key("render")},
        key("load"): {key("query")},
        key("query"): {key("load")},  # a cycle ends
        key("job"): {key("query"), key("sweep")},
        key("unused"): {key("query")},
    }
    found = reached(graph, {key("page"): "http_handler", key("job"): "scheduled_task"})
    assert found == {
        key("page"): ("http_handler", 0),
        key("load"): ("http_handler", 1),
        key("render"): ("http_handler", 1),
        key("query"): ("http_handler", 2),  # the more exposed kind counts, not the shorter way
        key("job"): ("scheduled_task", 0),
        key("sweep"): ("scheduled_task", 1),
    }


def test_nothing_is_reached_without_an_entry_point() -> None:
    assert reached({key("a"): {key("b")}}, {}) == {}
