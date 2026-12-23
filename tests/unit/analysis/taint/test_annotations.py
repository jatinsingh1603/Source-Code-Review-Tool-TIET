"""Reading type annotations for receiver types and framework conversions (E17-03)."""

import pytest

from codekavach.analysis.taint.annotations import narrowed_contexts, type_names


@pytest.mark.parametrize(
    ("annotation", "names"),
    [
        ("Service", ("Service",)),
        ("'svc.Service'", ("svc.Service",)),
        ("Optional[Service]", ("Service",)),
        ("Service | None", ("Service",)),
        ("Annotated[Service, Depends(get, use_cache=False)]", ("Service",)),
        ("Repo[User]", ("Repo",)),
        ("list[Service]", ("list",)),
        ("Readonly<Service> | undefined", ("Service",)),
        ("Promise<Service>", ("Service",)),
        ("None", ()),
        ("", ()),
    ],
)
def test_the_classes_an_annotation_names(annotation: str, names: tuple[str, ...]) -> None:
    assert type_names(annotation) == names


@pytest.mark.parametrize(
    "annotation",
    ["int", "Optional[int]", "uuid.UUID", "int | None", "list[int]", "Annotated[int, Path(ge=1)]"],
)
def test_a_converted_type_is_harmless_in_a_query_and_a_command(annotation: str) -> None:
    assert {"sql", "shell"} <= narrowed_contexts(annotation)
    assert "path" not in narrowed_contexts(annotation)


@pytest.mark.parametrize("annotation", ["str", "int | str", "Item", "list[str]", "", "dict"])
def test_any_other_type_clears_nothing(annotation: str) -> None:
    assert narrowed_contexts(annotation) == frozenset()
