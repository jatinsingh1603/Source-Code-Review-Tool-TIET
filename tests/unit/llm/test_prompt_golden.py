"""Golden files of the rendered prompts, one per task (E23-01).

A wording change to a template, the shared primer or the example bank shows up here as a diff in
review. Refresh only with ``CODEKAVACH_UPDATE_GOLDEN=1``.
"""

from pathlib import Path

import pytest

from codekavach.core.models.payload import PayloadFacts
from codekavach.core.models.text import SanitisedText
from codekavach.llm.tasks import TASKS, build_task
from codekavach.llm.tasks.base import CandidateFacts
from tests.support.factories import make_payload
from tests.support.golden import assert_matches_golden

GOLDEN = Path(__file__).resolve().parents[2] / "golden" / "prompts"
DELIMITER = "=====CK-000000000000000000000000====="
CANARY = "CK-CANARY-00000000000000000000000000000000"
SLICE = (
    "def fn_1(param_1, param_2):\n"
    "    var_1 = param_1.cursor()\n"
    "    var_1.execute(\"SELECT * FROM <TERM:table:1> WHERE id = '%s'\" % param_2)\n"
    "    return var_1.fetchall()\n"
)
FACTS = PayloadFacts(
    rule="KB-VULN-001",
    cwe=(89,),
    sink_family="sql",
    strategy="enclosing_function",
    stub_summaries=("returns value; no sanitiser; derived: syntactic",),
)


@pytest.mark.parametrize("name", sorted(TASKS))
def test_the_rendered_prompt_of_every_task_matches_its_golden_file(name: str) -> None:
    payload = make_payload(text=SanitisedText(SLICE), facts=FACTS)
    task = build_task(name, few_shot_limit=2)
    prompt = task.render(
        payload,
        CandidateFacts.from_payload(payload),
        delimiter=DELIMITER,
        prior="(earlier answer)",
        canary=CANARY,
    )
    assert_matches_golden(
        f"task: {name}@{task.prompt_version}\nhash: {task.prompt_hash}\n\n{prompt}",
        GOLDEN / f"{name}.txt",
    )
