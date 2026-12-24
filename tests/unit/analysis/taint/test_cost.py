"""What the analysis costs grows with the size of the project (E17-02)."""

from pathlib import Path

from tests.support.perf import processor_seconds
from tests.support.taint_project import scan

JAVA = """package app.p{n};
import app.p{next}.Service{next};
import java.sql.Statement;
class Service{n} {{
  private Statement statement; private Service{next} next;
{methods}
}}
"""
METHOD = """  String m{i}(String a, String b) throws Exception {{
    StringBuilder text = new StringBuilder("x").append(a);
    if (b.isEmpty()) {{ text.append(b); }}
    for (String part : a.split(",")) {{ text.append(part.trim()); }}
    next.m{i}(text.toString(), b);
    return text.toString();
  }}
"""


def project(files: int) -> dict[str, str]:
    methods = "".join(METHOD.format(i=i) for i in range(4))
    return {
        f"src/app/p{n}/Service{n}.java": JAVA.format(n=n, next=n + 1, methods=methods)
        for n in range(files)
    }


def test_four_times_the_files_do_not_cost_sixteen_times_the_time(tmp_path: Path) -> None:
    spent = []
    for files in (20, 80):
        root = tmp_path / str(files)
        root.mkdir()
        started = processor_seconds()
        scan(root, project(files))
        spent.append(processor_seconds() - started)
    assert spent[1] < 9 * spent[0]
