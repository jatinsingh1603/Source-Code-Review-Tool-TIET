"""The fuzz tier (E40-01): targets over untrusted bytes, a runner and the crash regression corpus.

Every module here gets the ``fuzz`` marker from the directory. ``targets.py`` holds the targets,
each a plain ``fuzz_<name>(data: bytes) -> None`` that raises only on a defect; ``runner.py`` drives
them with Atheris where it can be imported and with hypothesis otherwise, and says which;
``corpus/<target>/`` holds every crash input found, replayed by the default suite.
"""
