"""Checks what a model's answer rests on against the code, on this machine (issue 247).

Owning epic: E23. ``evidence.py`` tests the lines an answer cites and the sanitiser or guard a
dismissal names, ``example.py`` runs the rule that reported the finding on the corrected code the
model proposed, ``code.py`` gives both the parsed and lowered files, and ``stage.py`` is the
``verify`` stage. Nothing here sends a request, writes a file or runs code.
"""
