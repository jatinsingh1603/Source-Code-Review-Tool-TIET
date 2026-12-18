# Fuzz regression corpus

One directory per target in `tests/fuzz/targets.py`. Each file is an input that once crashed or hung
that target; `tests/fuzz/test_targets.py` replays every file in the default suite. Add a crash input
with a one-line note in this file saying what it found and which change fixed it. Inputs are
synthetic or generated; never add client or third-party code.

| Target | File | What it found |
|--------|------|---------------|
| `renamer_javascript` | `leading-comment.js` | A file whose first token is not at byte 0 made the classifier read the wrong offsets (IndexError); fixed by `ParsedFile.parsed_text()` (#257) |
