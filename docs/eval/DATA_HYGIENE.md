# Data hygiene for evaluation

A recall figure computed over a duplicated, leaky or mislabelled split is not a result. These are
the rules `codekavach.eval.groundtruth` applies and every published metric states.

## De-duplication

`GroundTruthSet.deduplicate(on=..., read=...)` normalises the labelled code (comments removed,
every run of whitespace made one space), hashes it, and keeps the first occurrence in the set's
fixed order (dataset, path, first line, id). Two items count as duplicates only when their label
is the same as well. `content` hashes the whole file and `function_body` the labelled region. An
item whose code cannot be read is kept and listed as unreadable, because dropping it would bias the
set without evidence. The report carries counts and ids, never code.

## Splits

- `split_by_project(ratios=...)` assigns whole projects (the first path segment) to the split
  furthest below its share, in sorted order, so no project is on two sides and the result is
  repeatable.
- `split_by_time(cutoff, collected_until=...)` puts an item after the cutoff on the later side
  only. An item uses its own date, then the corpus's `collected_until`; an item with neither is
  refused rather than guessed.

## Training cutoff

Compare a model's stated training cutoff with each corpus's `collected_until` and the items'
dates. Only the later side of `split_by_time` at that cutoff can be called unseen. Corpora marked
post-cutoff in [Evaluation datasets](DATASETS.md) are chosen for this.

## Label audit

`audit_labels(truth, directory=..., sample=50, seed=0)` draws a deterministic sample and writes
`label-audit.jsonl` once, with empty `verdict` and `reviewer` fields. A reviewer sets `verdict` to
`correct` or `wrong` and fills `reviewer`. A rerun never overwrites the file; it reads it back and
reports the accuracy over reviewed rows. With no reviewed row the accuracy is `null`, never an
assumed 1.0, and that figure is carried into the dataset table of any result.

## Nothing from the ground truth reaches a prompt

File names that encode the answer (Juliet's `bad` and `goodG2B`), expected-results tables and
patch diffs are ground truth. They are read by the evaluation harness only, never by
`codekavach.llm`, and a test keeps the LLM package from importing the ground-truth module.
