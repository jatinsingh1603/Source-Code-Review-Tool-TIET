# Changing a prompt

Owning epic: E23. Code: `src/codekavach/llm/prompts/` and `src/codekavach/llm/tasks/`.

A prompt is egress: everything a template contains, and everything it is filled with, leaves the
machine. This page says how a prompt changes without breaking reproducibility or privacy.

## Templates are versioned and pinned

Each task's templates are `prompts/<task>/v<N>.md`. The SHA-256 of every published file is
recorded in `PUBLISHED` in `prompts/loader.py`, and `load_prompt` refuses a file whose hash
differs. So:

- Never edit a published version. A wording change is a new file, `v<N+1>.md`, and a new
  `PUBLISHED` entry in the same commit. The newest version is what a scan uses by default.
- The test `tests/unit/llm/test_prompt_registry.py` fails when a file and the table disagree, or
  when a file exists without an entry.
- `llm.prompt_version = "v1"` pins a run to old wording: each task uses its newest version that is
  not newer than the pin, and so does the shared primer. Use it to re-run an experiment; the identifier a paper cites is
  `<task>@<version>` (`prompt_version_id`).

The prompt hash recorded in provenance and in the response cache key covers the task template,
the shared primer (`prompts/common`) and, when few-shot examples are on, the example bank and the
number of examples. Any of those changing gives a different hash, so an old cached answer is
never reused for a new prompt.

## What may be interpolated

Templates use fixed placeholders only (`{{WORLD}}`, `{{PERSPECTIVE}}`, `{{BOUNDARY}}`, `{{FACTS}}`,
`{{PAYLOAD}}`, `{{CONTEXT}}`, `{{PRIOR}}`), filled in one pass from the sanitised payload and the
closed-vocabulary candidate facts (rule id, CWE numbers, sink family, slice strategy, callee
summaries). Never add a value that could carry a file path, a repository or branch name, a commit
message, an author, or an engine severity or earlier verdict. The first five are privacy rules;
the last is an accuracy rule, because a shown severity anchors the model.

Everything before the first delimiter is CodeKavach's own public text and is the same for every
candidate of a task and CWE family, so a provider may cache it. Client material only ever comes
after the first delimiter.

## Asking again after an answer of the wrong form

An answer that breaks its schema is asked for again, `llm.max_repair_attempts` times. The next
request ends its instructions with what to correct (`llm/schema/problems.py`): field names of our
own schema, positions, limits and allowed values. Nothing the model wrote goes into it, not even a
field name it made up, because an answer is untrusted text. The request has its own cache key and
passes the guard, the ledger and the budget like any other. An answer that was refused, cut off or
rejected as unsafe is not asked again this way.

## Ask for an explanation, not for reasoning

Anthropic documents that its current models may decline a request that asks for the model's reasoning in the answer, in words or as a `reasoning`, `thinking` or `trace` field of the JSON (the refusal category `reasoning_extraction`), and that another model does not help. So a template asks for a short explanation or for the evidence, the field is called `explanation` or `analysis`, and no template says "think step by step". `tests/unit/llm/test_review_task_schemas.py` checks this for the newest version of every task. A pinned older version (`triage@v3`, `review@v2` and before) keeps its wording and the field name `reasoning` in its schema; answers are read under both names.

## Few-shot examples

`prompts/examples/<family>/<id>.json` holds synthetic examples, at least two per family with one
vulnerable and one safe answer. Every example is written for this repository (`origin` is
`synthetic`); never copy benchmark or client code into the bank. Example stand-ins and placeholder
indices end in letters (`fn_a`, `<TERM:table:a>`), never numbers: a numbered one repeated by the
model would be translated back to a real name of the client's code, so the loader refuses it. Examples are chosen by the rule's
CWE family, exact CWE matches first, then by identifier, capped by `llm.few_shot_examples`.
`llm.few_shot = false` removes the block entirely, which is the ablation arm.

Adding or editing an example changes the bank's hash and therefore the prompt hash; no version
bump is needed, but say so in the change log.

## Recording an ablation

Run the evaluation twice with the same pinned `llm.prompt_version`, changing one setting
(`few_shot`, `few_shot_examples` or the pin itself), and record both prompt hashes from the run's
provenance next to the results.
