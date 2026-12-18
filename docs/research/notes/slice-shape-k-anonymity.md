---
status: research-only
issue: 252
metric: M5
---

# Slice-shape uniqueness (k-anonymity of a slice's structure)

Research only. Nothing here is a product control, and no figure below is a claim about leakage.

## The question

Pseudonymisation removes names and literals, but the shape of the code that remains, the nesting
of loops, calls and branches, can still single a function out. Metric M5 in
[INSIGHTS.md section 4.3](../INSIGHTS.md) asks how many other slices look the same once every leaf
is gone. In Sweeney's k-anonymity reading, a slice whose shape is shared by k or more public slices
hides among them; a slice with k = 1 is identifiable by its structure alone.

## Method

[`tools/research/shape_signature.py`](../../../tools/research/shape_signature.py) computes, for
every Python function, the set of AST node-type 5-grams of a pre-order walk of its body. Names,
attributes, constants and comments contribute only their node type, never their text, so two
functions that differ only in names and literals have the same signature. A function's k is the
number of functions in the corpus, itself included, whose signature has a Jaccard similarity of at
least 0.8 with its own.

## Result on the bundled sample application

`uv run python tools/research/shape_signature.py` on `fixtures/kavachbank` (Python functions only):

| Threshold | Functions | k = 1 | k at most 2 | Largest k | Of the 13 with 40 or more nodes, k = 1 |
|---|---|---|---|---|---|
| 0.8 | 52 | 44 | 52 | 2 | 11 |
| 0.6 | 52 | 38 | 52 | not measured | not measured |

Within its own repository, 44 of 52 functions have a shape no other function shares at 0.8, and
the larger functions, the ones a triage slice is most often built around, are almost all unique.
The corpus is the repository itself, so these figures describe distinctiveness inside one code base,
not against public code.

## Why it is not shipped

1. A corpus large enough to make k meaningful cannot be vendored. Public code under permissive
   licences would have to be bundled or fetched, and the licence rules in
   [INSIGHTS.md section 6](../INSIGHTS.md) rule out vendoring a corpus of that size.
2. A low-k warning has no obvious remediation. The operator cannot change the shape of the code
   under review; the levers that exist already (a higher privacy level, a smaller slice, never-send
   paths, the aggregation budget) do not depend on this figure.

## What would change the decision

A public signature index that could be queried locally without vendoring source, and a measured
link between low k and identifier or domain recovery in the leakage harness (E37).
