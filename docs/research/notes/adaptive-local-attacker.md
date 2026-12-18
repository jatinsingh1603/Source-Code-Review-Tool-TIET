---
status: research-only
issue: 252
---

# Adaptive local attacker in the loop

Research only. Not a product control, and not planned as one.

## The idea

[INSIGHTS.md section 4.2](../INSIGHTS.md) records it: before a payload leaves, run a local attacker
model against it, try to recover identifiers or infer the domain, and tighten the transformation
(a higher level, a smaller slice, more renaming) until the attacker fails. The payload would then
leave only once a concrete attack had been tried on it.

## What it would buy

A per-payload check that adapts to the code in front of it, rather than a fixed level chosen in
advance, and a figure for the attestation that is about this payload rather than about a benchmark.

## Why it stays research

1. It needs the attacker models that the leakage harness (E37) owns, with their datasets and
   compute, inside the scan path. That makes every scan depend on an evaluation component and slows
   it by one attack per payload.
2. A loop that stops when a local attacker fails bounds nothing about a stronger remote one. The
   provider's own model may well be stronger than anything that runs locally, so "the local
   attacker failed" would read as assurance while proving little.

The leakage harness keeps the attacks offline, where their results are measurements, not gates.
