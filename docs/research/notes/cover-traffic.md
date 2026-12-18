---
status: research-only
issue: 252
adversary: A5
---

# Cover traffic (decoy payloads)

Research only. CodeKavach does not send decoy payloads and has no setting for them.

## What it would defend against

Decoys mixed into the real triage requests would hide which requests carry the client's code and
how many there are. That helps against one adversary only: the network observer (A5 in
[INSIGHTS.md section 4.1](../INSIGHTS.md)), who sees the sizes and timing of encrypted streams.
The provider itself (A1, A2) reads every payload in clear, so decoys hide nothing from it, and the
aggregation budget and link modes of E26-01 are the controls aimed at it.

## Why it is not implemented

1. A5 already has cheaper mitigations: triage calls are not streamed, and padding is available.
2. Decoys would pollute the egress ledger, which is the client's evidence of what left. Every decoy
   would have to be ledgered and then explained away, or left out, which makes the ledger false.
3. Sending generated code to a provider purely to disguise traffic is hard to reconcile with
   provider acceptable-use terms, and it spends the client's budget.

## What would change the decision

A measured A5 attack that succeeds against unstreamed, padded triage calls, and a ledger format that
can mark decoys without weakening the evidence of real disclosures.
