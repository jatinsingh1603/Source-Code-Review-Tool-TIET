# Security questions and answers

What a security team asks before it lets a review tool near its source code, answered with what the product does and what it does not do. Where something has not been measured, the answer says so. The limits behind these answers are in [Known limits](../../README.md#known-limits), the [whitepaper](whitepaper.md) and [Known limitations](../KNOWN-LIMITATIONS.md).

## What leaves the machine

**What exactly is sent to the model provider?** What the egress ledger records, and you can read it: **Egress Ledger** in the dashboard, `codekavach privacy inspect` and `codekavach privacy ledger show` on the command line. A payload that the egress guard stops is recorded as blocked. With the `mock` and `replay` providers nothing is sent: the ledger then shows what would have been. What each level discloses is in the [user guide](user-guide.md#5-privacy-levels).

**Can the provider reconstruct our business logic?** Partly, and the project measures it instead of denying it. At L3 the provider sees a slice with pseudonyms and without comments, but the control flow, the shapes of literals and public library names remain. On the bundled sample nearly four names in ten in the code sent could still be read, whole or in part, and a reader who already has the source could tell which project most payloads came from. The figures and how they were made are in the [evaluation results](../research/results/README.md); they come from heuristic attackers, and no run with a language model as the attacker is published. For paths that must not be disclosed in any form use L0 or a `never-send` rule.

**Is the zero-leak check a proof?** Of one narrow thing: no recorded identifier, literal, secret or listed term of four or more characters occurs verbatim in a stored payload. It does not show that no meaning can be inferred, and it cannot look for a term that nobody listed. At L1 names and comments stay, so a business term that is neither listed nor recognised goes out.

**Does a second scan send the same payloads?** The code is prepared again with a new pseudonym salt, so two scans cannot be linked by their pseudonyms.

**Can we run it without any cloud service?** Yes: at L0 with the engines alone, or with a model on your own network. See the [`airgapped` profile](deploy.md#no-network-at-all-profile-airgapped) and the [air-gapped bundle](install.md#air-gapped-bundle).

**Does it send telemetry?** No. The dashboard contacts a host other than your model provider only for a feature you switch on: sign-in with an identity provider, GitHub or GitLab integration, or a git URL you scan.

## The model

**What if the model is malicious or its provider is breached?** It has received pseudonymised slices and no recorded secret. Its answer is treated as untrusted input: it must fit a schema, it is stripped of markup, and it cannot remove a finding or change its severity unless your policy allows that. What the defences do not catch is listed in [Known limitations](../KNOWN-LIMITATIONS.md#prompt-injection-and-the-model-boundary-2026-11-15).

**Does the model decide the severity?** No. Severity comes from the rule, the weakness class and, for a secret, its type. A verdict adds confidence and an explanation, and one with low or medium confidence is shown as **Needs review**.

**How long does a model review take?** Almost all of it is the provider's response time, with one or more requests for each reviewed finding. The scan log estimates requests, tokens, cost and time before the first request. As one measured case, not a promise: on 13 November 2026 a gateway that answered one request at a time took about two minutes for 3 findings and about 15 minutes for 14.

## Evidence and storage

**Where is the mapping from pseudonyms to real names?** In an encrypted vault in the scan's state directory. It is not sent, logged or exported. Without the vault key, findings of old scans can no longer be mapped back to real names in payloads.

**Can someone with access to the server rewrite the ledger?** For an encrypted ledger, which is the default: not without the ledger's key, unless they put back an older copy. The chain is tamper-evident, not tamper-proof: an edited, inserted, removed or reordered entry breaks it, and its end is sealed with the ledger's key, so a cut or rebuilt chain is found too. Somebody who holds the key, or who restores an older copy of the whole state directory, still passes that check. Against those, compare the ledger head hash that the report prints with the one in the ledger, and keep a copy of it where the operator of the server cannot change it. See [Inspecting the evidence yourself](auditor-guide.md#5-inspecting-the-evidence-yourself).

**Do reports contain our code?** Yes. The evidence is snippets of the scanned code with the real names. Keep reports, inspection pages and backups with the classification of the code.

## Detection and triage

**How good is the detection?** The evaluation harness measures it on labelled projects, and the [results](../research/results/README.md) give the figures with their intervals. The bundled samples are small and their flaws are planted; no detection rate on other code is claimed. Measure it on your own labelled code with [`codekavach eval detection`](evaluation.md#detection).

**What happens to a false positive in the next scan?** The decision is kept. An unchanged finding keeps the reviewer's status, and its history names the scan it was carried from. A finding marked fixed that is reported again opens again.

## Access

**Who can see original code in the dashboard?** Findings show code excerpts to every member of the organisation. The pair of original and payload is for administrators and auditors, and each time somebody opens one it is written to the audit log. There are no permissions per project. See [Users and roles](admin-guide.md#2-users-and-roles) and, for a server that several organisations share, [Hosted mode](../deployment/hosted-mode.md).
