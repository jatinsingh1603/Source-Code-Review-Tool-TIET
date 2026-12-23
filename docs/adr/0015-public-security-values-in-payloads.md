# ADR-0015: Public security values in payloads

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | CodeKavach maintainers |
| Issue | #253 (E26-02) |
| Affects | `codekavach.privacy.pseudonymise` (`evidence`, `numbers`, `literals`), `codekavach.privacy.egress.scanners`, the shared prompt, invariant I6 |

## Context and problem statement

At L2 and L3 a number was kept only when the name beside it said that it is a security setting, or when it was a power of two. Every other number became the power of ten of its magnitude, and a string became pseudonyms or filler. A client's threshold is protected by that, and so was the evidence: `abort(403)` was sent as `abort(100)`, a PBKDF2 count of 600000 as 100000, `"AES/ECB/PKCS5Padding"` as `"file_1/file_2/file_3"`, `algorithms=["none"]` as `["const_1"]` and `0.0.0.0` as `x.x.x.x`. The model was not told less, it was told something false.

Issue E26-02 specifies a set of values to keep. Three questions stay open in it:

1. A set applied by value alone also keeps a client's figure that happens to be equal. This matters most for HTTP status codes: 100 to 599 are ordinary amounts.
2. What is shown in place of a number that is not kept. The issue proposes `<NUM:1e4>`, which is no number to any parser, so the payload would no longer parse and the isomorphism check of the pseudonymiser (ARCHITECTURE.md section 6.2, step 5) would fail.
3. Whether a kept public word may equal a name of the client's that the payload must not contain (invariant I6).

## Decision drivers

- A value that is shown must be true, or be recognisable as a stand-in.
- What is kept must be public by its source, not by a guess about the client.
- A business figure must not become visible because it is round.
- The payload has to parse and keep its tree.

## Considered options

For status codes: (a) keep 100 to 599 everywhere; (b) keep them only where a protocol code is used; (c) keep them only beside a name such as `status`.

For the stand-in: (d) the power of ten, as before; (e) `<NUM:1e4>`; (f) as many digits as the value has, all of them `1`.

For a public word that is also a client name: (g) do not keep the word when any name of the project equals it; (h) keep it where it is the whole of a string literal, and search the rest of the payload as before.

## Decision outcome

Options b, f and h.

**The lists.** `data/security_numbers.toml` and `data/security_strings.toml` hold the values. Every group names its source, a published standard, registry or guideline, and none is taken from client code. A string is kept only when all of it is in the list, or is built from listed parts (`AES/ECB/PKCS5Padding`, `aes-128-ecb`); a sentence that contains such a word is shaped like any other text.

**Where a number is kept.** Each group states it:

| Group | Kept |
|---|---|
| 0, 1, -1, 2; powers of two to 2^32 and the masks one below them; key and digest sizes; the iteration counts of the issue; 65537 | everywhere |
| 10 and 100 | everywhere; added to the set of the issue, because a radix of 11 or a percentage of 111 changes what an expression means |
| Registered HTTP status codes | in a test for equality, an argument of a call, a returned value or a case label, or beside a name with `status`, `code` or `http` |
| 3306, 5432, 6379, 8080, 8443, 9200, 27017 | everywhere, except beside a name that says something else (`balance == 5432`) |
| Service ports below 1024 | beside a name or a call that says network |

Only registered codes count: 250 is not one, so `amount == 250` is not kept. An ordering comparison (`amount > 500`) does not keep a code. Outside the lists, a permission mode of three or four octal digits is kept, and so is every whole number passed to a key derivation or key generation function, because there it can only be a cost, a length or a count.

**The stand-in.** A number that is not kept is written with as many digits as it has, all of them `1`: `50000` is `11111`, `19.75` is `11.1`, `0.0725` is `0.011`, `0x2A` is `0x11`. It parses as the same node type and shows the same magnitude as before. No value with two digits or more that is kept is written with ones only, so the reader can tell the two apart; `1000` and `100000`, which used to be stand-ins, are now real values when they appear. A one-digit value becomes `1`, which is also a kept value. Version 2 of the shared prompt explains the convention, including that exception.

**A public word that is also a client name.** A client function called `sha256` is renamed. `hashlib.new("sha256")` in the same payload does not disclose it, because the word is there with or without the function. The survival check of the pseudonymiser and the vault scanner of the egress guard therefore skip a quoted literal whose whole content is in the list. The same word anywhere else is still found and still blocks the request.

### Consequences (positive, negative, neutral)

- Positive: a weak cipher, an unsigned token, a low iteration count, a listener on every interface and a status code are judged on their real value, in every language that has a renamer.
- Negative: a client's figure that equals a kept value is visible where that value is kept: `transfer(500)`, `limit = 100000`, `amount == 200`. The value alone does not say whose it is, but an operator who minds sets level L4 for the path. A client's string that is exactly a listed word (`"Host"`, `"none"`) is visible too.
- Negative: adding a value or a word changes what leaves the machine. The files say so, and a change needs a "Privacy:" changelog entry.
- Neutral: payload hashes change, so cached answers and recorded cassettes of earlier versions no longer apply.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `tests/unit/privacy/pseudonymise/test_numbers.py`: the table of values, sites and names.
- `tests/unit/privacy/pseudonymise/test_security_evidence.py`: a payload per language with a weak cipher, an unsigned token, a listener on every interface and a PBKDF2 count, which must hold the evidence and no client word; every group names a source; no stand-in is a listed value.
- `tests/unit/privacy/pseudonymise/test_written_characters.py`: only published URL schemes are shown; the list is in `security_strings.toml` with its sources.
- `tests/unit/privacy/test_egress_scanners.py`: a listed word blocks a request everywhere but in a literal of its own.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I1 to I5 are unchanged. I6 (no original identifier, literal or secret of the vault in a request) is narrowed in one case: a string literal that is, as a whole, a word of the public list is not searched. The word comes from a published standard and would be in the payload if the client had no such name, so its presence says nothing about the client's names. Everything outside such a literal is searched as before.

More numbers and strings are shown than before. Each is a public constant; what it adds is the choice the code made (which cipher, which count), and that choice is the finding.

## Links

- [Privacy levels](../reference/privacy-levels.md)
- [ADR-0010: Privacy level semantics](0010-privacy-level-semantics.md)
- The registries and guidelines are listed in section 5 of [REFERENCE.md](../../REFERENCE.md).
