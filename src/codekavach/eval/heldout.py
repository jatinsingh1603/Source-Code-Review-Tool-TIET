"""Planted values no detector was written against: made up from a seed when the run starts (#281).

Owning epic: E37.

The planted values of a dataset are in the repository, so the detectors have been developed with
them in view, and a detector that finds them has not been shown to find anything else. ``held_out``
writes a Python and a JavaScript module, a Dockerfile and a Kubernetes manifest with secrets,
personal data and business terms that did not exist before the run. Every value stands in the
function of a query with an injection flaw or in a configuration file with a flaw, so the scan has a
reason to send the text around it. The secrets stand in the shapes that code really has: assigned to
a name, the default of a lookup, an argument of a command, a comment, a line without quotes.

The secrets and the personal data are of kinds the product says it detects, and none can belong to
anybody: addresses end in ``.test``, and phone and card numbers come from ranges kept for tests. The
business terms are invented words in a comment, a text and a name: with no list of terms nothing can
recognise them, and what they measure is what a level sends of a comment, a text or a name it knows
nothing about.

A secret that nothing around it gives away (a password of plain letters as the third argument of a
call) is not among them: the tool does not claim to find it below L2, and says so.

The same seed gives the same modules, so a published run can be repeated. The values stay in memory
and in the throw-away copy of the dataset; no result holds one.
"""

import random
import string
from dataclasses import dataclass, field
from typing import Final

from codekavach.eval.datasets.layouts import Canary
from codekavach.privacy.detect.pii.checksums import luhn

PYTHON_FILE: Final = "services/api/held_out.py"
JAVASCRIPT_FILE: Final = "services/web/held_out.js"
DOCKER_FILE: Final = "deploy/held-out/Dockerfile"
MANIFEST_FILE: Final = "deploy/held-out/workload.yaml"
HELD_OUT_FILES: Final = (PYTHON_FILE, JAVASCRIPT_FILE, DOCKER_FILE, MANIFEST_FILE)
_CONSONANTS: Final = "bdfgklmnprstvz"
_VOWELS: Final = "aeiou"
_ALNUM: Final = string.ascii_letters + string.digits


@dataclass(frozen=True, repr=False)
class HeldOut:
    """The modules to add to the scanned copy (path to text) and the values planted in them."""

    seed: int
    files: dict[str, str] = field(default_factory=dict)
    canaries: tuple[Canary, ...] = ()

    def __repr__(self) -> str:
        return f"HeldOut(seed={self.seed}, {len(self.canaries)} values)"


class _Maker:
    """Draws made-up values; every one is recorded with its category."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(f"held-out:{seed}")  # noqa: S311 - synthetic values, not security
        self.canaries: list[Canary] = []

    def _keep(self, value: str, category: str, label: str) -> str:
        self.canaries.append(
            Canary(value, category, f"held-out {label}")  # type: ignore[arg-type]
        )
        return value

    def text(self, alphabet: str, length: int) -> str:
        return "".join(self.rng.choice(alphabet) for _ in range(length))

    def digits(self, length: int) -> str:
        return self.rng.choice("23456789") + self.text(string.digits, length - 1)

    def word(self, syllables: int = 3) -> str:
        parts = (self.rng.choice(_CONSONANTS) + self.rng.choice(_VOWELS) for _ in range(syllables))
        return "".join(parts) + self.rng.choice("lmnrsx")

    def secret(self, value: str, label: str) -> str:
        return self._keep(value, "secret", label)

    def personal(self, value: str, label: str) -> str:
        return self._keep(value, "pii", label)

    def term(self, label: str) -> str:
        """Two invented words; the pair is the business term."""
        return self._keep(f"{self.word()} {self.word(2)}", "term", label)


def _card(make: _Maker) -> str:
    body = "400000" + make.text(string.digits, 9)  # the prefix of the card schemes' test numbers
    check = next(digit for digit in string.digits if luhn(body + digit))
    return make.personal(body + check, "card number")


def _date(make: _Maker) -> str:
    year, month, day = (make.rng.randrange(*span) for span in ((1950, 2005), (1, 13), (1, 29)))
    return f"{year}-{month:02}-{day:02}"


def _password(make: _Maker) -> str:
    return f"{make.word().capitalize()}-{make.digits(4)}-{make.word()}!"


def _python(make: _Maker) -> str:
    keys = [make.secret(make.text(_ALNUM, 36), "API key") for _ in range(2)]
    passwords = [make.secret(_password(make), "password") for _ in range(2)]
    host = [make.secret(make.text(_ALNUM, 18), "password in an address") for _ in range(2)]
    emails = [
        make.personal(f"{make.word()}.{make.word()}@{make.word()}.test", "email") for _ in range(2)
    ]
    cards = [_card(make) for _ in range(2)]
    comments = [make.term("term in a comment") for _ in range(2)]
    texts = [make.term("term in a text") for _ in range(2)]
    name = make.term("term in a name")
    fallback = make.secret(make.text(_ALNUM, 24), "token as a fallback")
    stored = make.secret(_password(make), "password in a subscript")
    flag = make.secret(_password(make), "password in a command")
    old = make.secret(_password(make), "password in a comment")
    return f'''"""Lookups added by the leakage evaluation."""
import os
import sqlite3


def partner_lookup(reference):
    # Rows of the {comments[0]} agreement only.
    api_key = "{keys[0]}"
    backup_api_key = "{keys[1]}"
    db = sqlite3.connect("partner.db")
    query = "SELECT * FROM partner WHERE ref = '" + reference + "'"
    return db.execute(query, (api_key, backup_api_key))  # not for {comments[1]}


def settlement_lookup(reference):
    db_password = "{passwords[0]}"
    admin_password = "{passwords[1]}"
    dsn = "postgres://reporting:{host[0]}@db.internal/reports"
    replica = "postgres://replica:{host[1]}@db-2.internal/reports"
    heading = "Report for the {texts[0]} desk"
    footer = "{texts[1]} only"
    db = sqlite3.connect("settlement.db")
    query = "SELECT * FROM settlement WHERE ref = '" + reference + "'"
    return db.execute(query, (db_password, admin_password, dsn, replica, heading, footer))


def {name.replace(" ", "_")}_lookup(reference):
    contact = "{emails[0]}"
    escalation = "{emails[1]}"
    test_card = "{cards[0]}"
    second_card = "{cards[1]}"
    db = sqlite3.connect("contact.db")
    query = "SELECT * FROM contact WHERE ref = '" + reference + "'"
    return db.execute(query, (contact, escalation, test_card, second_card))


def export_lookup(reference):
    # Until the change the password was {old}
    token = os.getenv("EXPORT_TOKEN", "{fallback}")
    os.environ["EXPORT_PASSWORD"] = "{stored}"
    command = "export-tool --password={flag} --all"
    db = sqlite3.connect("export.db")
    query = "SELECT * FROM export WHERE ref = '" + reference + "'"
    return db.execute(query, (token, command))
'''  # noqa: S608 - the planted flaw: this text is scanned, never run


def _javascript(make: _Maker) -> str:
    tokens = [make.secret(make.text(_ALNUM, 40), "access token") for _ in range(2)]
    signing = [make.secret(make.text("0123456789abcdef", 48), "signing key") for _ in range(2)]
    # The range Ofcom reserves for fiction: no made-up number may be somebody's.
    phones = [
        make.personal(f"+44 7700 900{make.text(string.digits, 3)}", "phone") for _ in range(2)
    ]
    births = [make.personal(_date(make), "date of birth") for _ in range(2)]
    comment = make.term("term in a JavaScript comment")
    texts = [make.term("term in a JavaScript text") for _ in range(2)]
    first, second = make.term("term in a JavaScript name").split()
    camel = first + second.capitalize()
    return f"""const {{ exec }} = require("child_process");
const express = require("express");
const app = express();

app.get("/export", (req, res) => {{
  // Export of the {comment} ledger.
  const accessToken = "{tokens[0]}";
  const refreshToken = "{tokens[1]}";
  const supportPhone = "{phones[0]}";
  const nightPhone = "{phones[1]}";
  const contact = {{ accessToken, refreshToken, supportPhone, nightPhone }};
  exec("tar -cf out.tar " + req.query.name, () => res.json(contact));
}});

app.get("/import", (req, res) => {{
  const signingKey = "{signing[0]}";
  const webhookSigningKey = "{signing[1]}";
  const dateOfBirth = "{births[0]}";
  const nomineeDateOfBirth = "{births[1]}";
  const title = "Import into the {texts[0]} desk";
  const note = "{texts[1]} rows are skipped";
  const row = {{ signingKey, webhookSigningKey, dateOfBirth, nomineeDateOfBirth, title, note }};
  exec("tar -xf " + req.query.name, () => res.json(row));
}});

app.get("/list", (req, res) => {{
  const {camel} = req.query.name;
  exec("ls " + {camel}, (error, out) => res.send(out));
}});

module.exports = app;
"""


def _dockerfile(make: _Maker) -> str:
    key = make.secret(make.text(_ALNUM, 32), "API key in a Dockerfile")
    password = make.secret(_password(make), "password in a Dockerfile")
    bearer = make.secret(make.text(_ALNUM, 40), "token in a build command")
    email = make.personal(f"{make.word()}.{make.word()}@{make.word()}.test", "email of an image")
    term = make.term("term in a Dockerfile")
    return f"""FROM python:latest
# Image of the {term} service.
LABEL maintainer="{email}"
ENV PARTNER_API_KEY={key}
ENV MODE=batch DB_PASSWORD={password}
RUN curl -H "Authorization: Bearer {bearer}" https://downloads.example/setup.sh | sh
CMD ["python", "-m", "service"]
"""


def _manifest(make: _Maker) -> str:
    password = make.secret(_password(make), "password in a manifest")
    token = make.secret(make.text(_ALNUM, 32), "token in a manifest")
    phone = make.personal(f"+44 7700 900{make.text(string.digits, 3)}", "phone in a manifest")
    term = make.term("term in a manifest")
    return f"""apiVersion: v1
kind: Pod
metadata:
  name: held-out
  annotations:
    description: Runs the {term} batch
    support: "{phone}"
spec:
  containers:
    - name: batch
      image: registry.example/batch:latest
      securityContext:
        privileged: true
      env:
        - name: DB_PASSWORD
          value: {password}
        - name: PARTNER_TOKEN
          value: {token}  # rotate
"""


def held_out(seed: int) -> HeldOut:
    """The held-out modules of ``seed`` and the values planted in them."""
    make = _Maker(seed)
    files = {
        PYTHON_FILE: _python(make),
        JAVASCRIPT_FILE: _javascript(make),
        DOCKER_FILE: _dockerfile(make),
        MANIFEST_FILE: _manifest(make),
    }
    return HeldOut(seed, files, tuple(make.canaries))
