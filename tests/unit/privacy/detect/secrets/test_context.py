"""``secret.context``: secrets that something else than an assignment names (#281)."""

import string

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.config import Settings
from codekavach.core.models import Language, RawCode
from codekavach.privacy.detect.build import masking_registry
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.detect.secrets.context import (
    ContextDetector,
    is_random_token,
    looks_made_up,
    names_a_secret,
)
from tests.support.perf import assert_within_budget, measure

PASSWORD = "Bafolun-4821-kerim!"  # pragma: allowlist secret
KEY = "q7Zx9LmT2vRb8KcWn4YpHs6D"  # pragma: allowlist secret
SETTINGS = Settings()

# Each is one way to write a secret that no assignment of a quoted text names. @@ is the value.
FORMS = [
    ("Dockerfile", Language.DOCKERFILE, "ENV API_KEY=@@\n"),
    ("Dockerfile", Language.DOCKERFILE, "ENV API_KEY @@\n"),
    ("Dockerfile", Language.DOCKERFILE, "ENV MODE=prod DB_PASS=@@ X=1\n"),
    ("Dockerfile", Language.DOCKERFILE, "ARG NPM_TOKEN=@@\n"),
    ("Dockerfile", Language.DOCKERFILE, "RUN export DB_PASSWORD=@@ && make\n"),
    ("Dockerfile", Language.DOCKERFILE, "RUN mysql --password @@ -e 'select 1'\n"),
    ("run.sh", Language.SHELL, "DB_PASSWORD=@@ ./run\n"),
    ("a.properties", Language.UNKNOWN, "db.password @@\n"),
    ("a.properties", Language.UNKNOWN, "db.password=@@   \n"),
    ("a.conf", Language.UNKNOWN, "requirepass @@\npassword=@@;\n"),
    ("a.yaml", Language.YAML, "db:\n  password: @@  # note\n"),
    ("a.yaml", Language.YAML, "env:\n  - name: DB_PASSWORD\n    value: @@\n"),
    ("a.yaml", Language.YAML, "env: {DB_PASSWORD: @@, MODE: prod}\n"),
    ("a.yaml", Language.YAML, "db:\n  password: >-\n    @@\n  port: 1\n"),
    ("a.yaml", Language.YAML, "db:\n  password:\n    @@\n"),
    ("a.json", Language.JSON, '[{"name": "DB_PASSWORD", "value": "@@"}]\n'),
    ("a.xml", Language.XML, "<password>@@</password>\n"),
    ("a.xml", Language.XML, '<add key="DbPassword" value="@@"/>\n'),
    ("a.xml", Language.XML, '<property name="password"><value>@@</value></property>\n'),
    ("a.tf", Language.TERRAFORM, 'variable "db_password" {\n  type = any\n  default = "@@"\n}\n'),
    ("a.sql", Language.SQL, "CREATE USER bob IDENTIFIED BY '@@';\n"),
    ("a.sql", Language.SQL, "ALTER ROLE bob WITH PASSWORD '@@';\n"),
    ("a.sql", Language.SQL, "INSERT INTO u (a, password) VALUES ('(', '@@'), (f(1, 2), '@@');\n"),
    ("a.py", Language.PYTHON, 'os.environ["DB_PASSWORD"] = "@@"\n'),
    ("a.py", Language.PYTHON, 'db_password: str | None = "@@"\n'),
    ("a.py", Language.PYTHON, 'x = os.getenv("DB_PASSWORD", "@@")\n'),
    ("a.py", Language.PYTHON, 'x = settings.db_password or "@@"\n'),
    ("a.py", Language.PYTHON, 'if password == "@@":\n    pass\n'),
    ("a.py", Language.PYTHON, "# old password: @@\n"),
    ("a.py", Language.PYTHON, "# the password was @@ until May\n"),
    ("a.py", Language.PYTHON, "# deploy with API_KEY=@@\n"),
    ("a.py", Language.PYTHON, 'run("mysql --password=@@ -e x")\n'),
    ("a.py", Language.PYTHON, 'get("https://x.example/a?token=@@")\n'),
    ("a.py", Language.PYTHON, 'passphrase = "@@"\n'),
    ("a.json", Language.JSON, '{"dbPass": "@@", "port": 1}\n'),
    ("a.js", Language.JAVASCRIPT, "const x = process.env.DB_PASSWORD || '@@';\n"),
    ("a.java", Language.JAVA, 'source.setPassword("@@");\nif (password.equals("@@")) {}\n'),
    ("a.php", Language.PHP, "define('DB_PASSWORD', '@@');\n"),
]  # fmt: skip


def hidden(text: str, path: str, language: Language) -> str:
    """``text`` as the redactor leaves it, with every native secret detector."""
    spans = detect_all(
        RawCode(text),
        path=path,
        language=language,
        settings=SETTINGS,
        registry=masking_registry(),
    )
    data = text.encode()
    for span in reversed(spans):
        data = data[: span.start_byte] + b"<S>" + data[span.end_byte :]
    return data.decode()


@pytest.mark.parametrize(("path", "language", "form"), FORMS)
def test_a_secret_is_hidden_and_the_code_around_it_stays(
    path: str, language: Language, form: str
) -> None:
    for value in (PASSWORD, KEY):
        shown = hidden(form.replace("@@", value), path, language)
        assert shown == form.replace("@@", "<S>")


def test_a_comment_after_a_value_goes_with_it_where_the_format_has_none() -> None:
    text = f"db.password={PASSWORD} # the old one: hunter\nport=1\n"
    assert hidden(text, "a.properties", Language.UNKNOWN) == "db.password=<S>\nport=1\n"


@pytest.mark.parametrize(
    ("path", "language", "text"),
    [
        ("a.py", Language.PYTHON, 'if token == "admin":\n    check(password)\n'),
        ("a.py", Language.PYTHON, 'fields = ["password", "username", "email"]\n'),
        ("a.py", Language.PYTHON, '# the token is a string\nraw = password.encode("utf-8")\n'),
        ("a.py", Language.PYTHON, '# password: the password of the user\nx = get_token("id_2")\n'),
        ("a.py", Language.PYTHON, 'suite = "TLS_DH_anon_WITH_RC4_128_MD5 is weak"\n'),
        ("a.py", Language.PYTHON, "login(user, password=user.password1, token=tokens2)\n"),
        ("a.java", Language.JAVA, "AlgorithmIdentifier x = Sha256WithRsa2048Encryption1;\n"),
        ("a.js", Language.JAVASCRIPT, "return `Bearer ${token}`;\n"),
        ("Dockerfile", Language.DOCKERFILE, "RUN pip install flask==2.0.1\nENV PASSWORD=$PASS1\n"),
        ("a.yaml", Language.YAML, "uses: actions/checkout@v4\npassword: ${{ secrets.DB }}\n"),
        ("a.yaml", Language.YAML, "auth:\n  enabled: true\n  kind: oidc\n  issuer: https://a.b\n"),
        ("a.tf", Language.TERRAFORM, "password = var.db_password\n"),
        ("a.sql", Language.SQL, "SELECT id, password FROM users WHERE name = 'bob';\n"),
        ("a.sql", Language.SQL, "INSERT INTO u (name, password) VALUES ('bob-2', ?);\n"),
        ("prompt", Language.UNKNOWN, "a placeholder such as <SECRET:aws_access_key:1>\n"),
    ],
)
def test_code_that_only_speaks_of_secrets_is_left_alone(
    path: str, language: Language, text: str
) -> None:
    assert ContextDetector().detect(RawCode(text), path=path, language=language) == []


def test_a_random_token_that_nothing_names_is_hidden_in_words_and_not_in_code() -> None:
    assert hidden(f"# see {KEY} for more\n", "a.py", Language.PYTHON) == "# see <S> for more\n"
    assert (
        hidden(f"RUN echo {KEY} > k\n", "Dockerfile", Language.DOCKERFILE) == "RUN echo <S> > k\n"
    )
    code = f"call({KEY})\n"
    assert hidden(code, "a.py", Language.PYTHON) == code


@pytest.mark.parametrize("name", ["db_pass", "PASSPHRASE", "awsCredentials", "encryptionKey"])
def test_names_of_secrets_that_an_assignment_alone_does_not_prove(name: str) -> None:
    assert names_a_secret(name)


@pytest.mark.parametrize("name", ["pass_rate", "key", "passwordHint", "salt_lake_city"])
def test_names_that_are_about_something_else(name: str) -> None:
    assert not names_a_secret(name)


def test_what_looks_made_up() -> None:
    assert looks_made_up(PASSWORD) and is_random_token(KEY)
    assert not any(map(looks_made_up, ["admin", "12345678", "two words 2", "first-name"]))
    assert not any(
        map(is_random_token, ["getElementsByTagNameNS2ForAll", "a" * 30, "f" * 20 + "1"])
    )


@given(
    st.text(string.ascii_letters + string.digits + "!#%+=.:/-_", min_size=8, max_size=40).filter(
        lambda value: value[0].isalnum()
    )
)
def test_any_value_after_a_password_in_a_configuration_file_is_hidden(value: str) -> None:
    if value.lower() in {"undefined"}:
        return
    for path, language, form in (
        ("Dockerfile", Language.DOCKERFILE, "ENV DB_PASSWORD=@@\n"),
        ("a.properties", Language.UNKNOWN, "db.password=@@\n"),
        ("a.yaml", Language.YAML, "password: @@ # x\n"),
        ("a.xml", Language.XML, "<password>@@</password>\n"),
    ):
        assert value not in hidden(form.replace("@@", value), path, language).replace("<S>", "")


@pytest.mark.parametrize(
    "hostile",
    [
        "password " * 12_000, "password: " * 12_000, "password=" * 12_000, "<password " * 12_000,
        "insert into a (" * 8_000, "insert into a (password) values (" + "(" * 90_000,
        "name: password\n" * 8_000, 'variable "password" {' * 5_000, "aA1" * 33_000,
        "identified by " * 8_000, "password:\n" * 12_000, "password: |\n" + " x\n" * 40_000,
        '"password", "' * 9_000, "password:" + " " * 100_000, "?token=" * 15_000,
        "<property name='password'" * 5_000, "password: a a" + " a" * 50_000,
    ],
)  # fmt: skip
def test_a_crafted_file_takes_linear_time(hostile: str) -> None:
    for language in (Language.PYTHON, Language.YAML, Language.UNKNOWN):
        took = measure(
            lambda language=language: ContextDetector().detect(  # type: ignore[misc]
                RawCode(hostile), path="a.conf", language=language
            )
        )
        assert_within_budget(took, 3.0)
