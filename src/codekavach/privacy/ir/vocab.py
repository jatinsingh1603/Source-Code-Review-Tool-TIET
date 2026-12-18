"""The closed vocabularies of the L4 abstract facts (E27-01).

Owning epic: E27.

Every value an L4 payload carries comes from one of these enumerations, an allow-listed public API
name or a small clamped integer, so a payload cannot spell client text. Adding a member changes
what a model may receive and is a vocabulary version bump: raise ``VOCABULARY_VERSION`` and the
prompt version of E27-02 together, because a model prompted with version 1 must not silently
receive version 2 tokens.
"""

from enum import StrEnum
from typing import Final

VOCABULARY_VERSION: Final = 1


class SourceKind(StrEnum):
    """Where untrusted data enters."""

    HTTP_PARAM = "http_param"
    HTTP_HEADER = "http_header"
    HTTP_BODY = "http_body"
    HTTP_COOKIE = "http_cookie"
    PATH_PARAM = "path_param"
    CLI_ARG = "cli_arg"
    ENV_VAR = "env_var"
    FILE_READ = "file_read"
    DB_READ = "db_read"
    MESSAGE_QUEUE = "message_queue"
    RPC_ARG = "rpc_arg"
    DESERIALISED_INPUT = "deserialised_input"
    UNKNOWN = "unknown"


class SinkKind(StrEnum):
    """Where data does harm."""

    SQL_EXECUTE = "sql_execute"
    OS_COMMAND = "os_command"
    FILE_PATH = "file_path"
    HTTP_REQUEST = "http_request"
    TEMPLATE_RENDER = "template_render"
    HTML_OUTPUT = "html_output"
    DESERIALISE = "deserialise"
    CODE_EVAL = "code_eval"
    LDAP_QUERY = "ldap_query"
    XPATH_QUERY = "xpath_query"
    REDIRECT = "redirect"
    LOG_WRITE = "log_write"
    CRYPTO_OPERATION = "crypto_operation"
    UNKNOWN = "unknown"


class SanitiserKind(StrEnum):
    """What neutralises data on the way to a sink; ``none`` records the absence."""

    PARAMETERISED_QUERY = "parameterised_query"
    ESCAPE_HTML = "escape_html"
    ESCAPE_SHELL = "escape_shell"
    ESCAPE_SQL = "escape_sql"
    PATH_NORMALISE_AND_CHECK = "path_normalise_and_check"
    ALLOWLIST_CHECK = "allowlist_check"
    TYPE_CAST = "type_cast"
    LENGTH_CHECK = "length_check"
    REGEX_VALIDATE = "regex_validate"
    ENCODE_URL = "encode_url"
    NONE = "none"


class GuardKind(StrEnum):
    """A check between source and sink that local analysis recognised."""

    NULL_CHECK = "null_check"
    BOUNDS_CHECK = "bounds_check"
    AUTHENTICATION_CHECK = "authentication_check"
    AUTHORISATION_CHECK = "authorisation_check"
    ROLE_COMPARISON = "role_comparison"
    OWNERSHIP_COMPARISON = "ownership_comparison"
    FEATURE_FLAG = "feature_flag"
    EXCEPTION_HANDLER = "exception_handler"
    EARLY_RETURN = "early_return"
    UNKNOWN = "unknown"


class TypeFact(StrEnum):
    """The coarse type of a value on the path; a user-defined type never carries its name."""

    STRING = "string"
    BYTES = "bytes"
    INTEGER = "integer"
    FLOAT = "float"
    BOOLEAN = "boolean"
    COLLECTION = "collection"
    USER_DEFINED = "user_defined"
    FRAMEWORK_REQUEST = "framework_request"
    FRAMEWORK_RESPONSE = "framework_response"
    UNKNOWN = "unknown"


class FrameworkContext(StrEnum):
    """The kind of entry point the candidate sits in."""

    FLASK_ROUTE = "flask_route"
    DJANGO_VIEW = "django_view"
    EXPRESS_ROUTE = "express_route"
    SPRING_CONTROLLER = "spring_controller"
    ASPNET_ACTION = "aspnet_action"
    RAILS_ACTION = "rails_action"
    LAMBDA_HANDLER = "lambda_handler"
    NONE = "none"


class SkeletonClass(StrEnum):
    """The shape of a string literal on the path; never its text."""

    SQL_SELECT = "sql_select"
    SQL_INSERT = "sql_insert"
    SQL_UPDATE = "sql_update"
    SQL_DELETE = "sql_delete"
    SQL_DDL = "sql_ddl"
    SHELL_COMMAND = "shell_command"
    URL = "url"
    FILESYSTEM_PATH = "filesystem_path"
    FORMAT_STRING = "format_string"
    REGULAR_EXPRESSION = "regular_expression"
    HTML = "html"
    NATURAL_LANGUAGE = "natural_language"
    OPAQUE = "opaque"


class PositionFact(StrEnum):
    """Where a sanitiser or guard sits relative to the path."""

    BEFORE_SINK = "before_sink"
    AFTER_SOURCE = "after_source"
    BETWEEN = "between"
    NOT_ON_PATH = "not_on_path"


# The family tokens a callee off the public allowlist collapses to.
API_FAMILIES: Final = frozenset(
    {
        "db.execute",
        "http.request",
        "fs.open",
        "proc.spawn",
        "template.render",
        "crypto.hash",
        "unknown",
    }
)

# The numeric attributes a fact may carry, and the clamp that keeps a count from fingerprinting
# one function (threat G4).
NUMERIC_ATTRIBUTES: Final = (
    "param_index",
    "path_length",
    "concat_count",
    "distinct_sinks",
    "branch_count",
    "loop_depth",
    "occurrences",
)
CLAMP: Final = 32
