"""The one authenticated GitHub HTTP client (ADR-0003 exception: a named non-LLM transport).

Owning epic: E34.

This is the only module of the GitHub integration that imports a network client library. It
carries no finding text of its own: callers pass already-masked payloads. Features: bearer-token
auth, REST and GraphQL calls, Link-header pagination, primary rate limit handling (waits until
``x-ratelimit-reset`` when the remaining quota is zero), secondary limit handling
(``retry-after``), exponential backoff on 5xx and network errors, and a hard ceiling on the
total wait so a run never hangs. ``offline`` makes every call raise before a socket is opened.
The token is held in a private attribute and never logged or put in an error message.
"""

import time
from collections.abc import Callable, Iterator, Mapping
from typing import Any, Final

import httpx

from codekavach.core.log import get_logger
from codekavach.integrations.github.etag import EtagCache

_LOG = get_logger(__name__)
API_VERSION: Final = "2022-11-28"
DEFAULT_API_URL: Final = "https://api.github.com"
USER_AGENT: Final = "codekavach-github-integration"
MAX_WAIT_SECONDS: Final = 120.0


class GitHubError(Exception):
    """A GitHub call failed; ``status`` is the HTTP status or 0 for a transport failure.

    ``code`` is one of ``gh_http``, ``gh_network``, ``gh_rate_limited``, ``gh_validation_failed``,
    ``gh_feature_unavailable`` or ``gh_offline``. No message carries a response body.
    """

    def __init__(self, message: str, *, status: int = 0, code: str = "gh_http") -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class OfflineError(GitHubError):
    """The call was refused because the run is offline."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="gh_offline")


class GitHubClient:
    """A small, rate-limit-aware client for the REST and GraphQL APIs."""

    def __init__(
        self,
        token: str | None,
        *,
        api_url: str = DEFAULT_API_URL,
        offline: bool = False,
        max_retries: int = 4,  # five attempts in all
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        etag_cache: EtagCache | None = None,
    ) -> None:
        self._token = token
        self._base = api_url.rstrip("/")
        self._offline = offline
        self._max_retries = max_retries
        self._sleep = sleep
        self._waited = 0.0
        self._etags = etag_cache
        self.requests_made = 0
        self.rate_limit: dict[str, int] = {}
        self._http = httpx.Client(
            timeout=timeout, transport=transport, follow_redirects=False, trust_env=False
        )

    def close(self) -> None:
        """Release the connection pool."""
        self._http.close()

    def __enter__(self) -> "GitHubClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def has_token(self) -> bool:
        """Whether a token is configured."""
        return bool(self._token)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": USER_AGENT,
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _url(self, path: str) -> str:
        return path if path.startswith("https://") else f"{self._base}{path}"

    def _delay(self, response: httpx.Response, attempt: int) -> float | None:
        """Seconds to wait before a retry, or ``None`` when the response is final."""
        status = response.status_code
        retry_after = response.headers.get("retry-after")
        remaining = response.headers.get("x-ratelimit-remaining")
        if status in (403, 429) and (retry_after or remaining == "0"):
            if retry_after and retry_after.isdigit():
                return float(retry_after) + 1.0
            reset = response.headers.get("x-ratelimit-reset")
            if reset and reset.isdigit():
                return max(1.0, float(reset) - time.time() + 1.0)
            return 60.0
        if status in (500, 502, 503, 504):
            return min(2.0**attempt, 30.0)
        return None

    def request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, Any] | None = None,
        ok: tuple[int, ...] = (),
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        """One call with retries; raises ``GitHubError`` unless the status is 2xx or in ``ok``.

        A primary or secondary rate limit (403 with ``retry-after`` or no quota left, or 429) is
        retried with back-off; after ``max_retries + 1`` attempts it raises ``gh_rate_limited``.
        """
        if self._offline:
            raise OfflineError("offline: GitHub was not contacted")
        attempt = 0
        while True:
            self.requests_made += 1
            try:
                response = self._http.request(
                    method,
                    self._url(path),
                    json=json,
                    params=params,
                    headers={**self._headers(), **(headers or {})},
                )
            except httpx.TransportError as error:
                if attempt >= self._max_retries:
                    raise GitHubError(
                        f"network error: {type(error).__name__}", code="gh_network"
                    ) from None
                delay: float | None = min(2.0**attempt, 30.0)
                limited = False
            else:
                self._note_rate_limit(response)
                delay = self._delay(response, attempt)
                limited = response.status_code in (403, 429) and delay is not None
                if delay is None:
                    return self._checked(response, method, path, ok)
                if attempt >= self._max_retries:
                    if limited:
                        raise GitHubError(
                            f"GitHub rate limit persisted after {attempt + 1} attempts",
                            status=response.status_code,
                            code="gh_rate_limited",
                        )
                    return self._checked(response, method, path, ok)
            attempt += 1
            if delay is None or self._waited + delay > MAX_WAIT_SECONDS:
                raise GitHubError(
                    "rate limit or server error persisted; giving up",
                    code="gh_rate_limited" if limited else "gh_http",
                )
            _LOG.warning("github.backoff", extra={"delay": delay, "attempt": attempt})
            self._waited += delay
            self._sleep(delay)

    def _note_rate_limit(self, response: httpx.Response) -> None:
        """Keep the last ``x-ratelimit-remaining`` and ``x-ratelimit-reset`` seen."""
        for header, name in (
            ("x-ratelimit-remaining", "remaining"),
            ("x-ratelimit-reset", "reset"),
        ):
            value = response.headers.get(header)
            if value is not None and value.isdigit():
                self.rate_limit[name] = int(value)

    @staticmethod
    def _checked(
        response: httpx.Response, method: str, path: str, ok: tuple[int, ...]
    ) -> httpx.Response:
        if response.is_success or response.status_code in ok:
            return response
        message = _error_message(response)
        raise GitHubError(f"GitHub {method} {path} failed: {message}", status=response.status_code)

    def get_json(self, path: str, **params: Any) -> Any:
        """GET and decode JSON; with an entity-tag cache a repeated read is conditional.

        A 304 answer returns the cached body without a second download.
        """
        query = params or None
        if self._etags is None:
            return self.request("GET", path, params=query).json()
        key = self._etags.key(self._url(path), query)
        cached = self._etags.get(key)
        extra = {"If-None-Match": cached[0]} if cached else None
        response = self.request("GET", path, params=query, ok=(304,), headers=extra)
        if response.status_code == 304 and cached is not None:
            return cached[1]
        body = response.json()
        etag = response.headers.get("etag")
        if etag:
            self._etags.put(key, etag, body)
        return body

    def paginate(self, path: str, **params: Any) -> Iterator[Any]:
        """Yield every item of a list endpoint, following ``Link: rel=next``."""
        url: str | None = path
        query: dict[str, Any] | None = {"per_page": 100, **params}
        while url:
            response = self.request("GET", url, params=query)
            data = response.json()
            yield from data if isinstance(data, list) else data.get("items", [])
            url = response.links.get("next", {}).get("url")
            query = None

    def graphql(self, query: str, variables: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Run a GraphQL query; raises on transport or GraphQL errors."""
        # GitHub Enterprise Server has REST under /api/v3 and GraphQL beside it.
        server = self._base.removesuffix("/api/v3")
        path = "/graphql" if server == self._base else f"{server}/api/graphql"
        response = self.request(
            "POST", path, json={"query": query, "variables": dict(variables or {})}
        )
        body = response.json()
        if body.get("errors"):
            first = body["errors"][0]
            said = str(first.get("message", "unknown error"))[:200]
            limited = first.get("type") == "RATE_LIMITED"  # answered with status 200
            raise GitHubError(
                f"GitHub GraphQL error: {said}",
                status=response.status_code,
                code="gh_rate_limited" if limited else "gh_http",
            )
        data: dict[str, Any] = body.get("data") or {}
        return data


def _error_message(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return f"HTTP {response.status_code}"
    if isinstance(body, dict) and body.get("message"):
        return f"HTTP {response.status_code}: {str(body['message'])[:200]}"
    return f"HTTP {response.status_code}"
