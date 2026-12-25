"""How often somebody may guess a password.

Owning epic: E32.

Guesses are counted in three ways, and only a wrong one costs anything:

- per address **and** account: after ``per_minute`` wrong guesses that address waits a minute for
  that account, and each further one doubles the wait, up to a quarter of an hour;
- per address: ``ADDRESS_FACTOR`` times as many a minute over all accounts, which bounds one
  machine trying many names without letting a few typing errors block an office behind one address;
- per account: ``ACCOUNT_FACTOR`` times as many a minute from everywhere. An address the account
  signed in from before is not held to this one, so somebody who guesses from elsewhere cannot keep
  the owner out.

An IPv6 network of 64 bits counts as one address, because its holder can use any address in it.

Everything is held in the memory of the process: a restart forgets it.
"""

import ipaddress
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

Clock = Callable[[], float]

WINDOW_SECONDS: Final = 60.0
FIRST_WAIT_SECONDS: Final = 60.0
LONGEST_WAIT_SECONDS: Final = 900.0
FORGET_SECONDS: Final = 3600.0
"""An address and account without an attempt for this long start again from nothing."""
ADDRESS_FACTOR: Final = 3
ACCOUNT_FACTOR: Final = 5
KNOWN_LIMIT: Final = 10_000
SWEEP_AT: Final = 1024


def source_of(address: str) -> str:
    """What is counted as one client: an IPv4 address, or the /64 network of an IPv6 address."""
    try:
        parsed = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:  # no address, as with a test client or a Unix socket
        return address
    if isinstance(parsed, ipaddress.IPv4Address):
        return str(parsed)
    if parsed.ipv4_mapped is not None:
        return str(parsed.ipv4_mapped)
    return str(ipaddress.ip_network((parsed, 64), strict=False))


class RateLimiter:
    """A sliding one-minute window per key (client address or caller)."""

    def __init__(self, per_minute: int, clock: Clock = time.monotonic) -> None:
        self._limit = per_minute
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    SWEEP_AT: Final = SWEEP_AT  # keys kept before idle ones are evicted

    def hit(self, key: str) -> float | None:
        """Record an attempt; returns seconds to wait when over the limit, else ``None``."""
        now = self._clock()
        with self._lock:
            if len(self._hits) >= self.SWEEP_AT:
                self._sweep(now)
            window = self._hits.setdefault(key, deque())
            while window and now - window[0] > WINDOW_SECONDS:
                window.popleft()
            if len(window) >= self._limit:
                return float(max(1.0, WINDOW_SECONDS - (now - window[0])))
            window.append(now)
            return None

    def undo(self, key: str) -> None:
        """Take back the latest attempt of ``key``, so a successful login costs nothing."""
        with self._lock:
            window = self._hits.get(key)
            if window:
                window.pop()
            if not window:
                self._hits.pop(key, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._hits)

    def _sweep(self, now: float) -> None:
        """Drop keys with no attempt inside the window (caller holds the lock)."""
        idle = [k for k, w in self._hits.items() if not w or now - w[-1] > WINDOW_SECONDS]
        for key in idle:
            del self._hits[key]


@dataclass
class _Guesses:
    """The wrong guesses one address made for one account."""

    count: int = 0
    blocked_until: float = 0.0
    last: float = 0.0


class LoginThrottle:
    """Counts password guesses; ``attempt`` before the check, ``succeeded`` after a right one."""

    def __init__(self, per_minute: int, clock: Clock = time.monotonic) -> None:
        self._limit = max(1, per_minute)
        self._clock = clock
        self._addresses = RateLimiter(self._limit * ADDRESS_FACTOR, clock)
        self._accounts = RateLimiter(self._limit * ACCOUNT_FACTOR, clock)
        self._pairs: dict[tuple[str, str], _Guesses] = {}
        self._known: dict[tuple[str, str], None] = {}
        self._lock = threading.Lock()

    def attempt(self, address: str, account: str) -> float | None:
        """Count a guess before it is checked; seconds to wait when it may not be made.

        Counting first keeps many requests sent at the same moment within the limit too.
        """
        address = source_of(address)
        pair = (address, account)
        now = self._clock()
        with self._lock:
            found = self._pairs.get(pair)
            if found is not None and now - found.last > FORGET_SECONDS:
                found = None
            if found is not None and now < found.blocked_until:
                return max(1.0, found.blocked_until - now)
            known = pair in self._known
        wait = self._addresses.hit(address)
        if wait is not None:
            return wait
        if not known and (wait := self._accounts.hit(account)) is not None:
            self._addresses.undo(address)
            return wait
        with self._lock:
            if len(self._pairs) >= SWEEP_AT:
                self._forget(now)
            guesses = self._pairs[pair] = found or _Guesses()
            guesses.count += 1
            guesses.last = now
            if guesses.count >= self._limit:
                wait = FIRST_WAIT_SECONDS * 2.0 ** min(guesses.count - self._limit, 16)
                guesses.blocked_until = now + min(wait, LONGEST_WAIT_SECONDS)
        return None

    def succeeded(self, address: str, account: str) -> None:
        """The guess was right: it costs nothing, and the address is known for this account."""
        address = source_of(address)
        pair = (address, account)
        with self._lock:
            known = pair in self._known
            self._pairs.pop(pair, None)
            self._known.pop(pair, None)
            self._known[pair] = None  # the latest one last
            if len(self._known) > KNOWN_LIMIT:
                del self._known[next(iter(self._known))]
        self._addresses.undo(address)
        if not known:
            self._accounts.undo(account)

    def _forget(self, now: float) -> None:
        """Drop pairs without a recent attempt (caller holds the lock)."""
        for pair in [p for p, g in self._pairs.items() if now - g.last > FORGET_SECONDS]:
            del self._pairs[pair]


__all__ = ["LoginThrottle", "RateLimiter", "source_of"]
