"""LLM budget: token, request and cost limits for one scan, and the pre-flight estimate (E22-03).

Owning epic: E22 to E24. Normative layout: docs/ARCHITECTURE.md section 3.

``ScanBudget`` counts what a scan has used (requests, input and output tokens as the provider
reports them, and the estimated cost) and says when a limit of ``llm.budget`` is reached.

**The worst case is reserved first.** Before a request goes, ``reserve`` sets aside its estimated
input and its whole output limit; a request whose worst case would pass a limit is not sent, so
the total stays under the limit instead of being noticed after it was passed. ``settle`` replaces
the reservation by what the provider reports. While other requests are still out, a reservation
that only their unused room blocks waits for them, so the result does not depend on how many
workers there are. After the first refusal the scan sends nothing more: the candidates left are
failed with ``llm_budget_exhausted`` and the deterministic findings stay as they are. Exhausting a
budget is not a privacy block and does not use the privacy exit code.

**Prices are not shipped** (ADR-0013). Vendor prices change and differ per contract, so a table in
the code would be wrong sooner or later. The operator states what they pay,
``price_input_per_mtok`` and ``price_output_per_mtok`` of the provider (US dollars per million
tokens); without them the cost is reported as unknown, a cost limit cannot be applied, and the
configuration check says so (CK-CFG-080).
"""

import math
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from codekavach.config.models.llm import BudgetSettings, ProviderSettings
from codekavach.core.notices import INPUT_MEASURED, INPUT_SIZE, token_words
from codekavach.core.store.spend import DailySpend
from codekavach.llm.providers.base import Usage
from codekavach.llm.providers.request import estimate_tokens

_PER_MILLION: Final = 1_000_000


@dataclass(frozen=True, slots=True)
class Prices:
    """US dollars per million tokens; ``None`` when unknown."""

    input_per_mtok: float | None = None
    output_per_mtok: float | None = None

    @property
    def known(self) -> bool:
        """Whether both prices are configured."""
        return self.input_per_mtok is not None and self.output_per_mtok is not None

    def cost(self, input_tokens: int, output_tokens: int) -> float | None:
        """The cost of the given tokens, or ``None`` when a price is unknown."""
        if self.input_per_mtok is None or self.output_per_mtok is None:
            return None
        return (
            input_tokens * self.input_per_mtok + output_tokens * self.output_per_mtok
        ) / _PER_MILLION


def prices_for(provider: ProviderSettings) -> Prices:
    """The prices configured on ``provider``."""
    found = provider.prices
    return Prices() if found is None else Prices(*found)


@dataclass(frozen=True, slots=True)
class Reservation:
    """What one request may use at most."""

    input_tokens: int
    output_tokens: int


@dataclass(frozen=True, slots=True)
class Spent:
    """What other models of the same scan used before; the limits are those of the scan."""

    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0  # without what a model without prices used

    @classmethod
    def of(cls, summaries: Sequence[Mapping[str, object]]) -> "Spent":
        """The sum of the ``summary`` of each of them."""

        def total(name: str) -> float:
            values = (each.get(name) for each in summaries)
            return sum(value for value in values if isinstance(value, int | float))

        return cls(
            int(total("requests")),
            int(total("input_tokens")),
            int(total("output_tokens")),
            float(total("cost_usd")),
        )


@dataclass(slots=True)
class ScanBudget:
    """What one scan has spent, against ``llm.budget``; safe to use from several threads."""

    limits: BudgetSettings
    prices: Prices
    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_hits: int = 0
    daily: DailySpend | None = None  # needed for ``max_cost_usd_per_day``
    stopped_by: str | None = None  # the limit that ended the scan's requests
    before: Spent = Spent()
    _out: list[Reservation] = field(default_factory=list)
    _changed: threading.Condition = field(default_factory=threading.Condition)

    @property
    def cost_usd(self) -> float | None:
        """The estimated cost so far, or ``None`` when the prices are unknown."""
        return self.prices.cost(self.input_tokens, self.output_tokens)

    def _passes(self, need: Reservation, *, with_reserved: bool) -> str | None:
        """The first limit that ``need`` on top of what is used would pass, else ``None``."""
        held = [*(self._out if with_reserved else ()), need]
        more_in = sum(each.input_tokens for each in held)
        more_out = sum(each.output_tokens for each in held)
        limits, before = self.limits, self.before
        cost = self.prices.cost(self.input_tokens + more_in, self.output_tokens + more_out)
        totals: tuple[tuple[str, float | None, float | None], ...] = (
            ("max_requests", limits.max_requests, before.requests + self.requests + len(held)),
            (
                "max_total_input_tokens",
                limits.max_total_input_tokens,
                before.input_tokens + self.input_tokens + more_in,
            ),
            (
                "max_total_output_tokens",
                limits.max_total_output_tokens,
                before.output_tokens + self.output_tokens + more_out,
            ),
            ("max_cost_usd", limits.max_cost_usd, None if cost is None else before.cost_usd + cost),
        )
        for name, limit, total in totals:
            if limit is not None and total is not None and total > limit:
                return name
        day = limits.max_cost_usd_per_day
        cost = self._cost(need)
        if day is not None and self.daily is not None and cost is not None:
            # the day's file already counts what this scan holds in reserve
            held_cost = 0.0 if with_reserved else sum(self._cost(each) or 0.0 for each in self._out)
            if self.daily.total() - held_cost + cost > day:
                return "max_cost_usd_per_day"
        return None

    def _cost(self, need: Reservation) -> float | None:
        return self.prices.cost(need.input_tokens, need.output_tokens)

    def _hold(self, need: Reservation) -> bool:
        """Keep ``need`` reserved; ``False`` when another scan took the day's last money first."""
        cost = self._cost(need)
        day = self.limits.max_cost_usd_per_day
        if self.daily is not None and cost is not None and not self.daily.reserve(cost, day):
            return False
        self._out.append(need)
        return True

    def reserve(self, need: Reservation, *, final: bool = True) -> str | None:
        """Set ``need`` aside, or name the limit it would pass.

        A refusal ends the scan's requests (``stopped_by``) unless ``final`` is false, which is
        for an optional second request with more room: the next candidate may still fit.
        """
        with self._changed:
            while self.stopped_by is None:
                limit = self._passes(need, with_reserved=True)
                if limit is None:
                    if self._hold(need):
                        return None
                    limit = "max_cost_usd_per_day"
                elif self._out and self._passes(need, with_reserved=False) is None:
                    self._changed.wait()  # only the room other requests may not use is missing
                    continue
                if final:
                    self.stopped_by = limit
                    self._changed.notify_all()
                return limit
            return self.stopped_by

    def settle(self, need: Reservation, usage: Usage | None) -> None:
        """Release ``need`` and count what the request used; ``None``: it was never sent."""
        with self._changed:
            self._out.remove(need)
            used = usage or Usage()
            if usage is not None:
                self.requests += 1
                self.input_tokens += used.input_tokens
                self.output_tokens += used.output_tokens
            cost = self.prices.cost(used.input_tokens, used.output_tokens)
            held = self._cost(need)
            if self.daily is not None and cost is not None and held is not None:
                self.daily.add(cost - held)
            self._changed.notify_all()

    def resume(self, usage: Mapping[str, object]) -> None:
        """Start from the ``summary`` an earlier part of the same scan wrote.

        A review that a limit stopped stays stopped.
        """
        for name in ("requests", "input_tokens", "output_tokens", "cache_hits"):
            value = usage.get(name)
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                setattr(self, name, value)
        stopped = usage.get("stopped_by")
        self.stopped_by = stopped if isinstance(stopped, str) else None

    def count_cache_hit(self) -> None:
        """Count one answer served from the response cache."""
        with self._changed:
            self.cache_hits += 1

    def summary(self) -> dict[str, object]:
        """The figures for the scan summary and the log."""
        return {
            "requests": self.requests,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_hits": self.cache_hits,
            "cost_usd": None if self.cost_usd is None else round(self.cost_usd, 6),
            "stopped_by": self.stopped_by,
        }


@dataclass(frozen=True, slots=True)
class PlannedCalls:
    """``count`` requests of one task: the size of each prompt and the room for each answer."""

    prompt_bytes: tuple[int, ...]
    output_tokens: int


@dataclass(frozen=True, slots=True)
class Estimate:
    """A pre-flight estimate: the most a scan is expected to ask for before retries."""

    requests: int
    input_tokens: int
    output_tokens: int
    cost_usd: float | None
    input_basis: str = INPUT_SIZE

    def describe(self) -> str:
        """One line for the operator."""
        cost = "cost unknown" if self.cost_usd is None else f"about ${self.cost_usd:.4f}"
        return (
            f"up to {self.requests} requests, "
            f"{token_words(self.input_tokens, self.output_tokens, basis=self.input_basis)}, {cost}"
        )


def together(estimates: Sequence[Estimate]) -> Estimate:
    """The sum of what several models are asked; the cost is unknown when one of them is."""
    costs = [each.cost_usd for each in estimates]
    known = [cost for cost in costs if cost is not None]
    measured = all(each.input_basis == INPUT_MEASURED for each in estimates)
    return Estimate(
        sum(each.requests for each in estimates),
        sum(each.input_tokens for each in estimates),
        sum(each.output_tokens for each in estimates),
        sum(known) if len(known) == len(costs) else None,
        INPUT_MEASURED if measured else INPUT_SIZE,
    )


def estimate_scan(
    calls: Sequence[PlannedCalls], provider: ProviderSettings, token_ratio: float | None = None
) -> Estimate:
    """Estimate the planned calls; contacts nothing (no token-count API).

    ``token_ratio`` is how many input tokens this model reported for each one estimated from the
    size of the text, as an earlier scan measured it (ADR-0039).
    """
    requests = sum(len(each.prompt_bytes) for each in calls)
    by_size = sum(estimate_tokens(size) for each in calls for size in each.prompt_bytes)
    input_tokens = math.ceil(by_size * (token_ratio or 1.0))
    output_tokens = sum(len(each.prompt_bytes) * each.output_tokens for each in calls)
    cost = prices_for(provider).cost(input_tokens, output_tokens)
    basis = INPUT_SIZE if token_ratio is None else INPUT_MEASURED
    return Estimate(requests, input_tokens, output_tokens, cost, basis)
