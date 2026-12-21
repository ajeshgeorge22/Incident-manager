"""Approximate list prices (USD per million tokens) for cost tracking. Not used for billing."""

from __future__ import annotations

PRICES_PER_MTOK: dict[str, tuple[float, float, float]] = {
    # model: (input, output, cache read)
    "claude-opus-5-5": (4.00, 20.00, 0.20),
    "claude-opus-5": (5.00, 25.00, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00, 0.10),
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
    "claude-opus-4-8": (5.00, 25.00, 0.50),
}


def estimate_cost(
    model: str, input_tokens: int, output_tokens: int, cache_read_tokens: int = 0
) -> float:
    price = PRICES_PER_MTOK.get(model)
    if price is None:
        return 0.0
    cin, cout, cread = price
    return round(
        (input_tokens * cin + output_tokens * cout + cache_read_tokens * cread) / 1_000_000, 6
    )
