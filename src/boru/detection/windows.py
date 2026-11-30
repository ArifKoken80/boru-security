"""Time-window helpers shared by detection rules.

Two building blocks:

``split_bursts``
    Splits a time-sorted event list into *bursts*: a new burst starts whenever the
    gap between two consecutive events exceeds ``gap``. One burst produces at most
    one alert, so a 40-attempt brute force yields one alert, not 31 overlapping ones.

``window_scan``
    Slides a window of length ``window`` over a burst (two pointers, O(n) windows)
    and reports the highest value of ``measure`` seen in any window, plus the index
    at which ``threshold`` was first reached. ``measure`` defaults to a plain count;
    rules pass e.g. "number of distinct usernames" for spraying detection.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass
from datetime import timedelta

from boru.models.event import NormalizedEvent

E = NormalizedEvent

Measure = Callable[[Sequence[E]], int]


def group_by[K: Hashable](events: Sequence[E], key: Callable[[E], K | None]) -> dict[K, list[E]]:
    """Group events by ``key``, skipping events whose key is None. Order is preserved."""
    groups: dict[K, list[E]] = defaultdict(list)
    for event in events:
        value = key(event)
        if value is not None:
            groups[value].append(event)
    return dict(groups)


def split_bursts(events: Sequence[E], gap: timedelta) -> list[list[E]]:
    bursts: list[list[E]] = []
    for event in events:
        if bursts and event.timestamp - bursts[-1][-1].timestamp <= gap:
            bursts[-1].append(event)
        else:
            bursts.append([event])
    return bursts


@dataclass(frozen=True, slots=True)
class WindowScan:
    max_value: int
    crossed_index: int | None  # index where threshold was first reached, if ever

    @property
    def crossed(self) -> bool:
        return self.crossed_index is not None


def window_scan(
    events: Sequence[E], window: timedelta, threshold: int, measure: Measure = len
) -> WindowScan:
    start = 0
    best = 0
    crossed: int | None = None
    for end in range(len(events)):
        while events[end].timestamp - events[start].timestamp > window:
            start += 1
        value = measure(events[start : end + 1])
        best = max(best, value)
        if crossed is None and value >= threshold:
            crossed = end
    return WindowScan(best, crossed)


def distinct(attr: str) -> Measure:
    """Measure: number of distinct non-null values of ``attr`` in the window."""

    def measure(window: Sequence[E]) -> int:
        return len({getattr(e, attr) for e in window} - {None})

    return measure
