"""Per-file time budget for the engine.

Security decisions:
- An uploaded file must not be able to stall a scan: the runner gives every file a deadline,
  and parsing plus all rules for that file share it. When it runs out the file is skipped with
  reason "timeout" and the scan goes on with the next file.
- Python cannot interrupt a running function from outside, so the budget is cooperative: the
  tree walkers call `check()` as they go (cheap: the clock is read every CHECK_EVERY nodes) and
  the runner checks after parsing and between rules.
- Parsing itself is bounded by the 1 MB per-file size cap instead: measured worst cases (1 MB of
  open brackets, unclosed templates, member chains) parse in under half a second with either
  parser. tree-sitter's cancellable parse (a progress callback) is deliberately NOT used: in
  tree-sitter 0.26.1 it crashes the whole process on sources over 64 KB.
- The deadline is thread-local, so concurrent scans in the server's thread pool don't share it.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

CHECK_EVERY = 1024

_state = threading.local()


class FileTimeout(Exception):
    """The current file used up its time budget."""


@contextmanager
def file_budget(seconds: float) -> Iterator[None]:
    """Run the block with a deadline `seconds` from now (no nesting: one file at a time)."""
    _state.deadline = time.monotonic() + seconds
    _state.ticks = 0
    try:
        yield
    finally:
        _state.deadline = None


def expired() -> bool:
    deadline = getattr(_state, "deadline", None)
    return deadline is not None and time.monotonic() > deadline


def check() -> None:
    """Raise FileTimeout if the current file's deadline has passed (no-op outside a budget)."""
    if getattr(_state, "deadline", None) is None:
        return
    _state.ticks += 1
    if _state.ticks % CHECK_EVERY == 0 and expired():
        raise FileTimeout


def check_now() -> None:
    """Like check(), but always reads the clock (for coarse steps such as between rules)."""
    if expired():
        raise FileTimeout
