"""Static checks on frontend/css/style.css that a browser audit found worth locking in.

- Colour contrast is computed from the :root tokens: text pairs need 4.5:1 (WCAG 1.4.3), focus
  rings 3:1 against what is behind them (WCAG 1.4.11), including the dark site header. The amber
  ring used before (#f59e0b) was only about 2.1:1 on the light page.
- `.table-wrap` must be a containing block (position: relative). Otherwise the absolutely
  positioned `.visually-hidden` header text inside a wide table escapes the wrapper's
  overflow-x and widens the whole page (885 px on a 375 px phone).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

CSS = (Path(__file__).resolve().parents[1] / "frontend" / "css" / "style.css").read_text(encoding="utf-8")


def _rule(selector: str) -> str:
    match = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{([^}]*)\}", CSS)
    assert match, f"no CSS rule for {selector}"
    return match.group(1)


TOKENS = dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\s*;", _rule(":root")))
HEADER_BG = re.search(r"background:\s*(#[0-9a-fA-F]{6})", _rule(".site-header")).group(1)


def _colour(name: str) -> str:
    return HEADER_BG if name == "header" else TOKENS[name]


def contrast(a: str, b: str) -> float:
    def luminance(hex_colour: str) -> float:
        channels = [int(hex_colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b_ = (c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b_

    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_contrast_helper() -> None:
    assert contrast("#000000", "#ffffff") == pytest.approx(21)
    assert contrast("#f59e0b", "#f6f7f9") < 3  # the old focus ring, which failed


TEXT_PAIRS = [
    ("text", "bg"), ("text", "surface"), ("muted", "bg"), ("muted", "surface"),
    ("primary", "bg"), ("primary", "surface"), ("primary-text", "primary"), ("primary-text", "primary-hover"),
    ("danger-text", "danger-bg"), ("success-text", "success-bg"), ("info-text", "info-bg"),
    ("warning-text", "warning-bg"),
    ("sev-critical-text", "sev-critical-bg"), ("sev-high-text", "sev-high-bg"),
    ("sev-medium-text", "sev-medium-bg"), ("sev-low-text", "sev-low-bg"),
]


@pytest.mark.parametrize(("fg", "bg"), TEXT_PAIRS, ids=lambda v: v)
def test_text_tokens_meet_aa(fg: str, bg: str) -> None:
    assert contrast(_colour(fg), _colour(bg)) >= 4.5


@pytest.mark.parametrize(("ring", "bg"), [("focus", "bg"), ("focus", "surface"), ("focus-on-dark", "header")],
                         ids=lambda v: v)
def test_focus_ring_is_visible(ring: str, bg: str) -> None:
    assert contrast(_colour(ring), _colour(bg)) >= 3


def test_focus_ring_rules_use_the_tokens() -> None:
    assert "var(--focus)" in _rule(":focus-visible")
    assert "var(--focus-on-dark)" in _rule(".site-header :focus-visible")


def test_table_wrap_clips_positioned_children() -> None:
    wrap = _rule(".table-wrap")
    assert re.search(r"position:\s*(relative|absolute|sticky)\s*;", wrap)
    assert re.search(r"overflow-x:\s*auto\s*;", wrap)
