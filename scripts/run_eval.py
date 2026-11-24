"""Evaluate the engine on the labelled fixtures: precision, recall and scan latency (T2).

Usage (from the project root):
    python scripts/run_eval.py                       # writes docs/evaluation.md
    python scripts/run_eval.py --repeat 10 --output somewhere.md

Ground truth comes from markers in the fixture files:
    `# expect: PY002`          a real problem that must be reported (positive)
    `# expect-missed: PY001`   a real problem the engine is known NOT to detect (still a positive)
    `# known-fp: PY005`        safe code the engine is known to report (a negative)
Anything reported on a line without a positive marker for that rule is a false positive.

Two views:
- core set = fixtures/vulnerable + fixtures/safe (incl. tricky cases): the regression set.
- full set = core + fixtures/limitations: adds the documented misses and false alarms, so the
  numbers are an honest worst case rather than a best case.
Each file is scanned on its own `repeat` times to measure per-file latency.
"""
from __future__ import annotations

import argparse
import math
import platform
import re
import shutil
import statistics
import sys
import tempfile
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))  # allow `python scripts/run_eval.py`

from backend.app.engine import ENGINE_VERSION  # noqa: E402
from backend.app.engine.rule_config import default_config  # noqa: E402
from backend.app.engine.rules import all_rules  # noqa: E402
from backend.app.engine.runner import LANGUAGE_BY_EXTENSION, run_scan  # noqa: E402

FIXTURES = PROJECT_ROOT / "fixtures"
CORE_SETS = ("vulnerable", "safe")
FULL_SETS = ("vulnerable", "safe", "limitations")
DEFAULT_OUTPUT = PROJECT_ROOT / "docs" / "evaluation.md"
MARKER = re.compile(r"(?:#|//)\s*(expect|expect-missed|known-fp):\s*([A-Z]+\d{3}(?:\s*,\s*[A-Z]+\d{3})*)")


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None


@dataclass(frozen=True)
class Miss:
    file: str  # relative to fixtures/
    line: int
    rule_id: str
    known: bool  # labelled as a documented limitation


@dataclass
class Evaluation:
    per_rule: dict[str, Counts]
    overall: Counts
    false_positives: list[Miss]
    false_negatives: list[Miss]
    files: int
    latencies_ms: list[float] = field(default_factory=list)


@dataclass
class Labels:
    positives: set[tuple[int, str]] = field(default_factory=set)
    expected_missed: set[tuple[int, str]] = field(default_factory=set)
    known_fp: set[tuple[int, str]] = field(default_factory=set)


def fixture_files(sets: tuple[str, ...]) -> list[Path]:
    files = []
    for name in sets:
        folder = FIXTURES / name
        if folder.is_dir():
            files += [p for p in folder.rglob("*") if p.suffix in LANGUAGE_BY_EXTENSION]
    return sorted(files)


def read_labels(path: Path) -> Labels:
    labels = Labels()
    for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        for kind, rules in MARKER.findall(text):
            for rule_id in (r.strip() for r in rules.split(",")):
                if kind == "known-fp":
                    labels.known_fp.add((number, rule_id))
                else:
                    labels.positives.add((number, rule_id))
                    if kind == "expect-missed":
                        labels.expected_missed.add((number, rule_id))
    return labels


def scan_file(path: Path, config: dict, repeat: int) -> tuple[set[tuple[int, str]], list[float]]:
    """Scan one file alone (in a temp folder) `repeat` times; return its findings and timings."""
    timings = []
    found: set[tuple[int, str]] = set()
    with tempfile.TemporaryDirectory(prefix="scg-eval-") as tmp:
        shutil.copy2(path, Path(tmp) / path.name)
        for i in range(max(1, repeat)):
            start = time.perf_counter()
            result = run_scan(tmp, config)
            timings.append((time.perf_counter() - start) * 1000)
            if i == 0:
                found = {(f.line, f.rule_id) for f in result.findings}
    return found, timings


def evaluate(sets: tuple[str, ...] = FULL_SETS, repeat: int = 1) -> Evaluation:
    config = default_config()
    per_rule: dict[str, Counts] = defaultdict(Counts)
    for rule in all_rules():
        per_rule[rule.id]  # every rule appears, even with no fixtures
    false_positives: list[Miss] = []
    false_negatives: list[Miss] = []
    latencies: list[float] = []
    files = fixture_files(sets)

    for path in files:
        rel = path.relative_to(FIXTURES).as_posix()
        labels = read_labels(path)
        found, timings = scan_file(path, config, repeat)
        latencies += timings
        for line, rule_id in sorted(found):
            if (line, rule_id) in labels.positives:
                per_rule[rule_id].tp += 1
            else:
                per_rule[rule_id].fp += 1
                false_positives.append(Miss(rel, line, rule_id, (line, rule_id) in labels.known_fp))
        for line, rule_id in sorted(labels.positives - found):
            per_rule[rule_id].fn += 1
            false_negatives.append(Miss(rel, line, rule_id, (line, rule_id) in labels.expected_missed))

    overall = Counts(
        sum(c.tp for c in per_rule.values()),
        sum(c.fp for c in per_rule.values()),
        sum(c.fn for c in per_rule.values()),
    )
    return Evaluation(dict(sorted(per_rule.items())), overall, false_positives, false_negatives, len(files), latencies)


# --- report ------------------------------------------------------------------------------------------


def _fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile."""
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100 * len(ordered)))
    return ordered[rank - 1]


def _metrics_table(evaluation: Evaluation) -> list[str]:
    lines = ["| Rule | TP | FP | FN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|"]
    for rule_id, c in evaluation.per_rule.items():
        lines.append(f"| {rule_id} | {c.tp} | {c.fp} | {c.fn} | {_fmt(c.precision)} | {_fmt(c.recall)} |")
    o = evaluation.overall
    lines.append(f"| **Overall** | **{o.tp}** | **{o.fp}** | **{o.fn}** | **{_fmt(o.precision)}** | **{_fmt(o.recall)}** |")
    return lines


def _miss_table(items: list[Miss], known_label: str) -> list[str]:
    if not items:
        return ["None."]
    lines = ["| File | Line | Rule | Status |", "|---|---:|---|---|"]
    for m in items:
        status = known_label if m.known else "**unexpected — investigate**"
        lines.append(f"| `{m.file}` | {m.line} | {m.rule_id} | {status} |")
    return lines


LIMITATIONS = """\
These are known, deliberate limits of a pattern-based scanner without full data-flow analysis.
Each one has a fixture in `fixtures/limitations/` so it stays visible in the numbers above.

**False negatives (not detected)**
- **Indirect calls:** `getattr(builtins, "eval")(...)`, `run = eval; run(...)`, `window["eval"](...)`,
  `__import__("os").system(...)`. The rules resolve imports and `import ... as` aliases, but not
  functions fetched dynamically or re-assigned to another name.
- **Values built in another function:** `cur.execute(build_query(name))` / `db.query(buildQuery(name))`.
  Variables are traced only to their latest assignment in the same or an enclosing function (max 3
  hops); return values of other functions are not followed.
- **PY002/JS004 with an opaque variable:** `execute(sql)` / `.query(sql)` is not reported when the
  file doesn't show how `sql` was built (we don't guess). JS004 also needs SQL keywords or untrusted
  input in the text, because `.query()` is a common non-SQL method name in JavaScript.
- **Whole-file skips:** files that fail to parse (any JavaScript syntax error, Python code too deeply
  nested for `ast`) are skipped and listed as "files not analysed" on the scan.

**False positives (reported, but safe)**
- **PY005 checksums:** MD5/SHA-1 used as a cache key is reported. Confidence is raised to high when
  password/secret/token words are nearby; the engine can't tell intent. `usedforsecurity=False`
  silences it.
- **GEN001 non-secret identifiers:** a high-entropy constant under a secret-like name, e.g. a key
  *fingerprint* or a hash, looks the same as a key. Names of environment variables, paths and plain
  word lists are filtered out.
- **JS002 custom sanitizers:** only `DOMPurify.sanitize` and `sanitizeHtml` are recognised; a
  project's own escaping function still produces a (medium) finding.
"""


def render(core: Evaluation, full: Evaluation, repeat: int, date: str | None = None) -> str:
    date = date or datetime.now(UTC).date().isoformat()
    lat = full.latencies_ms
    rule_config_version = default_config()["version"]
    out = [
        "# SecureCode Gate — Engine Evaluation",
        "",
        "Generated by `python scripts/run_eval.py`; do not edit by hand. Owner: Ikhlas Ahmad.",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Date | {date} |",
        f"| Engine version | {ENGINE_VERSION} |",
        f"| Rule config version | {rule_config_version} (engine default: all rules enabled, min_confidence low) |",
        f"| Python | {platform.python_version()} |",
        f"| Fixture files | {core.files} in the core set, {full.files} in the full set |",
        "",
        "## Core fixture set (vulnerable + safe)",
        "",
        "`fixtures/vulnerable/` and `fixtures/safe/`, including the tricky positives and negatives.",
        "This is the regression set: every rule must keep precision and recall at or above 0.9 here.",
        "",
        *_metrics_table(core),
        "",
        "## Full set (core + documented limitations)",
        "",
        "Adds `fixtures/limitations/`: real problems the engine is known to miss and safe code it is",
        "known to report. This is the honest worst case.",
        "",
        *_metrics_table(full),
        "",
        "### False positives in the full set",
        "",
        *_miss_table(full.false_positives, "known limitation"),
        "",
        "### False negatives in the full set",
        "",
        *_miss_table(full.false_negatives, "known limitation"),
        "",
        "## Scan latency per file",
        "",
        f"Each fixture file scanned on its own {repeat} time(s) (parse + all enabled rules + snippets).",
        "",
        "| Files | Runs | Mean (ms) | p95 (ms) | Max (ms) |",
        "|---:|---:|---:|---:|---:|",
        f"| {full.files} | {len(lat)} | {statistics.fmean(lat):.1f} | {percentile(lat, 95):.1f} | {max(lat):.1f} |",
        "",
        "## Known limitations",
        "",
        LIMITATIONS,
    ]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate the engine on the labelled fixtures.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--repeat", type=int, default=5, help="scans per file for latency (default 5)")
    args = parser.parse_args(argv)

    core = evaluate(CORE_SETS, repeat=1)
    full = evaluate(FULL_SETS, repeat=args.repeat)
    args.output.write_text(render(core, full, args.repeat), encoding="utf-8")

    for label, ev in (("core", core), ("full", full)):
        o = ev.overall
        print(f"{label:>4}: TP {o.tp}  FP {o.fp}  FN {o.fn}  precision {_fmt(o.precision)}  recall {_fmt(o.recall)}")
    unexpected = [m for m in full.false_positives + full.false_negatives if not m.known]
    print(f"latency: mean {statistics.fmean(full.latencies_ms):.1f} ms, p95 {percentile(full.latencies_ms, 95):.1f} ms")
    print(f"wrote {args.output}" + (f"  ({len(unexpected)} UNEXPECTED misses)" if unexpected else ""))
    return 1 if unexpected else 0


if __name__ == "__main__":
    raise SystemExit(main())
