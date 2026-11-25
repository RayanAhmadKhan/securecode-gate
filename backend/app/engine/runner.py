"""Engine entry point: walk a directory, parse each supported file, run enabled rules.

Security / robustness decisions:
- Pure: reads files under `path` only; never executes or imports them; no DB/network.
- Symlinks are never followed (a link could point outside the upload).
- A file that cannot be decoded or parsed, or a rule that raises, is recorded in
  `ScanResult.skipped` with a reason; the rest of the scan continues. The scan never crashes
  because of one bad file.
- Files over MAX_FILE_BYTES (1 MB) are skipped as "too_large" without being read: real source
  files are far smaller, and parse/analysis time grows with size. Every file also gets
  FILE_TIME_BUDGET_SECONDS for parsing plus all rules (budget.py); a file that uses it up is
  skipped as "timeout" and none of its findings are kept, so a half-analysed file never looks
  complete.
- The whole scan also has SCAN_TIME_BUDGET_SECONDS. A ZIP may hold 2,000 files that each stay
  under the per-file budget (2,000 x 0.26 s was about 9 minutes in review of PR #21). Each file's
  budget is capped by the time the scan has left; once it is gone, the file being analysed and
  every later file are skipped as "scan_timeout", and the findings so far are kept.
- Line endings are normalised to "\n" before parsing, and lines are split on "\n" only, the
  way both parsers count lines. (`str.splitlines()` also splits on form feeds, U+2028 and
  other characters the parsers don't treat as line breaks, which put snippets on the wrong
  line.)
- Output is sorted, so the same input always gives the same findings in the same order.
"""
from __future__ import annotations

import logging
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.app.engine import budget, js_analysis, python_analysis
from backend.app.engine.models import Finding
from backend.app.engine.parsers import ParseError, parse_javascript, parse_python
from backend.app.engine.rule_config import load_rule_config
from backend.app.engine.rules import Rule, rules_for_language
from backend.app.engine.scoring import effective_severity, meets_min_confidence
from backend.app.engine.snippets import char_column, extract_snippet, fingerprint, normalize_snippet

logger = logging.getLogger("scg.engine")

LANGUAGE_BY_EXTENSION = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript"}
MAX_FILE_BYTES = 1024 * 1024
FILE_TIME_BUDGET_SECONDS = 10.0
SCAN_TIME_BUDGET_SECONDS = 120.0


@dataclass(frozen=True)
class SkippedFile:
    path: str
    # "not_utf8" | "binary" | "syntax_error" | "unparseable" | "symlink" | "too_large" | "timeout"
    # | "scan_timeout" | "unreadable" | "rule_error:<id>"
    reason: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    files_scanned: int = 0
    files_ignored: int = 0  # files with unsupported extensions


@dataclass(frozen=True)
class _ActiveRule:
    rule: Rule
    severity: str


def _active_rules(rule_config: dict[str, Any] | None) -> tuple[dict[str, list[_ActiveRule]], str]:
    """Apply the rule config: drop disabled rules, apply severity overrides, read min_confidence.

    The config is validated with `rule_config.load_rule_config`; invalid values raise a
    ValueError (fail closed). Rules missing from the config run with their defaults; ids the
    engine doesn't know are ignored, so an older stored config keeps working.
    """
    config = load_rule_config(rule_config or {}, allow_unknown_rules=True)
    active: dict[str, list[_ActiveRule]] = {}
    for language in set(LANGUAGE_BY_EXTENSION.values()):
        active[language] = []
        for rule in rules_for_language(language):
            enabled, severity = config.setting_for(rule)
            if enabled:
                active[language].append(_ActiveRule(rule, effective_severity(rule.default_severity, severity)))
    return active, config.min_confidence


def _iter_files(root: Path):
    """Yield (relative POSIX path, absolute path, is_symlink) in a stable order, never following links."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            yield rel, full, full.is_symlink()


def _parse(language: str, source: str, rel_path: str) -> Any:
    if language == "python":
        return parse_python(source, rel_path)
    return parse_javascript(source)


def run_scan(path: Path | str, rule_config: dict[str, Any] | None = None) -> ScanResult:
    """Scan a directory and return findings plus skipped/ignored file information."""
    root = Path(path)
    if not root.is_dir():
        raise ValueError("scan path must be an existing directory")
    active, min_confidence = _active_rules(rule_config)
    result = ScanResult()
    try:
        _scan_files(root, active, min_confidence, result)
    finally:
        # Rules share a per-thread parse context; drop it so the last tree isn't kept alive.
        python_analysis.clear_context_cache()
        js_analysis.clear_context_cache()
    result.findings.sort(key=lambda f: (f.file_path, f.line, f.column, f.rule_id))
    _assign_fingerprints(result.findings)
    return result


def _read_source(full: Path) -> str:
    """Decoded text with "\n" line endings. Raises _Skip with the reason when it can't be used."""
    try:
        if full.stat().st_size > MAX_FILE_BYTES:
            raise _Skip("too_large")
        with full.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)  # the file may have grown since stat()
    except OSError:
        raise _Skip("unreadable") from None
    if len(data) > MAX_FILE_BYTES:
        raise _Skip("too_large")
    try:
        source = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _Skip("not_utf8") from None
    if "\x00" in source:
        raise _Skip("binary")
    return source.replace("\r\n", "\n").replace("\r", "\n")


class _Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _scan_files(root: Path, active: dict[str, list[_ActiveRule]], min_confidence: str, result: ScanResult) -> None:
    scan_deadline = budget.time.monotonic() + SCAN_TIME_BUDGET_SECONDS
    for rel, full, is_link in _iter_files(root):
        language = LANGUAGE_BY_EXTENSION.get(full.suffix.lower())
        if language is None:
            result.files_ignored += 1
            continue
        if is_link:
            result.skipped.append(SkippedFile(rel, "symlink"))
            continue
        scan_left = scan_deadline - budget.time.monotonic()
        if scan_left <= 0:
            result.skipped.append(SkippedFile(rel, "scan_timeout"))
            continue
        try:
            source = _read_source(full)
            with budget.file_budget(min(FILE_TIME_BUDGET_SECONDS, scan_left)):
                findings, rule_errors = _scan_one(language, source, rel, active[language], min_confidence)
        except _Skip as skip:
            result.skipped.append(SkippedFile(rel, skip.reason))
            continue
        except ParseError as exc:
            result.skipped.append(SkippedFile(rel, exc.reason))
            continue
        except budget.FileTimeout:
            whole_scan = budget.time.monotonic() >= scan_deadline
            logger.warning("engine %s time budget used up on %s; file skipped", "scan" if whole_scan else "file", rel)
            result.skipped.append(SkippedFile(rel, "scan_timeout" if whole_scan else "timeout"))
            continue
        result.files_scanned += 1
        result.findings.extend(findings)
        result.skipped.extend(SkippedFile(rel, f"rule_error:{rule_id}") for rule_id in rule_errors)


def _scan_one(
    language: str, source: str, rel: str, rules: list[_ActiveRule], min_confidence: str
) -> tuple[list[Finding], list[str]]:
    """Parse one file and run its rules. Raises ParseError, or FileTimeout when out of time."""
    tree = _parse(language, source, rel)
    lines = source.split("\n")
    findings: list[Finding] = []
    rule_errors: list[str] = []
    for active_rule in rules:
        budget.check_now()
        try:
            matches = list(active_rule.rule.check(tree, source, rel))
        except budget.FileTimeout:
            raise
        except Exception:  # a buggy rule must not break the scan
            logger.exception("rule %s failed on %s", active_rule.rule.id, rel)
            rule_errors.append(active_rule.rule.id)
            continue
        for match in matches:
            if meets_min_confidence(match.confidence, min_confidence):
                findings.append(_to_finding(active_rule, match, rel, lines, language))
    return findings, rule_errors


def scan_directory(path: Path | str, rule_config: dict[str, Any] | None) -> list[Finding]:
    """Contract entry point: findings only. Use `run_scan` to also get skipped files."""
    return run_scan(path, rule_config).findings


def _to_finding(active: _ActiveRule, match: Any, rel: str, lines: list[str], language: str) -> Finding:
    rule = active.rule
    line_text = lines[match.line - 1] if 0 < match.line <= len(lines) else ""
    return Finding(
        rule_id=rule.id,
        rule_name=rule.name,
        rule_version=rule.version,
        language=language,  # the file's language (GEN001 runs on both)
        file_path=rel,
        line=match.line,
        column=char_column(line_text, match.byte_column),
        end_line=match.end_line,
        snippet=extract_snippet(lines, match.line, match.end_line, secrets=match.sensitive_values),
        severity=active.severity,
        confidence=match.confidence,
        message=match.message,
        recommendation=rule.recommendation,
        cwe=rule.cwe,
        evidence=dict(match.evidence),
        fingerprint="",  # set after sorting so occurrence numbering is stable
    )


def _assign_fingerprints(findings: list[Finding]) -> None:
    seen: Counter[tuple[str, str, str]] = Counter()
    for finding in findings:
        key = (finding.rule_id, finding.file_path, normalize_snippet(finding.snippet))
        seen[key] += 1
        finding.fingerprint = fingerprint(finding.rule_id, finding.file_path, finding.snippet, seen[key])
