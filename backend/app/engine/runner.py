"""Engine entry point: walk a directory, parse each supported file, run enabled rules.

Security / robustness decisions:
- Pure: reads files under `path` only; never executes or imports them; no DB/network.
- Symlinks are never followed (a link could point outside the upload).
- A file that cannot be decoded or parsed, or a rule that raises, is recorded in
  `ScanResult.skipped` with a reason; the rest of the scan continues. The scan never crashes
  because of one bad file.
- Output is sorted, so the same input always gives the same findings in the same order.
"""
from __future__ import annotations

import logging
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.app.engine.models import Finding
from backend.app.engine.parsers import ParseError, parse_javascript, parse_python
from backend.app.engine.rules import Rule, rules_for_language
from backend.app.engine.scoring import CONFIDENCES, SEVERITIES, meets_min_confidence
from backend.app.engine.snippets import char_column, extract_snippet, fingerprint, normalize_snippet

logger = logging.getLogger("scg.engine")

LANGUAGE_BY_EXTENSION = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript"}


@dataclass(frozen=True)
class SkippedFile:
    path: str
    reason: str  # "not_utf8" | "binary" | "syntax_error" | "unparseable" | "symlink" | "rule_error:<id>" ...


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

    Rules missing from the config run with their defaults. Invalid values raise ValueError
    (fail closed) instead of being silently ignored.
    """
    config = rule_config or {}
    min_confidence = config.get("min_confidence", "low")
    if min_confidence not in CONFIDENCES:
        raise ValueError(f"invalid min_confidence: {min_confidence!r}")
    overrides = config.get("rules") or {}

    active: dict[str, list[_ActiveRule]] = {}
    for language in set(LANGUAGE_BY_EXTENSION.values()):
        active[language] = []
        for rule in rules_for_language(language):
            settings = overrides.get(rule.id) or {}
            if not settings.get("enabled", True):
                continue
            severity = settings.get("severity", rule.default_severity)
            if severity not in SEVERITIES:
                raise ValueError(f"invalid severity for {rule.id}: {severity!r}")
            active[language].append(_ActiveRule(rule, severity))
    return active, min_confidence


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

    for rel, full, is_link in _iter_files(root):
        language = LANGUAGE_BY_EXTENSION.get(full.suffix.lower())
        if language is None:
            result.files_ignored += 1
            continue
        if is_link:
            result.skipped.append(SkippedFile(rel, "symlink"))
            continue

        try:
            source = full.read_bytes().decode("utf-8-sig")
        except UnicodeDecodeError:
            result.skipped.append(SkippedFile(rel, "not_utf8"))
            continue
        except OSError:
            result.skipped.append(SkippedFile(rel, "unreadable"))
            continue
        if "\x00" in source:
            result.skipped.append(SkippedFile(rel, "binary"))
            continue

        try:
            tree = _parse(language, source, rel)
        except ParseError as exc:
            result.skipped.append(SkippedFile(rel, exc.reason))
            continue

        result.files_scanned += 1
        lines = source.splitlines()
        for active_rule in active[language]:
            try:
                matches = list(active_rule.rule.check(tree, source, rel))
            except Exception:  # a buggy rule must not break the scan
                logger.exception("rule %s failed on %s", active_rule.rule.id, rel)
                result.skipped.append(SkippedFile(rel, f"rule_error:{active_rule.rule.id}"))
                continue
            for match in matches:
                if meets_min_confidence(match.confidence, min_confidence):
                    result.findings.append(_to_finding(active_rule, match, rel, lines))

    result.findings.sort(key=lambda f: (f.file_path, f.line, f.column, f.rule_id))
    _assign_fingerprints(result.findings)
    return result


def scan_directory(path: Path | str, rule_config: dict[str, Any] | None) -> list[Finding]:
    """Contract entry point: findings only. Use `run_scan` to also get skipped files."""
    return run_scan(path, rule_config).findings


def _to_finding(active: _ActiveRule, match: Any, rel: str, lines: list[str]) -> Finding:
    rule = active.rule
    line_text = lines[match.line - 1] if 0 < match.line <= len(lines) else ""
    return Finding(
        rule_id=rule.id,
        rule_name=rule.name,
        rule_version=rule.version,
        language=rule.language,
        file_path=rel,
        line=match.line,
        column=char_column(line_text, match.byte_column),
        end_line=match.end_line,
        snippet=extract_snippet(lines, match.line, match.end_line),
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
