"""FR-3 scoring and rule config: confidence rules, severity overrides, min_confidence, validation."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from backend.app.engine.rule_config import RuleConfigError, default_config, load_rule_config
from backend.app.engine.rules import all_rules, get_rule
from backend.app.engine.runner import run_scan, scan_directory
from backend.app.engine.scoring import (
    ArgInfo,
    cap_confidence,
    confidence_for_kind,
    effective_severity,
    filter_by_min_confidence,
    meets_min_confidence,
)

# --- confidence rules (contract) ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "source", "confidence"),
    [
        ("literal", None, "low"),
        ("variable", None, "medium"),
        ("attribute", None, "medium"),
        ("subscript", None, "medium"),
        ("call_result", None, "medium"),
        ("expression", None, "medium"),
        ("concatenation", None, "high"),
        ("f-string", None, "high"),
        ("template", None, "high"),
        ("format", None, "high"),
        ("percent_format", None, "high"),
        ("join", None, "high"),
        ("untrusted_input", "request.args", "high"),
        ("variable", "req.query", "high"),  # untrusted data makes anything high
    ],
)
def test_confidence_for_kind(kind, source, confidence) -> None:
    assert confidence_for_kind(kind, source) == confidence


def test_unknown_kind_is_an_error() -> None:
    with pytest.raises(ValueError):
        confidence_for_kind("mystery")


def test_arginfo_records_the_reason() -> None:
    info = ArgInfo.of("variable", "q", source="req.body", via_variable="q", assigned_line=3)
    assert (info.kind, info.confidence) == ("untrusted_input", "high")
    evidence = info.evidence()
    assert evidence["arg_kind"] == "untrusted_input"
    assert "line 3" in evidence["confidence_reason"]
    assert evidence["source"] == "req.body"


def test_cap_and_effective_severity() -> None:
    assert cap_confidence("high", "medium") == "medium"
    assert cap_confidence("low", "medium") == "low"
    assert effective_severity("high", None) == "high"
    assert effective_severity("high", "low") == "low"
    with pytest.raises(ValueError):
        effective_severity("high", "urgent")


def test_min_confidence_filter() -> None:
    items = [SimpleNamespace(confidence=c) for c in ("low", "medium", "high")]
    assert [i.confidence for i in filter_by_min_confidence(items, "medium")] == ["medium", "high"]
    assert len(filter_by_min_confidence(items, "low")) == 3
    assert meets_min_confidence("high", "high") and not meets_min_confidence("medium", "high")
    with pytest.raises(ValueError):
        filter_by_min_confidence(items, "sure")


# --- rule config -----------------------------------------------------------------------------------------


def test_default_config_covers_every_rule() -> None:
    config = default_config()
    assert config["version"] == 1 and config["min_confidence"] == "low"
    assert set(config["rules"]) == {r.id for r in all_rules()} == {
        "PY001", "PY002", "PY003", "PY004", "PY005", "PY006", "JS001", "JS002", "JS003", "JS004", "GEN001",
    }
    for rule_id, setting in config["rules"].items():
        assert setting == {"enabled": True, "severity": get_rule(rule_id).default_severity}
    load_rule_config(config)  # the default is itself valid


def test_load_accepts_dict_and_json_text() -> None:
    text = json.dumps({"version": 2, "min_confidence": "medium", "rules": {"PY005": {"enabled": False}}})
    config = load_rule_config(text)
    assert config.version == 2 and config.min_confidence == "medium"
    assert config.setting_for(get_rule("PY005")) == (False, "medium")
    assert config.setting_for(get_rule("PY001")) == (True, "critical")  # missing -> defaults
    assert load_rule_config(None).min_confidence == "low"


@pytest.mark.parametrize(
    "data",
    [
        {"min_confidence": "very"},
        {"rules": {"PY001": {"severity": "urgent"}}},
        {"rules": {"PY001": {"enabled": "yes"}}},  # strict booleans
        {"rules": {"PY001": {"enable": False}}},  # typo / unknown key
        {"unexpected": 1},
        {"version": 0},
        {"rules": {"XX999": {"enabled": True}}},  # unknown rule id
        "not json",
        ["a", "list"],
    ],
)
def test_invalid_configs_are_rejected(data) -> None:
    with pytest.raises(RuleConfigError):
        load_rule_config(data)


def test_error_message_does_not_echo_values() -> None:
    with pytest.raises(RuleConfigError) as info:
        load_rule_config({"rules": {"PY001": {"severity": "<script>alert(1)</script>"}}})
    assert "<script>" not in str(info.value)
    assert "rules.PY001.severity" in str(info.value)


def test_engine_tolerates_unknown_rule_ids_in_stored_configs(tmp_path) -> None:
    (tmp_path / "a.py").write_text("eval(x)\n", encoding="utf-8")
    assert len(scan_directory(tmp_path, {"rules": {"OLD001": {"enabled": False}}})) == 1


# --- scoring applied by the engine ------------------------------------------------------------------------

MIXED = (
    "import subprocess, hashlib\n"
    "def f(cmd, data, user):\n"
    "    subprocess.run('ls', shell=True)\n"       # PY003 low (literal)
    "    hashlib.md5(data)\n"                     # PY005 medium
    "    eval('x' + user)\n"                      # PY001 high
)


def test_disabled_rule_produces_nothing(tmp_path) -> None:
    (tmp_path / "a.py").write_text(MIXED, encoding="utf-8")
    config = {"rules": {"PY001": {"enabled": False}, "PY005": {"enabled": False}}}
    assert [f.rule_id for f in scan_directory(tmp_path, config)] == ["PY003"]


def test_raised_min_confidence_drops_low_findings(tmp_path) -> None:
    (tmp_path / "a.py").write_text(MIXED, encoding="utf-8")
    assert [f.confidence for f in scan_directory(tmp_path, {"min_confidence": "low"})] == ["low", "medium", "high"]
    assert [f.rule_id for f in scan_directory(tmp_path, {"min_confidence": "medium"})] == ["PY005", "PY001"]
    assert [f.rule_id for f in scan_directory(tmp_path, {"min_confidence": "high"})] == ["PY001"]


def test_severity_override_applies_to_javascript_and_gen001(tmp_path) -> None:
    (tmp_path / "a.js").write_text('el.innerHTML = name;\nconst apiKey = "Zx8Kp3Lm7Qw2Er9Ty4Ui6Op1";\n', encoding="utf-8")
    config = {"rules": {"JS002": {"severity": "critical"}, "GEN001": {"severity": "low"}}}
    findings = {f.rule_id: f.severity for f in scan_directory(tmp_path, config)}
    assert findings == {"JS002": "critical", "GEN001": "low"}


def test_parse_context_cache_is_cleared_after_a_scan(tmp_path) -> None:
    from backend.app.engine import js_analysis, python_analysis

    (tmp_path / "a.py").write_text("eval(x)\n", encoding="utf-8")
    (tmp_path / "b.js").write_text("eval(x);\n", encoding="utf-8")
    run_scan(tmp_path, None)
    assert not hasattr(python_analysis._cache, "entry")
    assert not hasattr(js_analysis._cache, "entry")
