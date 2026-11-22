"""Python rules PY001-PY003 (contract table in CLAUDE.md / docs/contracts.md).

Each finding's `evidence` records the call, the argument kind and the confidence reason,
so the score can always be explained.
"""
from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from backend.app.engine.python_analysis import ArgInfo, call_argument, get_context
from backend.app.engine.rules.base import Rule, RuleMatch
from backend.app.engine.rules.registry import register


@register
class PY001EvalExec(Rule):
    id = "PY001"
    name = "Use of eval/exec/compile"
    version = "1.0"
    language = "python"
    default_severity = "critical"
    cwe = "CWE-95"
    description = "eval(), exec() or compile() is called on a value that is not a string literal."
    recommendation = (
        "Never evaluate data as code. Use ast.literal_eval() for Python literals, json.loads() for "
        "data, or map allowed inputs to functions explicitly instead of eval/exec."
    )

    FUNCTIONS = frozenset(
        {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile"}
    )

    def check(self, tree: ast.Module, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call, scope in ctx.calls:
            name = ctx.resolve_name(call.func)
            if name not in self.FUNCTIONS:
                continue
            arg = call_argument(call, ("source", "object"))
            if arg is None:
                continue
            info = ctx.classify(arg, scope, call.lineno)
            if info.kind == "literal":
                continue  # constant code is not attacker-controlled
            func = name.split(".")[-1]
            yield RuleMatch.at_node(
                call,
                confidence=info.confidence,
                message=(
                    f"{func}() runs {info.describe()} as Python code; anyone who controls that "
                    "value can execute arbitrary code on the server."
                ),
                evidence={"call": func, **info.evidence()},
            )


_SQL_KEYWORDS = re.compile(
    r"\b(select|insert|update|delete|replace|merge|create|drop|alter|truncate|where|from|into|values|join)\b",
    re.IGNORECASE,
)


@register
class PY002SqlInjection(Rule):
    id = "PY002"
    name = "SQL built from strings"
    version = "1.0"
    language = "python"
    default_severity = "high"
    cwe = "CWE-89"
    description = "A SQL query built with +, %, .format() or an f-string is passed to execute()."
    recommendation = (
        'Use a parameterized query and pass values separately, e.g. cursor.execute("SELECT * '
        'FROM users WHERE id = ?", (user_id,)). Never build SQL with +, %, .format or f-strings.'
    )

    METHODS = frozenset({"execute", "executemany", "executescript"})

    def check(self, tree: ast.Module, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call, scope in ctx.calls:
            if not (isinstance(call.func, ast.Attribute) and call.func.attr in self.METHODS):
                continue
            arg = call_argument(call, ("sql", "query", "statement", "operation"))
            if arg is None:
                continue
            arg = _unwrap_sql_text(arg, ctx)
            info = ctx.classify(arg, scope, call.lineno)
            if not (info.is_dynamic or info.kind == "untrusted_input"):
                continue  # literals and plain variables are not reported (see docs: limitations)
            has_sql = any(_SQL_KEYWORDS.search(s) for s in ctx.collect_strings(arg, scope, call.lineno))
            evidence = {"call": call.func.attr, **info.evidence(), "sql_keywords": has_sql}
            confidence = info.confidence
            if not has_sql and not info.source:
                confidence = "medium"
                evidence["confidence_reason"] += "; no SQL keywords found in the string parts"
            yield RuleMatch.at_node(
                call,
                confidence=confidence,
                message=(
                    f"{call.func.attr}() receives {info.describe()} as the SQL query; values joined "
                    "into the query text can change its meaning (SQL injection)."
                ),
                evidence=evidence,
            )


def _unwrap_sql_text(arg: ast.expr, ctx) -> ast.expr:
    """Look inside sqlalchemy-style text("...") wrappers."""
    if isinstance(arg, ast.Call) and len(arg.args) == 1:
        name = ctx.resolve_name(arg.func) or ""
        if name == "text" or name.endswith(".text"):
            return arg.args[0]
    return arg


@register
class PY003CommandInjection(Rule):
    id = "PY003"
    name = "Shell command execution"
    version = "1.0"
    language = "python"
    default_severity = "high"
    cwe = "CWE-78"
    description = "A command is run through the shell: subprocess with shell=True, os.system or os.popen."
    recommendation = (
        'Pass the command as a list without shell=True, e.g. subprocess.run(["ping", "-c", "1", '
        "host], check=True), and validate inputs against an allow-list."
    )

    ALWAYS_SHELL = frozenset(
        {
            "os.system",
            "os.popen",
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
            "asyncio.create_subprocess_shell",
        }
    )
    SHELL_KEYWORD = frozenset(
        {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
    )

    def check(self, tree: ast.Module, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call, scope in ctx.calls:
            name = ctx.resolve_name(call.func)
            if name in self.ALWAYS_SHELL:
                shell = "implicit"
            elif name in self.SHELL_KEYWORD and _has_shell_true(call):
                shell = "shell=True"
            else:
                continue
            arg = call_argument(call, ("args", "cmd", "command"))
            info = (
                ctx.classify(arg, scope, call.lineno)
                if arg is not None
                else ArgInfo("missing", "medium", "")
            )
            yield RuleMatch.at_node(
                call,
                confidence=info.confidence,
                message=(
                    f"{name}() runs {info.describe()} through the system shell ({shell}); shell "
                    "metacharacters in the value (; | && $()) let an attacker run extra commands."
                ),
                evidence={"call": name, "shell": shell, **info.evidence()},
            )


def _has_shell_true(call: ast.Call) -> bool:
    return any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in call.keywords
    )
