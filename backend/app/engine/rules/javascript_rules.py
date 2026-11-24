"""JavaScript rules JS001-JS004 (contract table in CLAUDE.md / docs/contracts.md).

All work on tree-sitter trees via js_analysis.JsContext and record the call/sink, the argument
kind and the confidence reason in `evidence`.
"""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from backend.app.engine.js_analysis import (
    CHILD_PROCESS_MODULES,
    FUNCTION_TYPES,
    JsContext,
    call_arguments,
    get_context,
)
from backend.app.engine.rules.base import Rule, RuleMatch
from backend.app.engine.rules.python_rules import SQL_KEYWORDS
from backend.app.engine.rules.registry import register
from backend.app.engine.scoring import ArgInfo

GLOBAL_OBJECTS = frozenset({"window", "globalThis", "self"})


def _callee_name(ctx: JsContext, call: Any) -> str | None:
    """`eval`, `window.eval` -> "eval"; `new Function` -> "Function"; else the identifier/None."""
    if call.type == "new_expression":
        ctor = call.child_by_field_name("constructor")
        return ctx.text(ctor) if ctor is not None and ctor.type == "identifier" else None
    function = call.child_by_field_name("function")
    if function is None:
        return None
    if function.type == "identifier":
        return ctx.text(function)
    if function.type == "member_expression":
        obj, prop = function.child_by_field_name("object"), function.child_by_field_name("property")
        if obj is not None and prop is not None and obj.type == "identifier" and ctx.text(obj) in GLOBAL_OBJECTS:
            return ctx.text(prop)
    return None


def _member(ctx: JsContext, node: Any) -> tuple[Any, str] | None:
    """(object node, property name) for `obj.prop`, else None."""
    if node is None or node.type != "member_expression":
        return None
    obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
    if obj is None or prop is None:
        return None
    return obj, ctx.text(prop)


# Well-known HTML sanitizers: their output is what our own recommendation asks for (PR #7 review).
SANITIZERS = frozenset({"DOMPurify.sanitize", "sanitizeHtml"})


def _is_sanitized(ctx: JsContext, node: Any) -> bool:
    """True if `node` (or the variable it holds) is the direct result of a known sanitizer call."""
    value = _traced_value(ctx, node)
    if value.type != "call_expression":
        return False
    function = value.child_by_field_name("function")
    return function is not None and ctx.dotted(function) in SANITIZERS


def _traced_value(ctx: JsContext, node: Any) -> Any:
    if node.type == "identifier":
        found = ctx.lookup(node)
        if found:
            return found[1]
    return node


# --- JS001 -------------------------------------------------------------------------------------


@register
class JS001CodeFromString(Rule):
    id = "JS001"
    name = "Code built from strings (eval/Function/string timers)"
    version = "1.0"
    language = "javascript"
    default_severity = "critical"
    cwe = "CWE-95"
    description = "eval(), new Function(), or setTimeout/setInterval with a string argument."
    recommendation = (
        "Do not turn strings into code. Parse data with JSON.parse(), and pass functions, not "
        "strings, to setTimeout/setInterval: setTimeout(() => refresh(), 1000)."
    )

    def check(self, tree: Any, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call in ctx.calls:
            name = _callee_name(ctx, call)
            args = call_arguments(call)
            if not args:
                continue
            if name == "eval":
                target = args[0]
            elif name == "Function":
                target = args[-1]  # the function body
            elif name in ("setTimeout", "setInterval") and call.type == "call_expression":
                target = args[0]
                value = _traced_value(ctx, target)
                if value.type in FUNCTION_TYPES:
                    continue  # a callback: the normal, safe usage
                info = ctx.classify(target)
                stringish = value.type in ("string", "template_string", "binary_expression",
                                           "augmented_assignment_expression")
                if not (info.is_dynamic or info.kind == "untrusted_input" or (info.kind == "literal" and stringish)):
                    continue  # likely a function reference
                yield self._match(call, f"{name}()", info)
                continue
            else:
                continue
            info = ctx.classify(target)
            if info.kind == "literal":
                continue  # constant code is not attacker-controlled
            yield self._match(call, "new Function()" if name == "Function" else "eval()", info)

    @staticmethod
    def _match(call: Any, label: str, info: ArgInfo) -> RuleMatch:
        return RuleMatch.at_ts_node(
            call,
            confidence=info.confidence,
            message=(
                f"{label} turns {info.describe()} into JavaScript code; anyone who controls that "
                "string can run arbitrary code in this context."
            ),
            evidence={"call": label.rstrip("()").replace("new ", ""), **info.evidence()},
        )


# --- JS002 -------------------------------------------------------------------------------------


@register
class JS002DomXssSink(Rule):
    id = "JS002"
    name = "HTML injection sink (innerHTML/outerHTML/document.write)"
    version = "1.0"
    language = "javascript"
    default_severity = "high"
    cwe = "CWE-79"
    description = "innerHTML/outerHTML assignment, document.write() or insertAdjacentHTML() with a non-literal value."
    recommendation = (
        "Build DOM nodes with document.createElement() and set text with textContent. If HTML is "
        "truly needed, sanitise it with a vetted library (e.g. DOMPurify) first."
    )

    def check(self, tree: Any, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for node in ctx.assignments:
            member = _member(ctx, node.child_by_field_name("left"))
            right = node.child_by_field_name("right")
            if member is None or member[1] not in ("innerHTML", "outerHTML") or right is None:
                continue
            if _is_sanitized(ctx, right):
                continue
            info = ctx.classify(right)
            if info.kind == "literal":
                continue
            operator = "+=" if node.type == "augmented_assignment_expression" else "="
            yield self._match(node, f".{member[1]} {operator}", member[1], info)

        for call in ctx.calls:
            member = _member(ctx, call.child_by_field_name("function"))
            if member is None:
                continue
            obj, prop = member
            args = call_arguments(call)
            if prop in ("write", "writeln") and ctx.dotted(obj) in ("document", "window.document") and args:
                target, sink = args[0], f"document.{prop}"
            elif prop == "insertAdjacentHTML" and len(args) >= 2:
                target, sink = args[1], "insertAdjacentHTML"
            else:
                continue
            if _is_sanitized(ctx, target):
                continue
            info = ctx.classify(target)
            if info.kind == "literal":
                continue
            yield self._match(call, f"{sink}()", sink, info)

    @staticmethod
    def _match(node: Any, label: str, sink: str, info: ArgInfo) -> RuleMatch:
        return RuleMatch.at_ts_node(
            node,
            confidence=info.confidence,
            message=(
                f"{label} receives {info.describe()}, which the browser parses as HTML; markup or "
                "script in that value runs in the page (cross-site scripting)."
            ),
            evidence={"sink": sink, **info.evidence()},
        )


# --- JS003 -------------------------------------------------------------------------------------


@register
class JS003CommandInjection(Rule):
    id = "JS003"
    name = "Shell command built from strings (child_process.exec)"
    version = "1.0"
    language = "javascript"
    default_severity = "high"
    cwe = "CWE-78"
    description = "child_process.exec/execSync called with a concatenated or template-literal command."
    recommendation = (
        'Use execFile/spawn with an argument array and no shell, e.g. execFile("ping", ["-c", "1", host]), '
        "and validate inputs against an allow-list."
    )

    EXEC_FUNCTIONS = frozenset({"exec", "execSync"})

    def check(self, tree: Any, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call in ctx.calls:
            if call.type != "call_expression":
                continue
            function = call.child_by_field_name("function")
            name = None
            if function is not None and function.type == "identifier":
                exported = ctx.cp_functions.get(ctx.text(function))
                if exported in self.EXEC_FUNCTIONS:
                    name = f"child_process.{exported}"
            else:
                member = _member(ctx, function)
                if member and member[1] in self.EXEC_FUNCTIONS:
                    obj = member[0]
                    if (obj.type == "identifier" and ctx.text(obj) in ctx.cp_modules) or ctx.is_require_of(
                        obj, CHILD_PROCESS_MODULES
                    ):
                        name = f"child_process.{member[1]}"
            args = call_arguments(call)
            if name is None or not args:
                continue
            info = ctx.classify(args[0])
            if not (info.is_dynamic or info.kind == "untrusted_input"):
                continue  # constant commands and opaque variables are not reported (see limitations)
            yield RuleMatch.at_ts_node(
                call,
                confidence=info.confidence,
                message=(
                    f"{name}() runs {info.describe()} through a shell; shell metacharacters in the "
                    "inserted value (; | && $()) let an attacker run extra commands."
                ),
                evidence={"call": name, **info.evidence()},
            )


# --- JS004 -------------------------------------------------------------------------------------


@register
class JS004SqlInjection(Rule):
    id = "JS004"
    name = "SQL built from strings (.query)"
    version = "1.0"
    language = "javascript"
    default_severity = "high"
    cwe = "CWE-89"
    description = "A SQL string built by concatenation or a template literal is passed to .query()."
    recommendation = (
        'Use placeholders and pass values separately, e.g. db.query("SELECT * FROM users WHERE id = ?", [id]) '
        '(mysql) or pool.query("... WHERE id = $1", [id]) (pg).'
    )

    def check(self, tree: Any, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call in ctx.calls:
            member = _member(ctx, call.child_by_field_name("function"))
            args = call_arguments(call)
            if member is None or member[1] != "query" or not args:
                continue
            info = ctx.classify(args[0])
            if not (info.is_dynamic or info.kind == "untrusted_input"):
                continue
            has_sql = any(SQL_KEYWORDS.search(s) for s in ctx.collect_strings(args[0]))
            if not has_sql and not info.source:
                # `.query()` is a very common method name in JS (search indexes, GraphQL clients,
                # DOM helpers). Without SQL text or untrusted input there is no evidence this is SQL.
                continue
            evidence = {"call": "query", **info.evidence(), "sql_keywords": has_sql}
            confidence = info.confidence
            yield RuleMatch.at_ts_node(
                call,
                confidence=confidence,
                message=(
                    f".query() receives {info.describe()} as the SQL text; values joined into the "
                    "query can change its meaning (SQL injection)."
                ),
                evidence=evidence,
            )
