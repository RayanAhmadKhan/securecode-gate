"""Helpers shared by the Python rules.

- Import aliases: `import subprocess as sp`, `from os import system as run` are resolved, so
  `sp.run(...)` is recognised as `subprocess.run` and `run(...)` as `os.system`.
- Simple variable tracing: for `q = "SELECT ..." + x; cur.execute(q)` we follow `q` to its most
  recent assignment in the same function (or module) before the call. Up to 3 hops.
  This is NOT full data-flow analysis (documented limitation): branches, loops, attributes and
  values passed between functions are not tracked.
- Argument classification into the confidence levels from the contract:
    string literal                                   -> low
    variable / attribute / other expression          -> medium
    concatenation / %-format / .format / f-string /
    str.join, or data from request/input()/sys.argv  -> high
"""
from __future__ import annotations

import ast
import threading
from dataclasses import dataclass
from typing import Any

from backend.app.engine.snippets import redact_secrets

SCOPE_NODES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
DYNAMIC_KINDS = frozenset({"concatenation", "f-string", "format", "percent_format", "join"})
MAX_TRACE_DEPTH = 3
MAX_TEXT = 60

_REASONS = {
    "literal": "argument is a string literal",
    "f-string": "argument is built with an f-string",
    "concatenation": "argument is built by string concatenation",
    "format": "argument is built with str.format()",
    "percent_format": "argument is built with %-formatting",
    "join": "argument is built with str.join()",
    "untrusted_input": "argument comes from request data, input() or command-line arguments",
    "variable": "argument is a variable",
    "attribute": "argument is an attribute value",
    "subscript": "argument is an indexed value",
    "call_result": "argument is the result of a function call",
    "expression": "argument is a computed expression",
    "missing": "argument could not be identified",
}

_DESCRIPTIONS = {
    "literal": "a string literal",
    "f-string": "a string built with an f-string",
    "concatenation": "a string built by concatenation",
    "format": "a string built with str.format()",
    "percent_format": "a string built with %-formatting",
    "join": "a string built with str.join()",
}


def confidence_for(kind: str, source: str | None) -> str:
    if source or kind in DYNAMIC_KINDS or kind == "untrusted_input":
        return "high"
    if kind == "literal":
        return "low"
    return "medium"


@dataclass(frozen=True)
class ArgInfo:
    kind: str
    confidence: str
    text: str  # short, redacted source text of the argument
    source: str | None = None  # e.g. "request.args", "sys.argv", "input()"
    via_variable: str | None = None
    assigned_line: int | None = None

    @property
    def is_dynamic(self) -> bool:
        return self.kind in DYNAMIC_KINDS

    def reason(self) -> str:
        reason = _REASONS[self.kind]
        if self.via_variable:
            reason += f" (via variable `{self.via_variable}` assigned on line {self.assigned_line})"
        if self.source and self.kind != "untrusted_input":
            reason += f"; it includes data from {self.source}"
        return reason

    def evidence(self) -> dict[str, Any]:
        evidence: dict[str, Any] = {"arg_kind": self.kind, "confidence_reason": self.reason()}
        if self.source:
            evidence["source"] = self.source
        if self.via_variable:
            evidence["via_variable"] = self.via_variable
            evidence["assigned_line"] = self.assigned_line
        return evidence

    def describe(self) -> str:
        """Human-readable phrase for finding messages."""
        if self.kind == "untrusted_input":
            text = f"data from {self.source}"
        elif self.kind in _DESCRIPTIONS:
            text = _DESCRIPTIONS[self.kind]
        elif self.kind == "variable" and not self.via_variable:
            text = f"the variable `{self.text}`"
        else:
            text = f"the expression `{self.text}`"
        if self.via_variable and self.kind != "variable":
            text = f"`{self.via_variable}`, which holds {text}"
        if self.source and self.kind != "untrusted_input":
            text += f" containing {self.source}"
        return text


def short_text(node: ast.AST) -> str:
    try:
        text = ast.unparse(node)
    except Exception:  # pragma: no cover - unparse failures are not worth crashing on
        text = type(node).__name__
    text = redact_secrets(" ".join(text.split()))
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


class PythonContext:
    """One pass over a module collecting imports, calls (with their scope) and assignments."""

    def __init__(self, tree: ast.Module) -> None:
        self.module_scope = id(tree)
        self.aliases: dict[str, str] = {}
        self.calls: list[tuple[ast.Call, int]] = []
        self._assigns: dict[int, dict[str, list[tuple[int, ast.expr]]]] = {}

        stack: list[tuple[ast.AST, int]] = [(tree, id(tree))]
        while stack:  # iterative walk: deep nesting cannot overflow the Python stack here
            node, scope = stack.pop()
            for child in ast.iter_child_nodes(node):
                child_scope = id(child) if isinstance(child, SCOPE_NODES) else scope
                self._record(child, child_scope)
                stack.append((child, child_scope))
        self.calls.sort(key=lambda item: (item[0].lineno, item[0].col_offset))

    # --- collection -----------------------------------------------------------

    def _record(self, node: ast.AST, scope: int) -> None:
        if isinstance(node, ast.Call):
            self.calls.append((node, scope))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    self.aliases[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    self.aliases.setdefault(root, root)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                if alias.name != "*":
                    self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._add(scope, target.id, node.lineno, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
            self._add(scope, node.target.id, node.lineno, node.value)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            # q += x  is recorded as  q = q + x
            left = ast.copy_location(ast.Name(id=node.target.id, ctx=ast.Load()), node)
            combined = ast.copy_location(ast.BinOp(left=left, op=node.op, right=node.value), node)
            self._add(scope, node.target.id, node.lineno, combined)

    def _add(self, scope: int, name: str, lineno: int, value: ast.expr) -> None:
        self._assigns.setdefault(scope, {}).setdefault(name, []).append((lineno, value))

    # --- queries --------------------------------------------------------------------

    def resolve_name(self, node: ast.AST, use_aliases: bool = True) -> str | None:
        """Dotted name of a Name/Attribute chain (import aliases applied by default), else None."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.append(self.aliases.get(node.id, node.id) if use_aliases else node.id)
        return ".".join(reversed(parts))

    def lookup(self, scope: int, name: str, before_line: int) -> tuple[int, ast.expr] | None:
        """Most recent assignment to `name` before `before_line` in `scope`, else at module level."""
        best: tuple[int, ast.expr] | None = None
        for lineno, value in self._assigns.get(scope, {}).get(name, ()):
            if lineno < before_line and (best is None or lineno >= best[0]):
                best = (lineno, value)
        if best is None and scope != self.module_scope:
            for lineno, value in self._assigns.get(self.module_scope, {}).get(name, ()):
                if best is None or lineno >= best[0]:
                    best = (lineno, value)
        return best

    def classify(self, node: ast.expr, scope: int, line: int) -> ArgInfo:
        via = assigned = None
        text = short_text(node)
        if isinstance(node, ast.Name):
            found = self.lookup(scope, node.id, line)
            if found:
                assigned, value = found
                via = node.id
                text = short_text(value)  # describe what the variable holds
                kind = self._kind(value, scope, assigned, 1)
            else:
                kind = "variable"
        else:
            kind = self._kind(node, scope, line, 0)
        source = self.untrusted_source(node, scope, line)
        if source and kind not in DYNAMIC_KINDS:
            kind = "untrusted_input"
        return ArgInfo(kind, confidence_for(kind, source), text, source, via, assigned)

    def _kind(self, node: ast.AST, scope: int, line: int, depth: int) -> str:
        if isinstance(node, ast.Constant):
            return "literal"
        if isinstance(node, ast.JoinedStr):
            # f"SELECT {COLUMNS} FROM t" where COLUMNS is a constant is still a constant string.
            values = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
            if all(self._kind(v, scope, line, depth) == "literal" for v in values):
                return "literal"
            return "f-string"
        if isinstance(node, ast.BinOp):
            left = self._kind(node.left, scope, line, depth)
            right = self._kind(node.right, scope, line, depth)
            if left == right == "literal":
                return "literal"
            if isinstance(node.op, ast.Add):
                return "concatenation"
            if isinstance(node.op, ast.Mod):
                return "percent_format"
            return "expression"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "join"):
            parts = [node.func.value, *node.args, *(k.value for k in node.keywords)]
            if all(self._kind(p, scope, line, depth) == "literal" for p in parts):
                return "literal"
            return node.func.attr
        if isinstance(node, ast.Name):
            if depth < MAX_TRACE_DEPTH:
                found = self.lookup(scope, node.id, line)
                if found:
                    return self._kind(found[1], scope, found[0], depth + 1)
            return "variable"
        if isinstance(node, (ast.List, ast.Tuple)):
            kinds = [self._kind(e, scope, line, depth) for e in node.elts]
            if all(k == "literal" for k in kinds):
                return "literal"
            for k in kinds:
                if k in DYNAMIC_KINDS:
                    return k
            return "expression"
        if isinstance(node, ast.Attribute):
            return "attribute"
        if isinstance(node, ast.Subscript):
            return "subscript"
        if isinstance(node, ast.Call):
            return "call_result"
        return "expression"

    def untrusted_source(self, node: ast.AST, scope: int, line: int, depth: int = 0) -> str | None:
        """Name of an untrusted input feeding `node` (request.*, input(), sys.argv), else None."""
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Attribute, ast.Name)):
                # `request` as written in the code (Flask/Django/FastAPI request objects), so
                # `from flask import request` still reads as request.args, not flask.request.args.
                local = self.resolve_name(sub, use_aliases=False) or ""
                if local == "request" or local.startswith("request."):
                    return ".".join(local.split(".")[:2])
                if self.resolve_name(sub) == "sys.argv":
                    return "sys.argv"
            if isinstance(sub, ast.Call) and self.resolve_name(sub.func) in ("input", "builtins.input"):
                return "input()"
            if isinstance(sub, ast.Name) and depth < MAX_TRACE_DEPTH:
                found = self.lookup(scope, sub.id, line)
                if found:
                    source = self.untrusted_source(found[1], scope, found[0], depth + 1)
                    if source:
                        return source
        return None

    def collect_strings(self, node: ast.AST, scope: int, line: int, depth: int = 0) -> list[str]:
        """All string literals that make up `node`, following traced variables."""
        strings: list[str] = []
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                strings.append(sub.value)
            elif isinstance(sub, ast.Name) and depth < MAX_TRACE_DEPTH:
                found = self.lookup(scope, sub.id, line)
                if found:
                    strings.extend(self.collect_strings(found[1], scope, found[0], depth + 1))
        return strings


_cache = threading.local()


def get_context(tree: ast.Module) -> PythonContext:
    """Build the context once per file and share it across rules (per thread)."""
    entry = getattr(_cache, "entry", None)
    if entry is not None and entry[0] is tree:
        return entry[1]
    context = PythonContext(tree)
    _cache.entry = (tree, context)
    return context


def call_argument(call: ast.Call, keywords: tuple[str, ...] = ()) -> ast.expr | None:
    """First positional argument, or the first matching keyword argument."""
    if call.args and not isinstance(call.args[0], ast.Starred):
        return call.args[0]
    for keyword in call.keywords:
        if keyword.arg in keywords:
            return keyword.value
    return None
