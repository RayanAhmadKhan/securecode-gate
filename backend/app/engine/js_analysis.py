"""Helpers shared by the JavaScript rules (tree-sitter trees).

Mirrors python_analysis.py:
- One pass collects calls (`call_expression`, `new_expression`), assignments, declarations,
  object pairs, class fields, and how `child_process` is imported (require/import, renames).
- Simple variable tracing: an identifier is followed to its latest declaration/assignment before
  the use, in the same function or an enclosing one (max 3 hops). `q += x` counts as
  concatenation. Not full data-flow analysis (documented limitation).
- Arguments are classified with the shared confidence rules in scoring.py.
- Untrusted sources: Express `req.query/body/params/headers/cookies`, browser `location.*`,
  `document.URL/cookie/referrer`, and `process.argv`.
"""
from __future__ import annotations

import re
import threading
from collections.abc import Iterator
from typing import Any

from backend.app.engine import budget
from backend.app.engine.scoring import DYNAMIC_KINDS, ArgInfo
from backend.app.engine.snippets import redact_secrets

Node = Any  # tree_sitter.Node

MAX_TRACE_DEPTH = 3
MAX_TEXT = 60
# dotted() only needs the start of a node: every name it is compared with is short. Reading
# whole nodes made `a.b.b.b...` chains quadratic (a 100 KB file took a minute).
MAX_DOTTED_BYTES = 1024
SCOPE_TYPES = frozenset({
    "program", "function_declaration", "function_expression", "arrow_function", "method_definition",
    "generator_function_declaration", "generator_function", "function",
})
FUNCTION_TYPES = SCOPE_TYPES - {"program", "method_definition"}
LITERAL_TYPES = frozenset({"number", "true", "false", "null", "undefined", "regex"})
CHILD_PROCESS_MODULES = ("child_process", "node:child_process")

_UNTRUSTED = [
    re.compile(r"^(?:req|request)\.(?:query|body|params|headers|cookies)\b"),
    re.compile(r"^(?:window\.|document\.)?location(?:\.(?:search|hash|href|pathname))?\b"),
    re.compile(r"^document\.(?:URL|cookie|referrer|documentURI)\b"),
    re.compile(r"^process\.argv\b"),
]


def iter_nodes(root: Node) -> Iterator[Node]:
    """All nodes under `root` (iterative, so deep nesting can't overflow the stack)."""
    stack = [root]
    while stack:
        node = stack.pop()
        budget.check()
        yield node
        stack.extend(reversed(node.children))


def string_value(node: Node) -> str | None:
    """The text of a string literal or a template literal without substitutions, else None."""
    if node.type == "string":
        return node.text.decode("utf-8", "replace")[1:-1]
    if node.type == "template_string" and not any(c.type == "template_substitution" for c in node.children):
        return node.text.decode("utf-8", "replace")[1:-1]
    return None


def call_arguments(call: Node) -> list[Node]:
    args = call.child_by_field_name("arguments")
    if args is None or args.type != "arguments":
        return []
    return [c for c in args.named_children if c.type != "comment"]


class JsContext:
    def __init__(self, tree: Any) -> None:
        self.root = tree.root_node
        self._source: bytes = self.root.text or b""
        self.calls: list[Node] = []
        self.assignments: list[Node] = []  # assignment_expression + augmented_assignment_expression
        self.declarators: list[Node] = []
        self.pairs: list[Node] = []
        self.fields: list[Node] = []
        self._bindings: dict[tuple[int, str], list[tuple[int, Node]]] = {}
        self.cp_modules: set[str] = set()  # names bound to the child_process module
        self.cp_functions: dict[str, str] = {}  # local name -> exported name (exec, execSync)
        # Enclosing scope of every node, filled in during the one walk below. Looking scopes up
        # by climbing `node.parent` instead was O(depth) per step in tree-sitter and made long
        # expressions take minutes (found in review of PR #7).
        self._scope: dict[int, Node] = {self.root.id: self.root}

        stack = [(self.root, self.root)]
        while stack:
            node, scope = stack.pop()
            budget.check()
            inner = node if node.type in SCOPE_TYPES else scope
            for child in reversed(node.children):
                self._scope[child.id] = inner
                stack.append((child, inner))
            kind = node.type
            if kind in ("call_expression", "new_expression"):
                self.calls.append(node)
            elif kind == "variable_declarator":
                self.declarators.append(node)
                self._record_declarator(node)
            elif kind in ("assignment_expression", "augmented_assignment_expression"):
                self.assignments.append(node)
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    value = node if kind == "augmented_assignment_expression" else node.child_by_field_name("right")
                    self._bind(left, value)
            elif kind == "pair":
                self.pairs.append(node)
            elif kind == "field_definition":
                self.fields.append(node)
            elif kind == "import_statement":
                self._record_import(node)
        self.calls.sort(key=lambda n: n.start_byte)

    # --- collection ---------------------------------------------------------------------------

    def _bind(self, name_node: Node, value: Node | None) -> None:
        if value is None:
            return
        key = (self.scope_of(name_node).id, self.text(name_node))
        self._bindings.setdefault(key, []).append((name_node.start_byte, value))

    def _record_declarator(self, node: Node) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None:
            return
        if name.type == "identifier":
            self._bind(name, value)
            if value is not None and self.is_require_of(value, CHILD_PROCESS_MODULES):
                self.cp_modules.add(self.text(name))
        elif name.type == "object_pattern" and value is not None and self.is_require_of(value, CHILD_PROCESS_MODULES):
            for item in name.named_children:
                if item.type == "shorthand_property_identifier_pattern":
                    self.cp_functions[self.text(item)] = self.text(item)
                elif item.type == "pair_pattern":
                    key, local = item.child_by_field_name("key"), item.child_by_field_name("value")
                    if key is not None and local is not None and local.type == "identifier":
                        self.cp_functions[self.text(local)] = self.text(key)

    def _record_import(self, node: Node) -> None:
        source = node.child_by_field_name("source")
        if source is None or string_value(source) not in CHILD_PROCESS_MODULES:
            return
        for sub in iter_nodes(node):
            if sub.type == "import_specifier":
                name, alias = sub.child_by_field_name("name"), sub.child_by_field_name("alias")
                if name is not None:
                    self.cp_functions[self.text(alias or name)] = self.text(name)
            elif sub.type == "namespace_import":
                for ident in sub.named_children:
                    self.cp_modules.add(self.text(ident))
            elif sub.type == "import_clause":
                for child in sub.named_children:
                    if child.type == "identifier":  # default import
                        self.cp_modules.add(self.text(child))

    # --- queries --------------------------------------------------------------------------------

    def text(self, node: Node) -> str:
        return node.text.decode("utf-8", "replace")

    def short_text(self, node: Node) -> str:
        text = redact_secrets(" ".join(self.text(node).split()))
        return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."

    def scope_of(self, node: Node) -> Node:
        """Nearest enclosing function/program (never the node itself). O(1) from the precomputed map."""
        scope = self._scope.get(node.id)
        if scope is not None:
            return scope
        parent = node.parent  # fallback for nodes not seen in the walk (should not happen)
        while parent is not None and parent.type not in SCOPE_TYPES:
            parent = parent.parent
        return parent if parent is not None else self.root

    def is_require_of(self, node: Node, modules: tuple[str, ...]) -> bool:
        if node.type != "call_expression":
            return False
        function = node.child_by_field_name("function")
        args = call_arguments(node)
        return (
            function is not None and function.type == "identifier" and self.text(function) == "require"
            and len(args) == 1 and string_value(args[0]) in modules
        )

    def dotted(self, node: Node) -> str:
        """`window.location.hash` style text without whitespace (for member chains).

        Only the first MAX_DOTTED_BYTES of the node are read, so this is O(1) per node.
        """
        end = min(node.end_byte, node.start_byte + MAX_DOTTED_BYTES)
        return re.sub(r"\s+", "", self._source[node.start_byte:end].decode("utf-8", "replace"))

    def lookup(self, ident: Node) -> tuple[int, Node] | None:
        """Latest binding of `ident` before its use, searching enclosing scopes outwards."""
        name = self.text(ident)
        scope: Node | None = self.scope_of(ident)
        while scope is not None:
            candidates = [(start, value) for start, value in self._bindings.get((scope.id, name), ())
                          if start < ident.start_byte]
            if candidates:
                return max(candidates, key=lambda item: item[0])
            scope = None if scope.type == "program" else self.scope_of(scope)
        return None

    def line_of(self, byte_offset: int) -> int:
        return self.root.text[:byte_offset].count(b"\n") + 1

    def classify(self, node: Node) -> ArgInfo:
        via = assigned_line = None
        text = self.short_text(node)
        try:
            if node.type == "identifier":
                found = self.lookup(node)
                if found:
                    start, value = found
                    via, assigned_line, text = self.text(node), self.line_of(start), self.short_text(value)
                    kind = self.kind(value, 1)
                else:
                    kind = "variable"
            else:
                kind = self.kind(node, 0)
        except RecursionError:
            # Too deeply nested to analyse: still report it (medium) instead of losing the finding.
            kind = "expression"
        if kind == "function":
            kind = "expression"
        return ArgInfo.of(kind, text, self.untrusted_source(node), via, assigned_line)

    def kind(self, node: Node, depth: int) -> str:
        """Kind of value an expression produces (see scoring.KIND_REASONS, plus 'function')."""
        t = node.type
        if t == "string" or t in LITERAL_TYPES:
            return "literal"
        if t == "template_string":
            subs = [c for c in node.children if c.type == "template_substitution"]
            if all(self.kind(s.named_children[0], depth) == "literal" for s in subs if s.named_children):
                return "literal"
            return "template"
        if t == "parenthesized_expression" and node.named_children:
            return self.kind(node.named_children[-1], depth)
        if t == "binary_expression":
            # Flatten `a + b + c ...` with an explicit stack: a long chain must not exhaust
            # Python's recursion limit and make the rule fail (found in review of PR #7).
            operands: list[Node] = []
            operators: set[str] = set()
            stack = [node]
            while stack:
                current = stack.pop()
                budget.check()
                if current.type == "binary_expression":
                    operator = current.child_by_field_name("operator")
                    left, right = current.child_by_field_name("left"), current.child_by_field_name("right")
                    if operator is None or left is None or right is None:
                        return "expression"
                    operators.add(operator.type)
                    stack.extend((right, left))
                else:
                    operands.append(current)
            if all(self.kind(o, depth) == "literal" for o in operands):
                return "literal"
            return "concatenation" if "+" in operators else "expression"
        if t == "augmented_assignment_expression":  # `q += x` reached through tracing
            operator = node.child_by_field_name("operator")
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if operator is None or operator.type != "+=" or left is None or right is None:
                return "expression"
            if self.kind(left, depth) == self.kind(right, depth) == "literal":
                return "literal"
            return "concatenation"
        if t == "identifier":
            if self.text(node) == "undefined":
                return "literal"
            if depth < MAX_TRACE_DEPTH:
                found = self.lookup(node)
                if found:
                    return self.kind(found[1], depth + 1)
            return "variable"
        if t in FUNCTION_TYPES:
            return "function"
        if t == "array":
            kinds = [self.kind(e, depth) for e in node.named_children]
            if all(k == "literal" for k in kinds):
                return "literal"
            return next((k for k in kinds if k in DYNAMIC_KINDS), "expression")
        if t == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type == "member_expression":
                prop = function.child_by_field_name("property")
                method = self.text(prop) if prop is not None else ""
                if method in ("join", "concat"):
                    parts = [function.child_by_field_name("object"), *call_arguments(node)]
                    if all(p is not None and self.kind(p, depth) == "literal" for p in parts):
                        return "literal"
                    return "join" if method == "join" else "concatenation"
            return "call_result"
        if t == "member_expression":
            return "attribute"
        if t == "subscript_expression":
            return "subscript"
        return "expression"

    def untrusted_source(self, node: Node, depth: int = 0) -> str | None:
        for sub in iter_nodes(node):
            if sub.type in ("member_expression", "identifier"):
                dotted = self.dotted(sub)
                for pattern in _UNTRUSTED:
                    match = pattern.match(dotted)
                    if match:
                        return match.group(0)
            if sub.type == "identifier" and depth < MAX_TRACE_DEPTH:
                found = self.lookup(sub)
                if found:
                    source = self.untrusted_source(found[1], depth + 1)
                    if source:
                        return source
        return None

    def collect_strings(self, node: Node, depth: int = 0) -> list[str]:
        """String/template text that makes up `node`, following traced variables."""
        strings: list[str] = []
        for sub in iter_nodes(node):
            if sub.type == "string_fragment":
                strings.append(self.text(sub))
            elif sub.type == "identifier" and depth < MAX_TRACE_DEPTH:
                found = self.lookup(sub)
                if found:
                    strings.extend(self.collect_strings(found[1], depth + 1))
        return strings


_cache = threading.local()


def get_context(tree: Any) -> JsContext:
    entry = getattr(_cache, "entry", None)
    if entry is not None and entry[0] is tree:
        return entry[1]
    context = JsContext(tree)
    _cache.entry = (tree, context)
    return context


def clear_context_cache() -> None:
    _cache.__dict__.pop("entry", None)
