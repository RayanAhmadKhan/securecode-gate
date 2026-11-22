"""Parse source text into ASTs. Code is only parsed, never executed or imported.

Security decisions:
- Python uses the built-in `ast.parse` (pure parsing; nothing is compiled to bytecode or run).
- JavaScript uses tree-sitter. A new Parser per call keeps concurrent scans thread-safe.
- Any parse problem raises `ParseError(reason)`; the runner records the file as skipped
  instead of crashing the whole scan.
"""
from __future__ import annotations

import ast
import warnings

import tree_sitter_javascript
from tree_sitter import Language, Parser, Tree

_JS_LANGUAGE = Language(tree_sitter_javascript.language())


class ParseError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def parse_python(source: str, filename: str) -> ast.Module:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # e.g. SyntaxWarning for invalid escapes in user code
            return ast.parse(source, filename=filename)
    except SyntaxError:
        raise ParseError("syntax_error") from None
    except (ValueError, RecursionError, MemoryError):
        raise ParseError("unparseable") from None


def parse_javascript(source: str) -> Tree:
    tree = Parser(_JS_LANGUAGE).parse(source.encode("utf-8"))
    if tree.root_node.has_error:
        raise ParseError("syntax_error")
    return tree
