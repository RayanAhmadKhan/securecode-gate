"""Python rules PY001-PY003 (contract table in CLAUDE.md / docs/contracts.md).

Each finding's `evidence` records the call, the argument kind and the confidence reason,
so the score can always be explained.
"""
from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from backend.app.engine.python_analysis import call_argument, get_context
from backend.app.engine.rules.base import Rule, RuleMatch
from backend.app.engine.rules.registry import register
from backend.app.engine.scoring import ArgInfo, cap_confidence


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


SQL_KEYWORDS = re.compile(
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
            has_sql = any(SQL_KEYWORDS.search(s) for s in ctx.collect_strings(arg, scope, call.lineno))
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
            elif name in self.SHELL_KEYWORD and (flag := _shell_flag(call)):
                shell = flag
            else:
                continue
            arg = call_argument(call, ("args", "cmd", "command"))
            info = ctx.classify(arg, scope, call.lineno) if arg is not None else ArgInfo.of("missing", "")
            confidence = info.confidence
            evidence = {"call": name, "shell": shell, **info.evidence()}
            if shell == "shell=<expression>":
                # We can't tell statically whether the flag is true, so never more than medium.
                confidence = cap_confidence(confidence, "medium")
                evidence["confidence_reason"] += "; shell= is set from an expression, so it may be true"
            yield RuleMatch.at_node(
                call,
                confidence=confidence,
                message=(
                    f"{name}() runs {info.describe()} through the system shell ({shell}); shell "
                    "metacharacters in the value (; | && $()) let an attacker run extra commands."
                ),
                evidence=evidence,
            )


def _shell_flag(call: ast.Call) -> str | None:
    """'shell=True' for any truthy constant (True, 1, "yes"), 'shell=<expression>' for a
    non-constant value, None when shell is absent or a falsy constant (False, 0, None)."""
    for keyword in call.keywords:
        if keyword.arg == "shell":
            if isinstance(keyword.value, ast.Constant):
                return "shell=True" if keyword.value.value else None
            return "shell=<expression>"
    return None


# --- PY004 ---------------------------------------------------------------------------------


@register
class PY004UnsafeDeserialization(Rule):
    id = "PY004"
    name = "Unsafe deserialization"
    version = "1.0"
    language = "python"
    default_severity = "high"
    cwe = "CWE-502"
    description = "pickle/marshal loading, or yaml.load without a safe loader, on data that may be untrusted."
    recommendation = (
        "Never load pickle/marshal data from an untrusted source; use JSON for data exchange. "
        "For YAML use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)."
    )

    ALWAYS_UNSAFE = frozenset({
        "pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.load", "cPickle.loads",
        "_pickle.load", "_pickle.loads", "dill.load", "dill.loads", "marshal.load", "marshal.loads",
        "yaml.unsafe_load", "yaml.unsafe_load_all",
    })
    YAML_LOAD = frozenset({"yaml.load", "yaml.load_all"})
    SAFE_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})

    def check(self, tree: ast.Module, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call, scope in ctx.calls:
            name = ctx.resolve_name(call.func)
            loader = None
            if name in self.YAML_LOAD:
                loader_node = next((k.value for k in call.keywords if k.arg == "Loader"), None)
                if loader_node is None and len(call.args) > 1:
                    loader_node = call.args[1]
                if loader_node is None:
                    loader = "default (unsafe in PyYAML < 5.1)"
                else:
                    loader = (ctx.resolve_name(loader_node) or "expression").split(".")[-1]
                    if loader in self.SAFE_LOADERS:
                        continue
            elif name not in self.ALWAYS_UNSAFE:
                continue
            arg = call_argument(call, ("data", "file", "stream", "s"))
            info = ctx.classify(arg, scope, call.lineno) if arg is not None else ArgInfo.of("missing", "")
            evidence = {"call": name, **info.evidence()}
            if loader:
                evidence["loader"] = loader
            yield RuleMatch.at_node(
                call,
                confidence=info.confidence,
                message=(
                    f"{name}() deserializes {info.describe()}; a crafted payload can run arbitrary "
                    "code while it is being loaded."
                ),
                evidence=evidence,
            )


# --- PY005 ---------------------------------------------------------------------------------

_SENSITIVE_WORDS = frozenset({
    "password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "credential",
    "credentials", "auth", "pin", "otp",
})


@register
class PY005WeakHash(Rule):
    id = "PY005"
    name = "Weak hash algorithm"
    version = "1.0"
    language = "python"
    default_severity = "medium"
    cwe = "CWE-327"
    description = "hashlib.md5/sha1 (or hashlib.new('md5'/'sha1')) used; higher confidence near passwords or secrets."
    recommendation = (
        "Use SHA-256 or better for integrity; for passwords use a slow, salted algorithm "
        "(bcrypt, scrypt, argon2, or hashlib.pbkdf2_hmac). If MD5/SHA-1 is only a non-security "
        "checksum, pass usedforsecurity=False to make that explicit."
    )

    DIRECT = {"hashlib.md5": "md5", "hashlib.sha1": "sha1"}
    NAMED = {"md5": "md5", "sha1": "sha1", "sha-1": "sha1"}

    def check(self, tree: ast.Module, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call, _scope in ctx.calls:
            name = ctx.resolve_name(call.func)
            algorithm = self.DIRECT.get(name or "")
            if algorithm is None and name == "hashlib.new" and call.args:
                first = call.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    algorithm = self.NAMED.get(first.value.lower())
            if algorithm is None:
                continue
            if any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and not k.value.value
                   for k in call.keywords):
                continue  # explicitly declared a non-security use
            words = sorted(ctx.nearby_names(call) & _SENSITIVE_WORDS)
            if words:
                confidence = "high"
                reason = f"used next to names suggesting secrets: {', '.join(words)}"
                use = " on what looks like password or secret data"
            else:
                confidence = "medium"
                reason = "no password/secret names nearby; it may be a non-security checksum"
                use = ""
            yield RuleMatch.at_node(
                call,
                confidence=confidence,
                message=(
                    f"{algorithm.upper()} is used{use}; it is broken for security purposes (collisions "
                    "are practical and it is far too fast for password hashing)."
                ),
                evidence={"call": name, "algorithm": algorithm, "near_sensitive_name": bool(words),
                          "sensitive_words": words, "confidence_reason": reason},
            )


# --- PY006 ---------------------------------------------------------------------------------


@register
class PY006TlsVerificationDisabled(Rule):
    id = "PY006"
    name = "TLS certificate verification disabled"
    version = "1.0"
    language = "python"
    default_severity = "medium"
    cwe = "CWE-295"
    description = "An HTTP request is made with verify=False, so the server's certificate is not checked."
    recommendation = (
        "Remove verify=False. If the server uses a private CA, pass its bundle instead: "
        'verify="/path/to/ca.pem".'
    )

    HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"})
    LIBRARIES = ("requests.", "httpx.")

    def check(self, tree: ast.Module, source: str, path: str) -> Iterator[RuleMatch]:
        ctx = get_context(tree)
        for call, _scope in ctx.calls:
            verify = next((k.value for k in call.keywords if k.arg == "verify"), None)
            if not (isinstance(verify, ast.Constant) and verify.value is not None and not verify.value):
                continue  # only an explicit False / 0 disables verification
            name = ctx.resolve_name(call.func) or ""
            if name.startswith(self.LIBRARIES):
                confidence, reason = "high", f"{name}() is an HTTP client call from a known library"
            elif isinstance(call.func, ast.Attribute) and call.func.attr in self.HTTP_METHODS:
                confidence, reason = "medium", f".{call.func.attr}() looks like an HTTP client/session call"
            else:
                continue
            yield RuleMatch.at_node(
                call,
                confidence=confidence,
                message=(
                    f"{name or call.func.attr}() is called with verify=False, so TLS certificates are not "
                    "checked and anyone on the network path can intercept or change the traffic."
                ),
                evidence={"call": name or call.func.attr, "verify": False, "confidence_reason": reason},
            )
