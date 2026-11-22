"""PY001 positives: eval/exec/compile on non-literal input.

Test fixture only - never executed or imported. `# expect: <RULE>` marks each line the
engine must report.
"""
from flask import request


def calculator():
    expr = request.args.get("expr")
    return eval(expr)  # expect: PY001


def run_plugin(code):
    exec(code)  # expect: PY001


def build_assignment(name):
    return compile("result = " + name, "<string>", "exec")  # expect: PY001


def render_template(user):
    return eval(f"render('{user}')")  # expect: PY001


def from_form():
    exec(request.form["script"])  # expect: PY001
