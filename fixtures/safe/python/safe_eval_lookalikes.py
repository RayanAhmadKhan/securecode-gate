"""Safe look-alikes for PY001 - must produce ZERO findings. Never executed or imported."""
import ast
import json
import re
from re import compile as re_compile


def parse_literal(text):
    return ast.literal_eval(text)


def parse_json(text):
    return json.loads(text)


def constant_expression():
    return eval("2 + 2")  # string literal: not attacker-controlled


def constant_code():
    return compile("x = 1", "<string>", "exec")


def evaluate_model(model):
    model.eval()  # a method called eval on some object, not the builtin


def patterns(pattern):
    word = re.compile(r"\w+")
    custom = re_compile(pattern)  # re.compile, not the builtin compile
    return word, custom


def docs():
    print("never call eval(user_input) or exec(code)")  # text only
    # eval(request.args["x"]) in a comment is not code
