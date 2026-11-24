"""Known limitations (Python), counted honestly by scripts/run_eval.py.

`# expect-missed: <RULE>`  a real problem the engine does NOT detect (false negative).
`# known-fp: <RULE>`       safe code the engine DOES report (false positive).
Test fixture only - never executed or imported.
"""
import builtins
import hashlib


# --- false negatives: indirection the engine does not follow -----------------------------------
def via_getattr(code):
    getattr(builtins, "eval")(code)  # expect-missed: PY001


def via_alias(code):
    run_code = eval
    run_code(code)  # expect-missed: PY001


def via_dunder_import(cmd):
    __import__("os").system(cmd)  # expect-missed: PY003


def build_query(name):
    return "SELECT * FROM users WHERE name = '" + name + "'"


def via_helper(cur, name):
    cur.execute(build_query(name))  # expect-missed: PY002


# --- false positives: the engine cannot know the intent ------------------------------------------
def cache_token(url):
    # MD5 used as a cache key; "token" in the name makes it look like a secret
    return hashlib.md5(url.encode()).hexdigest()  # known-fp: PY005


api_key_fingerprint = "9f86d081884c7d659a2feaa0c55ad015"  # known-fp: GEN001
