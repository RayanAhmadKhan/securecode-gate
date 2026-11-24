"""Tricky negatives (Python): code that LOOKS like a vulnerability but is safe.

Must produce ZERO findings. Test fixture only - never executed or imported.
"""
import ast
import hashlib
import json
import logging
import os
import re
import subprocess

import requests

log = logging.getLogger(__name__)

# --- PY001 look-alikes: eval/exec only inside strings, comments and docstrings ---------------
HELP_TEXT = "Never call eval(user_input) or exec(code) on request data."
# eval(request.args["expr"])  <- commented-out code is not code
BANNER = 'os.system("rm -rf " + path) is an example of what NOT to do'


def documented():
    """Calls like exec(payload) or eval(x + y) are only mentioned in this docstring."""
    return ast.literal_eval("[1, 2, 3]")


def parse(text):
    log.info("parsing with eval(%s) is forbidden; using json", text)
    return json.loads(text)


def regex(pattern):
    return re.compile(pattern)  # re.compile, not the builtin compile()


# --- PY002 look-alikes: parameterized queries and constant SQL ----------------------------------
USERS_BY_ID = "SELECT id, name FROM users WHERE id = ?"
COLUMNS = "id, name, email"


def user_by_id(cur, user_id):
    cur.execute(USERS_BY_ID, (user_id,))


def user_by_email(cur, email):
    cur.execute(f"SELECT {COLUMNS} FROM users WHERE email = %s", (email,))  # constant f-string


def many(cur, rows):
    cur.executemany("INSERT INTO t (a, b) VALUES (?, ?)", rows)


def audit_message(logger, user):
    logger.info(f"SELECT issued by {user}")  # f-string with SQL words, but not passed to execute()


# --- PY003 look-alikes: no shell -----------------------------------------------------------------
LIST_CMD = ["ls", "-l"]


def listing(path):
    return subprocess.run(LIST_CMD + [path], check=True)


def explicit_sh():
    return subprocess.run(["sh", "-c", "echo hello"])  # constant script, list form, no shell=


def not_a_shell(runner, user):
    return runner.system("restart " + user)  # .system() on an arbitrary object, not os.system


# --- PY005 / PY006 look-alikes ------------------------------------------------------------------
def store_password(password, salt):
    return hashlib.sha256(salt + password.encode()).hexdigest()  # not MD5/SHA-1


def cache_key(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


CA_BUNDLE = "/etc/ssl/certs/internal-ca.pem"


def fetch(url):
    return requests.get(url, verify=CA_BUNDLE, timeout=5)


# --- GEN001 look-alikes ---------------------------------------------------------------------------
DB_PASSWORD = os.environ.get("DB_PASSWORD")
SECRET_KEY_SETTING = "DJANGO_SECRET_KEY"  # the NAME of an environment variable
token_type = "Bearer"
password_reset_path = "/accounts/password/reset/"
api_key_header = "X-Api-Key"
