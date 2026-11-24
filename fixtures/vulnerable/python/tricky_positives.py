"""Tricky positives (Python): real problems written in less obvious ways.

Test fixture only - never executed or imported. `# expect: <RULE>` marks each line the
engine must report.
"""
import hashlib
import subprocess as sp
from os import system as s
from subprocess import run

import requests
import yaml


def aliased_system(host):
    s("ping -c 1 " + host)  # expect: PY003


def aliased_module(cmd):
    sp.Popen(cmd, shell=True)  # expect: PY003


def imported_function(name):
    run(f"tar czf {name}.tgz data", shell=True)  # expect: PY003


def branchy_sql(cur, name, admin):
    if admin:
        query = "SELECT * FROM admins WHERE name = '" + name + "'"
    else:
        query = "SELECT * FROM users WHERE name = '" + name + "'"
    cur.execute(query)  # expect: PY002


def chained_cursor(conn, term):
    sql = "SELECT * FROM items WHERE title = '{}'".format(term)
    conn.cursor().execute(sql)  # expect: PY002


def full_loader(text):
    return yaml.load(text, Loader=yaml.FullLoader)  # expect: PY004


def upper_case_algorithm(data):
    return hashlib.new("MD5", data)  # expect: PY005


def numeric_verify(url):
    return requests.post(url, verify=0)  # expect: PY006


def exec_of_concatenation(prefix, body):
    exec(prefix + body)  # expect: PY001
