"""PY004 positives: unsafe deserialization.

Test fixture only - never executed or imported. `# expect: <RULE>` marks each line the
engine must report.
"""
import marshal
import pickle

import yaml
from flask import request


def load_session(blob):
    return pickle.loads(blob)  # expect: PY004


def load_upload():
    return pickle.loads(request.data)  # expect: PY004


def read_cache(path):
    with open(path, "rb") as handle:
        return pickle.load(handle)  # expect: PY004


def parse_config(text):
    return yaml.load(text)  # expect: PY004


def parse_full(text):
    return yaml.load(text, Loader=yaml.Loader)  # expect: PY004


def load_code(data):
    return marshal.loads(data)  # expect: PY004
