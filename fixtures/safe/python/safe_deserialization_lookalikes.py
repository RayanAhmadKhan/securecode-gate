"""Safe look-alikes for PY004 - must produce ZERO findings. Never executed or imported."""
import json
import marshal
import pickle

import yaml


def parse_json(text):
    return json.loads(text)


def parse_yaml(text):
    return yaml.safe_load(text)


def parse_yaml_explicit(text):
    return yaml.load(text, Loader=yaml.SafeLoader)


def parse_yaml_positional(text):
    return yaml.load(text, yaml.CSafeLoader)


def save(obj):
    return pickle.dumps(obj)  # serializing our own object is fine


def dump_code(code):
    return marshal.dumps(code)
