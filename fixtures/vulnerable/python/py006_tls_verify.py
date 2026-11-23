"""PY006 positives: TLS certificate verification disabled.

Test fixture only - never executed or imported. `# expect: <RULE>` marks each line the
engine must report.
"""
import requests
import requests as http


def fetch(url):
    return requests.get(url, verify=False)  # expect: PY006


def submit(url, payload):
    return http.post(url, json=payload, verify=False, timeout=5)  # expect: PY006


def client_call(session, url):
    return session.get(url, verify=False)  # expect: PY006
