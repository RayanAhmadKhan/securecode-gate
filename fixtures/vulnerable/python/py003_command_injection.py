"""PY003 positives: commands run through the shell.

Test fixture only - never executed or imported. `# expect: <RULE>` marks each line the
engine must report.
"""
import os
import subprocess
import subprocess as sp
from os import system as run_command


def ping(host):
    os.system("ping -c 1 " + host)  # expect: PY003


def archive(name):
    subprocess.run(f"tar czf {name}.tgz data", shell=True)  # expect: PY003


def listing(path):
    return os.popen("ls " + path).read()  # expect: PY003


def convert(src):
    sp.call("convert " + src + " out.png", shell=True)  # expect: PY003


def cleanup(target):
    run_command(target)  # expect: PY003


def from_cli():
    import sys

    subprocess.Popen(sys.argv[1], shell=True)  # expect: PY003


def status_output(service):
    return subprocess.getoutput("systemctl status {}".format(service))  # expect: PY003
