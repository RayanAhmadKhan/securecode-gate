"""Safe look-alikes for PY003 - must produce ZERO findings. Never executed or imported."""
import os
import shlex
import subprocess


def list_dir(path):
    return subprocess.run(["ls", "-l", path], check=True, capture_output=True)


def git_status():
    return subprocess.check_output(["git", "status", "--short"])


def explicit_no_shell(args):
    subprocess.call(args, shell=False)


def ping(host):
    return subprocess.Popen(["ping", "-c", "1", host])


def quoted(name):
    return shlex.quote(name)


def paths(base):
    return os.path.join(base, "data")


def environment():
    return os.environ.get("HOME")
