# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_COMMAND = "python -m pytest -q tests"


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_AUTHOR_NAME="fixture",
        GIT_COMMITTER_NAME="fixture",
        GIT_AUTHOR_EMAIL="fixture",
        GIT_COMMITTER_EMAIL="fixture",
        GIT_AUTHOR_DATE="2000-01-01T00:00:00Z",
        GIT_COMMITTER_DATE="2000-01-01T00:00:00Z",
    )
    return subprocess.check_output(["git", "-C", repo, *args], env=env, stderr=subprocess.PIPE)


def revision(repo, files, label):
    for name, body in files.items():
        file = repo / name
        file.parent.mkdir(exist_ok=True, parents=True)
        if body is None:
            file.unlink()
        else:
            file.write_text(body)
    git(repo, "add", "--force", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    git(repo, "tag", label)


def make_repo(path, before, after):
    path.mkdir()
    git(path, "init", "-q", "--template=", "--initial-branch=main")
    revision(path, before, "base")
    revision(path, after, "fix")
    return path


def value_repo(path, corrected=2, test="assert measure() == 2"):
    return make_repo(
        path,
        {"value.py": "def measure():\n    return 0\n"},
        {
            "value.py": f"def measure():\n    return {corrected}\n",
            "tests/test_value.py": f"from value import measure\n\ndef test_value():\n    {test}\n",
        },
    )


def cli(repo, *flags, command=TEST_COMMAND):
    env = {**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run(
        [
            str(ROOT / "no-free-pass"),
            "check",
            "--repo",
            str(repo),
            "--base",
            "base",
            "--fix",
            "fix",
            "--test",
            command,
            *map(str, flags),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=40,
    )
    return result.returncode, json.loads(result.stdout)
