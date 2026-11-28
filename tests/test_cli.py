# SPDX-License-Identifier: Apache-2.0
import json

import pytest

from .support import cli, git, make_repo, value_repo


def test_real_fix_with_new_test_in_a_dirty_checkout(tmp_path):
    repo = value_repo(tmp_path / "repo")
    # A working-copy result would be wrong for all three phases.
    (repo / "value.py").write_text("raise RuntimeError('dirty')\n")
    (repo / "private-note").write_text("local untracked content\n")
    before = git(repo, "status", "--porcelain")
    receipt = tmp_path / "receipt"
    code, report = cli(repo, "--receipt", receipt)
    assert code == 0 and report["verdict"] == "accepted"
    assert json.loads(receipt.read_bytes()) == report
    assert [r["exit_code"] for r in report["runs"]] == [1, 0, 1]
    assert [r["outcome"] for r in report["runs"]] == ["red", "green", "red"]
    assert [r["phase"] for r in report["runs"]] == ["base", "fix", "mutant"]
    assert report["mutants"] == {"planned": 1, "tried": 1, "caught": 1}
    assert report["runs"][-1]["restore"] == ["value.py"]
    assert report["runs"][0]["failure_digest"] == report["runs"][-1]["failure_digest"]
    assert report["scanners"] == []
    for label in ("base", "fix"):
        assert report["refs"][label]["sha"] == git(repo, "rev-parse", label).decode().strip()
    assert git(repo, "status", "--porcelain") == before
    assert not (repo / ".git/worktrees").exists()


@pytest.mark.parametrize(
    ("corrected", "test", "reason", "codes"),
    [
        (2, "assert True", "free pass", [0]),
        (3, "assert measure() == 2", "fix did not pass", [1, 1]),
    ],
)
def test_vacuous_and_ineffective_fixes(tmp_path, corrected, test, reason, codes):
    code, report = cli(value_repo(tmp_path / "repo", corrected, test))
    assert code == 1 and reason in report["reason"]
    assert [row["exit_code"] for row in report["runs"]] == codes
    assert report["mutants"]["tried"] == 0


def test_a_free_pass_cannot_hide_beside_a_real_regression(tmp_path):
    body = "from value import measure\n\ndef test_regression():\n    assert measure() == 2\n\ndef test_empty():\n    pass\n"
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure(): return 1"},
        {"value.py": "def measure(): return 2", "tests/test_value.py": body},
    )
    code, report = cli(repo)
    assert code == 1 and "free pass" in report["reason"]


def test_retained_failure_on_candidate_still_refuses(tmp_path):
    body = "from value import n\n\ndef test_value(): assert n == 2\n\ndef test_existing(): assert n < 0\n"
    repo = make_repo(
        tmp_path / "r", {"value.py": "n=0"}, {"value.py": "n=2", "tests/test_n.py": body}
    )
    known = tmp_path / "known"
    known.write_text("tests/test_n.py::test_existing\n")
    code, report = cli(repo, "--known-failures", known)
    assert code == 1 and "fix did not pass" in report["reason"]
    assert report["runs"][1]["cases"] == {"passed": 1, "assertion": 1}


def test_retained_only_red_cannot_establish_a_regression(tmp_path):
    known = tmp_path / "known"
    known.write_text("tests/test_value.py::test_value\n")
    code, report = cli(value_repo(tmp_path / "r"), "--known-failures", known)
    assert code == 1 and "no proven new assertion" in report["reason"]


def test_multiple_paths_may_need_to_revert_together(tmp_path):
    body = "from left import a\nfrom right import b\n\ndef test_ready(): assert a or b\n"
    repo = make_repo(
        tmp_path / "r",
        {"left.py": "a=False", "right.py": "b=False"},
        {"left.py": "a=True", "right.py": "b=True", "tests/test_ready.py": body},
    )
    code, report = cli(repo)
    assert code == 1 and report["mutants"] == {"planned": 2, "tried": 2, "caught": 0}
    code, report = cli(repo, "--restore", "left.py", "--restore", "right.py")
    assert code == 0 and report["runs"][-1]["caught"]


def test_declared_nonstandard_test_input_is_pinned(tmp_path):
    script = "from value import n\n\ndef test_value(): assert n == 2\n"
    repo = make_repo(tmp_path / "r", {"value.py": "n=0"}, {"value.py": "n=2", "probe.py": script})
    code, report = cli(repo, "--test-file", "probe.py", command="python -m pytest -q probe.py")
    assert code == 0 and report["mutants"]["planned"] == 1
    code, report = cli(repo, "--test-file", "probe.py", "--restore", "probe.py")
    assert code == 1 and "production path" in report["reason"]


def test_same_case_failing_on_a_different_assertion_is_not_a_kill(tmp_path):
    body = "from left import a\nfrom right import b\n\ndef test_ready():\n    assert a or b\n    assert a and b\n"
    repo = make_repo(
        tmp_path / "r",
        {"left.py": "a=False", "right.py": "b=False"},
        {"left.py": "a=True", "right.py": "b=True", "tests/test_ready.py": body},
    )
    code, report = cli(repo)
    assert code == 1 and report["mutants"]["caught"] == 0
    assert cli(repo, "--restore", "left.py", "--restore", "right.py")[0] == 0


def test_runner_itself_cannot_be_the_mutated_production_file(tmp_path):
    body = """import json, os
from pathlib import Path
good = False
rows = [["result", "passed" if good else "assertion"]]
Path(os.environ["NO_FREE_PASS_REPORT"]).write_text(json.dumps({"version": 1, "cases": rows}))
raise SystemExit(int(not good))
"""
    repo = make_repo(
        tmp_path / "r", {"probe.py": body}, {"probe.py": body.replace("= False", "= True")}
    )
    code, report = cli(repo, command="python probe.py")
    assert code == 1 and report["mutants"]["planned"] == 0
