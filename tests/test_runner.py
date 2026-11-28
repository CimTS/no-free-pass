# SPDX-License-Identifier: Apache-2.0
import json
import shutil

import pytest

from no_free_pass.evidence import read_cases
from no_free_pass.runner import execute
from no_free_pass.verdict import classify

from .support import cli, make_repo, value_repo


@pytest.mark.parametrize(
    "body",
    [
        "import missing_component\n",
        """import pytest
@pytest.fixture
def resource(): assert False
def test_use(resource): pass
""",
        "def test_read(): raise ValueError('setup did not finish')\n",
        "import pytest\ndef test_skip(): pytest.skip('optional')\n",
        """import pytest
@pytest.mark.xfail
def test_expected(): assert False
""",
        """import pytest
@pytest.mark.xfail
def test_unexpected(): assert True
""",
        "def helper(): return True\n",
    ],
)
def test_non_assertion_outcomes_are_unproven(tmp_path, body):
    (tmp_path / "test_example.py").write_text(body)
    sample = execute("python -m pytest -q", tmp_path, 10)
    assert classify(sample) == "unproven"


def test_missing_test_program_is_a_setup_error(tmp_path):
    code, report = cli(value_repo(tmp_path / "r"), command="nonexistent-test-executable")
    assert code == 1
    assert report["runs"][0]["exit_code"] is None
    assert report["runs"][0]["problem"] == "command could not start"


def test_timeout_cannot_be_counted_as_a_kill(tmp_path):
    sample = execute('python -c "import time; time.sleep(60)"', tmp_path, 1)
    assert sample.problem == "timeout" and classify(sample) == "unproven"


def test_opaque_success_does_not_claim_a_pass(tmp_path):
    sample = execute('python -c "pass"', tmp_path, 5)
    assert sample.code == 0 and classify(sample) == "unproven"


@pytest.mark.parametrize(
    ("raw", "cases"),
    [
        (
            '<testsuite tests="1"><testcase classname="logic" name="bounds"/></testsuite>',
            {"logic::bounds": "passed"},
        ),
        (
            '<testsuite><testcase name="bounds"><failure/></testcase></testsuite>',
            {"bounds": "assertion"},
        ),
        ('<testsuite><testcase name="bounds"><error/></testcase></testsuite>', {"bounds": "error"}),
        (
            '<testsuite><testcase name="bounds"><skipped/></testcase></testsuite>',
            {"bounds": "skipped"},
        ),
    ],
)
def test_junit_outcomes(tmp_path, raw, cases):
    report = tmp_path / "report"
    report.write_text(raw)
    assert read_cases(report) == (cases, {})


@pytest.mark.parametrize(
    "raw",
    [
        '<testsuite tests="2"><testcase name="one"/></testsuite>',
        '<testsuite errors="1"><testcase name="one"/></testsuite>',
        '<testsuite disabled="1"/>',
        "<unknown/>",
        json.dumps({"version": 1, "cases": [["a", "passed"], ["a", "passed"]]}),
        json.dumps({"version": 1, "cases": [["a", "other"]]}),
        "{}",
    ],
)
def test_invalid_or_incomplete_evidence_refused(tmp_path, raw):
    p = tmp_path / "report"
    p.write_text(raw)
    with pytest.raises(ValueError):
        read_cases(p)


def test_different_ids_cannot_make_a_green_candidate(tmp_path):
    probe = """import json, os
from pathlib import Path
from value import number
passed = number == 2
cases = [["other" if passed else "original", "passed" if passed else "assertion"]]
Path(os.environ["NO_FREE_PASS_REPORT"]).write_text(json.dumps({"version": 1, "cases": cases}))
raise SystemExit(int(not passed))
"""
    repo = make_repo(
        tmp_path / "r", {"value.py": "number=0", "probe.py": probe}, {"value.py": "number=2"}
    )
    code, report = cli(repo, command="python probe.py")
    assert code == 1 and report["reason"] == "base and fix ran different cases"


@pytest.mark.skipif(not shutil.which("sh"), reason="portable example uses a POSIX shell")
def test_non_python_command_reports_junit_for_all_three_phases(tmp_path):
    probe = """read -r number < value.txt
result=0
case "$number" in
  2) finding='' ;;
  *) finding='<failure message="expected two"/>'; result=1 ;;
esac
printf '<testsuite tests="1"><testcase name="value">%s</testcase></testsuite>' "$finding" > "$1"
exit "$result"
"""
    repo = make_repo(tmp_path / "r", {"value.txt": "0\n"}, {"value.txt": "2\n", "check.sh": probe})
    code, report = cli(repo, command="sh check.sh {report}")
    assert code == 0 and [r["exit_code"] for r in report["runs"]] == [1, 0, 1]
