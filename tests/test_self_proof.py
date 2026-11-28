# SPDX-License-Identifier: Apache-2.0
from .support import ROOT, cli, make_repo


def core_control(path):
    module = "no_free_pass/verdict.py"
    filename = "tests/test_verdict.py"
    good = (ROOT / module).read_text()
    guard = 'sample.code == 0 and statuses == {"passed"}'
    assert good.count(guard) == 1
    bad = good.replace(guard, 'statuses == {"passed"} or "assertion" in statuses')
    repo = make_repo(
        path,
        {module: bad, "no_free_pass/__init__.py": ""},
        {module: good, filename: (ROOT / filename).read_text()},
    )
    command = "python -m pytest -q tests/test_verdict.py::test_retained_nonzero_is_never_green"
    return repo, command


def test_gate_catches_its_own_nonzero_green_regression(tmp_path):
    repo, command = core_control(tmp_path / "r")
    code, report = cli(repo, command=command)
    assert code == 0
    assert [(r["phase"], r["exit_code"]) for r in report["runs"]] == [
        ("base", 1),
        ("fix", 0),
        ("mutant", 1),
    ]
    assert report["runs"][-1]["caught"]
    assert report["runs"][-1]["restore"] == ["no_free_pass/verdict.py"]
