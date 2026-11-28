# SPDX-License-Identifier: Apache-2.0
import json
import os
import shutil
import uuid

import pytest

from no_free_pass.scanners import Scanner, scan

from .support import cli, value_repo


def contents(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "input").write_text("first line\nsecond line\n")
    return tree


def executable(tmp_path, lines):
    script = tmp_path / "scanner"
    script.write_text("#!/usr/bin/env python3\n" + lines)
    script.chmod(0o755)
    return str(script)


@pytest.mark.skipif(os.name != "posix", reason="fixture uses an executable script")
def test_custom_scanner_operates_on_pristine_fix_without_disclosing_output(tmp_path):
    repo = value_repo(tmp_path / "r")
    program = executable(
        tmp_path,
        """import pathlib, sys
p = pathlib.Path(sys.argv[1]) / 'value.py'
assert 'return 2' in p.read_text()
p.write_text('raise RuntimeError()')
print(0)
print('private diagnostic', file=sys.stderr)
""",
    )
    code, report = cli(repo, "--scanner", program)
    assert code == 0 and report["scanners"][0]["hits"] == 0
    assert "private diagnostic" not in json.dumps(report)


@pytest.mark.skipif(os.name != "posix", reason="fixture uses an executable script")
@pytest.mark.parametrize(
    ("body", "expected", "count"),
    [
        ("print(2)\nraise SystemExit(1)", "findings", 2),
        ("print('sensitive diagnostic')", "error", None),
        ("print(1)", "error", None),
    ],
)
def test_external_finding_or_error_refuses(tmp_path, body, expected, count):
    code, report = cli(value_repo(tmp_path / "r"), "--scanner", executable(tmp_path, body))
    record = report["scanners"][0]
    assert code == 1 and report["runs"] == []
    assert (record["status"], record["hits"]) == (expected, count)
    assert "sensitive diagnostic" not in json.dumps(report)


@pytest.mark.skipif(os.name != "posix", reason="fixture uses an executable script")
def test_pii_adapter_checks_staged_bytes_and_only_counts_refused_files(tmp_path):
    tool = executable(
        tmp_path,
        """import subprocess, sys
if sys.argv[1:] != ['commit']:
    raise SystemExit(0)
patch = subprocess.check_output(['git', 'diff', '--cached', '--no-color'])
if b'first line' in patch:
    print('private diagnostic')
    raise SystemExit(1)
""",
    )
    tree = contents(tmp_path)
    (tree / "second").write_text("first line")
    (tree / "other").write_text("unrelated")
    result = scan(Scanner("pii-guard", tool), tree, 5)
    assert result["status"] == "findings" and result["hits"] == 2
    assert "private diagnostic" not in json.dumps(result)
    assert not (tree / ".git").exists()


@pytest.mark.skipif(not shutil.which("rg"), reason="ripgrep required by the optional name scanner")
def test_name_adapter_counts_content_and_filenames_without_echoing_matches(tmp_path):
    tree = contents(tmp_path)
    pattern = tmp_path / "rules"
    term = uuid.uuid4().hex
    (tree / term).write_text(term.upper())
    pattern.write_text(term)
    result = scan(Scanner("name-pattern", "rg", pattern), tree, 5)
    assert (result["status"], result["hits"]) == ("findings", 2)
    assert all(value not in json.dumps(result) for value in (term, str(pattern)))
    pattern.write_text(uuid.uuid4().hex)
    assert scan(Scanner("name-pattern", "rg", pattern), tree, 5)["hits"] == 0
    pattern.write_text("[\n")
    assert scan(Scanner("name-pattern", "rg", pattern), tree, 5)["status"] == "error"


def test_missing_scanner_is_an_error(tmp_path):
    result = scan(Scanner("external-1", str(tmp_path / "absent")), contents(tmp_path), 5)
    assert result["hits"] is None and result["status"] == "error"


def test_pattern_inside_repo_is_refused(tmp_path):
    repo = value_repo(tmp_path / "r")
    code, report = cli(repo, "--name-pattern", repo / "value.py")
    assert code == 1 and "external" in report["reason"]


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks is an optional scanner")
def test_gitleaks_real_clean_control(tmp_path):
    result = scan(Scanner("gitleaks", "gitleaks"), contents(tmp_path), 10)
    assert result["status"] == "clean" and result["hits"] == 0
