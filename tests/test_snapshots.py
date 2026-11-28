# SPDX-License-Identifier: Apache-2.0
import os

import pytest

from no_free_pass.revisions import safe_name

from .support import cli, git, make_repo, value_repo


def test_unresolved_ref_has_a_refusal_receipt(tmp_path):
    repo = value_repo(tmp_path / "r")
    git(repo, "tag", "-d", "fix")
    code, report = cli(repo)
    assert code == 1 and "sha" in report["refs"]["base"]
    assert "sha" not in report["refs"]["fix"] and not report["runs"]


@pytest.mark.parametrize("name", ["../other", "/outside", ".git/index", "a/./b", "a//b", "c:/file"])
def test_paths_are_relative_and_normal(name):
    with pytest.raises(ValueError):
        safe_name(name)


def test_mutating_only_tests_cannot_prove_a_fix(tmp_path):
    repo = make_repo(
        tmp_path / "r", {"value.py": "n=0"}, {"tests/test_probe.py": "def test_probe(): pass"}
    )
    code, report = cli(repo)
    assert code == 1 and report["mutants"]["planned"] == 0
    assert report["reason"] == "no changed production path to restore"


def test_snapshot_uses_git_blobs_even_when_archive_would_omit_one(tmp_path):
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "n=0", ".gitattributes": "value.py export-ignore"},
        {"value.py": "n=2", "tests/test_n.py": "from value import n\ndef test_n(): assert n == 2"},
    )
    assert cli(repo)[0] == 0


@pytest.mark.skipif(os.name != "posix", reason="requires symbolic links")
def test_external_link_refuses_without_reading_target(tmp_path):
    repo = value_repo(tmp_path / "r")
    link = repo / "external"
    link.symlink_to("../never-open-this")
    git(repo, "add", "external")
    git(repo, "commit", "-qm", "link")
    git(repo, "tag", "-f", "fix")
    code, report = cli(repo)
    assert code == 1
    assert report["runs"][-1]["problem"] == "could not prepare test snapshot"


def test_unwritable_receipt_destination_returns_nonzero(tmp_path):
    code, report = cli(value_repo(tmp_path / "r"), "--receipt", tmp_path / "missing" / "receipt")
    assert code == 2 and report["verdict"] == "refused"
