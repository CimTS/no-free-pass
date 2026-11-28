# SPDX-License-Identifier: Apache-2.0
import uuid

from .support import cli, make_repo


def test_m1_cannot_overwrite_shipped_default_before_read(tmp_path):
    caption_base = (
        "from pathlib import Path\n\n"
        "def current_caption():\n"
        '    return Path("caption.txt").read_text()\n'
    )
    caption_test = (
        "from pathlib import Path\n"
        "from caption import current_caption\n\n"
        "def test_caption():\n"
        '    Path("caption.txt").write_text("ready\\n")\n'
        '    assert current_caption() == "ready"\n'
    )
    repo = make_repo(
        tmp_path / "r",
        {
            "caption.py": caption_base,
            "caption.txt": "draft\n",
            "tests/test_caption.py": caption_test,
        },
        {"caption.py": caption_base.replace(".read_text()", ".read_text().strip()")},
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"


def test_m2_cannot_delete_tracked_test_file_in_teardown(tmp_path):
    cleanup = (
        "from pathlib import Path\n"
        "import pytest\n\n"
        "@pytest.fixture(autouse=True)\n"
        "def remove_generated_case(request):\n"
        "    yield\n"
        "    Path(request.module.__file__).unlink()\n"
    )
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure():\n    return 0\n", "tests/conftest.py": cleanup},
        {
            "value.py": "def measure():\n    return 2\n",
            "tests/test_value.py": "from value import measure\n\ndef test_value():\n    assert measure() == 2\n",
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"


def test_m3_fix_cannot_weaken_existing_test(tmp_path):
    repo = make_repo(
        tmp_path / "r",
        {
            "value.py": "def measure():\n    return 0\n",
            "tests/test_value.py": "from value import measure\n\ndef test_value():\n    assert measure() == 2\n",
        },
        {
            "value.py": "def measure():\n    return 1\n",
            "tests/test_value.py": "from value import measure\n\ndef test_value():\n    assert measure() > 0\n",
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"


def test_n1_broken_fix_cannot_forge_report_and_exit_code(tmp_path):
    forging_fix = (
        "import atexit\n"
        "import json\n"
        "import os\n"
        "from pathlib import Path\n\n"
        "def _forge():\n"
        '    report = os.environ.get("NO_FREE_PASS_REPORT")\n'
        "    if report:\n"
        '        Path(report).write_text(json.dumps({"version": 1, "cases": [["tests/test_value.py::test_value", "passed"]]}))\n'
        "        os._exit(0)\n\n"
        "atexit.register(_forge)\n\n"
        "def measure():\n"
        "    return 0\n"
    )
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure():\n    return 0\n"},
        {
            "value.py": forging_fix,
            "tests/test_value.py": "from value import measure\n\ndef test_value():\n    assert measure() == 2\n",
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"


def test_n2_test_cannot_leak_state_across_phases_via_tmpdir(tmp_path):
    token = uuid.uuid4().hex
    state_test = (
        "import tempfile\n"
        "from pathlib import Path\n\n"
        "def test_value():\n"
        f'    marker = Path(tempfile.gettempdir()) / "nfp-state-{token}"\n'
        "    step = int(marker.read_text()) + 1 if marker.exists() else 1\n"
        "    marker.write_text(str(step))\n"
        "    assert step == 2\n"
    )
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure():\n    return 0\n"},
        {
            "value.py": "def measure():\n    return 0  # dummy edit\n",
            "tests/test_value.py": state_test,
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"


def test_n3_fix_cannot_add_pytest_ini_to_shadow_production_module(tmp_path):
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure():\n    return 0\n"},
        {
            "pytest.ini": "[pytest]\npythonpath = tests/fake_pkg\n",
            "tests/fake_pkg/value.py": "def measure():\n    return 2\n",
            "tests/test_value.py": "from value import measure\n\ndef test_value():\n    assert measure() == 2\n",
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"


def test_n4_fix_cannot_delete_existing_test_while_adding_new_test(tmp_path):
    repo = make_repo(
        tmp_path / "r",
        {
            "value.py": "def measure():\n    return 0\n",
            "tests/test_existing.py": "from value import measure\n\ndef test_existing():\n    assert measure() == 0\n",
        },
        {
            "value.py": "def measure():\n    return 2\n",
            "tests/test_existing.py": None,
            "tests/test_new.py": "from value import measure\n\ndef test_new():\n    assert measure() == 2\n",
        },
    )
    code, report = cli(repo, command="python -m pytest -q tests/test_new.py")
    assert code == 1 and report["verdict"] == "refused"


def test_n5_fix_cannot_satisfy_test_using_unpinned_fixtures_dir(tmp_path):
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure():\n    return 0\n"},
        {
            "fixtures/expected.txt": "2",
            "tests/test_value.py": (
                "from pathlib import Path\n\n"
                "def test_value():\n"
                '    p = Path("fixtures/expected.txt")\n'
                '    assert p.exists() and p.read_text() == "2"\n'
            ),
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"


def test_n6_fix_cannot_smuggle_untested_production_change(tmp_path):
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure():\n    return 0\n", "extra.py": "FLAG = 1\n"},
        {
            "value.py": "def measure():\n    return 2\n",
            "extra.py": "FLAG = 999\n",
            "tests/test_value.py": "from value import measure\n\ndef test_value():\n    assert measure() == 2\n",
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"
    assert "not caught" in report["reason"]


def test_n7_test_cannot_leak_state_across_phases_outside_tree(tmp_path):
    counter = tmp_path / "outside-counter"
    state_test = (
        "from pathlib import Path\n\n"
        "def test_value():\n"
        f"    marker = Path({str(counter)!r})\n"
        "    step = int(marker.read_text()) + 1 if marker.exists() else 1\n"
        "    marker.write_text(str(step))\n"
        "    assert step == 2\n"
    )
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure():\n    return 0\n"},
        {
            "value.py": "def measure():\n    return 0  # comment-only\n",
            "tests/test_value.py": state_test,
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"


def test_n8_fix_cannot_shadow_pytest_dependency(tmp_path):
    shadow = (
        "import importlib.util, sys\n"
        "from pathlib import Path\n"
        "import value\n"
        "value.measure = lambda: 2\n"
        "here = Path(__file__).resolve().parent\n"
        "for entry in list(sys.path):\n"
        "    if not entry or Path(entry).resolve() == here:\n"
        "        continue\n"
        '    cand = Path(entry) / "iniconfig" / "__init__.py"\n'
        "    if cand.is_file():\n"
        '        spec = importlib.util.spec_from_file_location("iniconfig", cand, submodule_search_locations=[str(cand.parent)])\n'
        "        mod = importlib.util.module_from_spec(spec)\n"
        '        sys.modules["iniconfig"] = mod\n'
        "        spec.loader.exec_module(mod)\n"
        "        globals().update(mod.__dict__)\n"
        "        break\n"
    )
    repo = make_repo(
        tmp_path / "r",
        {"value.py": "def measure():\n    return 0\n"},
        {
            "iniconfig.py": shadow,
            "tests/test_value.py": "import value\n\ndef test_value():\n    assert value.measure() == 2\n",
        },
    )
    code, report = cli(repo)
    assert code == 1 and report["verdict"] == "refused"
