# SPDX-License-Identifier: Apache-2.0
"""The write sandbox must refuse the candidate, never silently degrade."""

import ctypes
import errno
import json
import os
import platform
import subprocess
import sys
from types import SimpleNamespace

import pytest

from no_free_pass import runner, sandbox
from no_free_pass.gate import Request, check

from .support import ROOT, TEST_COMMAND, make_repo, value_repo

_CREATE_RULESET, _ADD_RULE, _RESTRICT_SELF = 444, 445, 446


def _fail(code):
    ctypes.set_errno(code)
    return -1


def _fake_libc(monkeypatch, hooks):
    """Replace libc inside the sandbox module only; unhooked calls reach the real kernel."""
    real = ctypes.CDLL("libc.so.6", use_errno=True)

    class Libc:
        def syscall(self, number, *args):
            hook = hooks.get(number)
            result = hook(*args) if hook else None
            return real.syscall(number, *args) if result is None else result

        def prctl(self, *args):
            return real.prctl(*args)

    class Ctypes:
        CDLL = staticmethod(lambda *args, **kwargs: Libc())

        def __getattr__(self, name):
            return getattr(ctypes, name)

    monkeypatch.setattr(sandbox, "ctypes", Ctypes())


def _check_in_process(monkeypatch, tmp_path):
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    repo = value_repo(tmp_path / "r")
    return check(Request(repo=repo, base="base", fix="fix", command=TEST_COMMAND, timeout=40))


def _assert_refused_before_running(receipt, prefix):
    assert receipt["verdict"] == "refused"
    assert receipt["reason"].startswith(prefix), receipt["reason"]
    assert receipt["runs"] == []


@pytest.mark.parametrize(
    "hook",
    [
        lambda attr, size, flags: 0 if flags == 1 else None,
        lambda attr, size, flags: _fail(errno.ENOSYS) if flags == 1 else None,
        lambda attr, size, flags: _fail(errno.EOPNOTSUPP) if flags == 1 else None,
        lambda attr, size, flags: _fail(errno.EPERM) if flags == 1 else None,
    ],
    ids=["abi-zero", "enosys", "eopnotsupp", "version-probe-fails"],
)
def test_o1_landlock_unavailable_is_refused(monkeypatch, tmp_path, hook):
    _fake_libc(monkeypatch, {_CREATE_RULESET: hook})
    receipt = _check_in_process(monkeypatch, tmp_path)
    _assert_refused_before_running(receipt, "write sandbox unavailable")


@pytest.mark.parametrize(
    "hooks",
    [
        {_CREATE_RULESET: lambda attr, size, flags: _fail(errno.EINVAL) if flags == 0 else None},
        {_ADD_RULE: lambda *args: _fail(errno.EPERM)},
        {_RESTRICT_SELF: lambda *args: _fail(errno.EPERM)},
    ],
    ids=["create-ruleset", "add-rule", "restrict-self"],
)
def test_o2_landlock_apply_failure_is_refused(monkeypatch, tmp_path, hooks):
    _fake_libc(monkeypatch, hooks)
    receipt = _check_in_process(monkeypatch, tmp_path)
    _assert_refused_before_running(receipt, "write sandbox could not be applied")


def test_o3_non_linux_host_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(sandbox, "sys", SimpleNamespace(platform="darwin"))
    receipt = _check_in_process(monkeypatch, tmp_path)
    _assert_refused_before_running(receipt, "write sandbox unavailable")


def test_o4_pytest_entry_point_without_bootstrap_is_refused(monkeypatch, tmp_path):
    binary = tmp_path / "bin" / "pytest"
    binary.parent.mkdir()
    binary.write_bytes(b"\x7fELF\x02\x01\x01 not a script")
    binary.chmod(0o755)
    monkeypatch.setenv("PATH", f"{binary.parent}{os.pathsep}{os.environ['PATH']}")
    with pytest.raises(ValueError, match="pytest bootstrap unavailable"):
        runner.bootstrap_pytest(["pytest", "-q"], 0, tmp_path / "_proof_boot.py")


_SECCOMP = r"""
import ctypes, os, struct, sys
ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}[sys.argv[1]]
ops = [
    (0x20, 0, 0, 4),
    (0x15, 0, 4, ARCH),
    (0x20, 0, 0, 0),
    (0x35, 0, 2, 444),
    (0x25, 1, 0, 446),
    (0x06, 0, 0, 0x00050000 | 38),
    (0x06, 0, 0, 0x7FFF0000),
]
prog = b"".join(struct.pack("=HBBI", *op) for op in ops)
buf = ctypes.create_string_buffer(prog)

class Fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

fprog = Fprog(len(ops), ctypes.addressof(buf))
libc = ctypes.CDLL("libc.so.6", use_errno=True)
assert libc.prctl(38, 1, 0, 0, 0) == 0
assert libc.prctl(22, 2, ctypes.byref(fprog)) == 0
os.execv(sys.executable, [sys.executable, *sys.argv[2:]])
"""


@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine() not in {"x86_64", "aarch64"},
    reason="seccomp simulation needs Linux on x86_64 or aarch64",
)
def test_o5_kernel_without_landlock_refuses_cross_phase_counter(tmp_path):
    counter = tmp_path / "outside-counter"
    state_test = (
        "import os\n\n"
        "def test_value():\n"
        f"    marker = {str(counter)!r}\n"
        "    step = int(open(marker).read()) + 1 if os.path.exists(marker) else 1\n"
        "    open(marker, 'w').write(str(step))\n"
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
    env = {**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            _SECCOMP,
            platform.machine(),
            str(ROOT / "no-free-pass"),
            "check",
            "--repo",
            str(repo),
            "--base",
            "base",
            "--fix",
            "fix",
            "--test",
            TEST_COMMAND,
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=40,
    )
    receipt = json.loads(result.stdout)
    assert result.returncode == 1
    _assert_refused_before_running(receipt, "write sandbox unavailable")
    assert not counter.exists()


def _probe_abi(n):
    return lambda attr, size, flags: n if flags == 1 else None


@pytest.mark.parametrize("abi", [1, 2, 3], ids=["abi-1", "abi-2", "abi-3"])
def test_o6_landlock_abi_below_minimum_is_refused(monkeypatch, tmp_path, abi):
    _fake_libc(monkeypatch, {_CREATE_RULESET: _probe_abi(abi)})
    receipt = _check_in_process(monkeypatch, tmp_path)
    _assert_refused_before_running(receipt, "write sandbox unavailable")
    assert receipt["reason"] == (
        f"write sandbox unavailable: Landlock ABI {abi} is below 4; ABI 4 or later is required"
    )


def test_o7_landlock_abi_at_minimum_is_accepted(monkeypatch, tmp_path):
    _fake_libc(monkeypatch, {_CREATE_RULESET: _probe_abi(4)})
    receipt = _check_in_process(monkeypatch, tmp_path)
    assert receipt["verdict"] == "accepted"
    assert receipt["reason"] == "regression reproduced"
    assert [row["outcome"] for row in receipt["runs"]] == ["red", "green", "red"]
