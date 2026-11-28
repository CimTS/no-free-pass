# SPDX-License-Identifier: Apache-2.0
"""Execute one trusted command with a fresh result channel."""

import os
import re
import secrets
import shlex
import shutil
import signal
import site
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

from .evidence import read_cases, read_stream
from .sandbox import write_guard
from .verdict import GuardFailure, Refusal, Sample


def arguments(command):
    argv = shlex.split(command)
    if not argv:
        raise Refusal("empty test command")
    return argv


def _python_pytest_index(argv):
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "-m":
            return i + 1 if argv[i + 1 : i + 2] == ["pytest"] else None
        if arg in {"-W", "-X"}:
            i += 2
        elif arg in {"-c", "--"} or not arg.startswith("-"):
            return None
        else:
            i += 1
    return None


def pytest_index(argv):
    program = Path(argv[0]).name
    if program in {"pytest", "py.test"}:
        return 0
    if re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", program) is None:
        return None
    return _python_pytest_index(argv)


def is_pytest(argv):
    return pytest_index(argv) is not None


def inject_observer(argv, start):
    tail = argv[start + 1 :]
    if "--" in tail:
        cut = start + 1 + tail.index("--")
        return [*argv[:cut], "-p", "_proof_observer", *argv[cut:]]
    return [*argv, "-p", "_proof_observer"]


def _script_interpreter(program):
    resolved = shutil.which(program)
    if not resolved:
        return None
    try:
        first = Path(resolved).read_bytes().splitlines()[0].decode("utf-8")
    except (OSError, IndexError, UnicodeDecodeError):
        return None
    return shlex.split(first[2:]) if first.startswith("#!") else None


def bootstrap_pytest(argv, start, boot_path):
    tail = argv[start + 1 :]
    if start > 0:
        return [*argv[: start - 1], str(boot_path), *tail]
    interp = _script_interpreter(argv[0])
    if not interp:
        raise GuardFailure("pytest bootstrap unavailable: entry point is not a readable script")
    return [*interp, str(boot_path), *tail]


def isolated_env(env_root):
    dirs = {}
    for name in ("home", "tmp", "cache", "config", "data", "state"):
        path = env_root / name
        path.mkdir()
        dirs[name] = str(path)
    env = dict(os.environ)
    env.pop("NO_FREE_PASS_REPORT", None)
    if "PYTHONUSERBASE" not in env and (user_base := site.getuserbase()):
        env["PYTHONUSERBASE"] = user_base
    env.update(
        PYTHONDONTWRITEBYTECODE="1",
        HOME=dirs["home"],
        TMPDIR=dirs["tmp"],
        TMP=dirs["tmp"],
        TEMP=dirs["tmp"],
        XDG_CACHE_HOME=dirs["cache"],
        XDG_CONFIG_HOME=dirs["config"],
        XDG_DATA_HOME=dirs["data"],
        XDG_STATE_HOME=dirs["state"],
    )
    return env


def _terminate(proc):
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif proc.poll() is None:
        proc.kill()


def _spawn(argv, rw_paths, **options):
    guard = write_guard(rw_paths)
    try:
        return subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=guard,
            start_new_session=os.name == "posix",
            **options,
        )
    except subprocess.SubprocessError as exc:
        raise GuardFailure(
            "write sandbox could not be applied: the restriction failed in the test process"
        ) from exc


def invoke(argv, cwd, env, timeout, rw_paths=()):
    with _spawn(argv, rw_paths, cwd=cwd, env=env) as proc:
        try:
            return proc.wait(timeout=timeout)
        finally:
            _terminate(proc)


def _drain_pipe(r_fd, chunks):
    with os.fdopen(r_fd, "rb", closefd=True) as stream:
        while chunk := stream.read(65536):
            chunks.extend(chunk)


def invoke_pipe(argv, cwd, env, timeout, r_fd, w_fd, rw_paths=()):
    chunks = bytearray()
    reader = threading.Thread(target=_drain_pipe, args=(r_fd, chunks), daemon=True)
    started = False
    try:
        with _spawn(argv, rw_paths, cwd=cwd, env=env, pass_fds=(w_fd,)) as proc:
            os.close(w_fd)
            w_fd = -1
            reader.start()
            started = True
            try:
                code = proc.wait(timeout=timeout)
            finally:
                _terminate(proc)
    finally:
        if w_fd >= 0:
            os.close(w_fd)
        if started:
            reader.join(timeout=5)
        else:
            os.close(r_fd)
    return code, bytes(chunks)


def _execute_pytest(argv, start, cwd, env, private, env_root, timeout):
    # Only the adapter and bootstrap are exposed. No dependency on an installed copy of this package.
    (private / "_proof_observer.py").write_bytes(
        Path(__file__).with_name("pytest_reporter.py").read_bytes()
    )
    boot = private / "_proof_boot.py"
    boot.write_bytes(Path(__file__).with_name("pytest_boot.py").read_bytes())
    argv = bootstrap_pytest(inject_observer(argv, start), start, boot)
    token = secrets.token_hex(32)
    r_fd, w_fd = os.pipe()
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(private), env.get("PYTHONPATH")]))
    env["PYTHONSAFEPATH"] = "1"
    env["_NFP_PIPE_FD"] = str(w_fd)
    env["_NFP_PIPE_TOKEN"] = token
    try:
        code, raw = invoke_pipe(argv, cwd, env, timeout, r_fd, w_fd, rw_paths=(env_root,))
    except subprocess.TimeoutExpired:
        return Sample(None, problem="timeout")
    except OSError:
        return Sample(None, problem="command could not start")
    try:
        cases, signals = read_stream(raw, token, code)
        return Sample(code, cases, signals=signals)
    except (OSError, TypeError, KeyError, ValueError):
        return Sample(code, problem="missing or invalid test evidence")


def _execute_report(argv, cwd, env, private, env_root, timeout):
    report = private / "result"
    env["NO_FREE_PASS_REPORT"] = str(report)
    argv = [arg.replace("{report}", str(report)) for arg in argv]
    try:
        code = invoke(argv, cwd, env, timeout, rw_paths=(env_root, private))
    except subprocess.TimeoutExpired:
        return Sample(None, problem="timeout")
    except OSError:
        return Sample(None, problem="command could not start")
    try:
        cases, signals = read_cases(report)
        return Sample(code, cases, signals=signals)
    except (OSError, TypeError, KeyError, ValueError, ET.ParseError):
        return Sample(code, problem="missing or invalid test evidence")


def execute(command, cwd, timeout):
    argv = arguments(command)
    start = pytest_index(argv)
    with (
        tempfile.TemporaryDirectory(prefix="proof-result-") as directory,
        tempfile.TemporaryDirectory(prefix="proof-env-") as env_dir,
    ):
        env_root = Path(env_dir)
        env = isolated_env(env_root)
        if start is not None:
            return _execute_pytest(argv, start, cwd, env, Path(directory), env_root, timeout)
        return _execute_report(argv, cwd, env, Path(directory), env_root, timeout)
