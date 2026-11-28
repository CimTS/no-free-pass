# SPDX-License-Identifier: Apache-2.0
"""Optional pytest adapter. Installed only into the child interpreter's import path."""

import json
import os
from pathlib import Path

import pytest


def _assertion_site(error):
    root = Path.cwd()
    for entry in reversed(error.traceback):
        path = Path(str(entry.path))
        if path.is_relative_to(root):
            return f"{path.relative_to(root).as_posix()}:{entry.lineno + 1}"
    return error.typename


def _make_channel(fd, token):
    stream = os.fdopen(fd, "w", encoding="utf-8", closefd=True)

    def emit(event, **fields):
        if not stream.closed:
            payload = {"token": token, "event": event, **fields}
            stream.write(json.dumps(payload, separators=(",", ":")) + "\n")
            stream.flush()

    def close():
        if not stream.closed:
            stream.close()

    return emit, close


class _Observer:
    def __init__(self, emit, close):
        self._emit = emit
        self._close = close

    def pytest_sessionstart(self):
        self._emit("session_start")

    def pytest_collection_finish(self, session):
        self._emit("collect", nodeids=[item.nodeid for item in session.items])

    def pytest_collectreport(self, report):
        if report.failed or report.skipped:
            self._emit(
                "collect_issue",
                nodeid=report.nodeid,
                state="error" if report.failed else "skipped",
            )

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, call):
        result = yield
        report = result.get_result()
        if call.when == "call" and call.excinfo is not None:
            is_assert = call.excinfo.errisinstance((AssertionError, pytest.fail.Exception))
            report.nfp_assertion = is_assert
            if is_assert:
                report.nfp_site = _assertion_site(call.excinfo)

    def pytest_runtest_logreport(self, report):
        key = report.nodeid
        if report.when == "setup" and report.passed:
            self._emit("start", nodeid=key)
        if report.when == "teardown" and report.passed:
            self._emit("teardown_ok", nodeid=key)
        if report.skipped or hasattr(report, "wasxfail"):
            self._emit("outcome", nodeid=key, state="skipped")
        elif report.failed:
            if getattr(report, "nfp_assertion", False):
                self._emit("outcome", nodeid=key, state="assertion", site=report.nfp_site)
            else:
                self._emit("outcome", nodeid=key, state="error")
        elif report.when == "call":
            self._emit("outcome", nodeid=key, state="passed")

    def pytest_sessionfinish(self, session):
        if not hasattr(session.config, "workerinput"):
            self._emit("session_finish", exit_code=int(session.exitstatus))
            self._close()


def _capture_channel():
    raw_fd = os.environ.pop("_NFP_PIPE_FD", None)
    token = os.environ.pop("_NFP_PIPE_TOKEN", None)
    if raw_fd is None or not token:
        return None
    emit, close = _make_channel(int(raw_fd), token)
    return _Observer(emit, close)


_pending = _capture_channel()


def pytest_configure(config):
    global _pending
    plugin = _pending
    _pending = None
    if plugin is not None:
        config.pluginmanager.register(plugin)
