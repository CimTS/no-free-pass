# SPDX-License-Identifier: Apache-2.0
"""Read per-case outcomes. Command output is never used as proof."""

import hashlib
import json
import stat
import xml.etree.ElementTree as ET

from .verdict import Refusal

STATES = {"passed", "assertion", "error", "skipped", "unrun"}


def unique_cases(rows):
    cases, signals = {}, {}
    for row in rows:
        if not isinstance(row, (list, tuple)) or len(row) not in (2, 3):
            raise Refusal("invalid case record")
        key, state = row[:2]
        if not isinstance(key, str) or not key or key in cases or state not in STATES:
            raise Refusal("invalid or duplicate case outcome")
        cases[key] = state
        if len(row) == 3:
            if state != "assertion" or not isinstance(row[2], str) or not row[2]:
                raise Refusal("invalid assertion signal")
            signals[key] = hashlib.sha256(row[2].encode()).hexdigest()
    return cases, signals


def xml_case(node):
    label = node.get("name")
    if not label:
        raise Refusal("unnamed test case")
    key = "::".join(filter(None, [node.get("classname"), label]))
    permitted = {"error", "skipped", "failure", "properties", "system-out", "system-err"}
    if any(child.tag not in permitted for child in node):
        raise Refusal("unknown case outcome")
    outcomes = [c.tag for c in node if c.tag in {"error", "skipped", "failure"}]
    if len(outcomes) > 1 or node.get("status", "").lower() in {"disabled", "notrun", "skipped"}:
        return key, "unrun"
    result = {"error": "error", "skipped": "skipped", "failure": "assertion"}
    failure = node.find("failure")
    if failure is not None and (detail := failure.get("message") or failure.text):
        return key, "assertion", detail
    return key, result[outcomes[0]] if outcomes else "passed"


def xml_cases(raw):
    root = ET.fromstring(raw)
    if root.tag not in {"testsuites", "testsuite"}:
        raise Refusal("unexpected test report format")
    for suite in root.iter():
        if suite.tag in {"testsuites", "testsuite"}:
            check_totals(suite)
    return unique_cases(xml_case(node) for node in root.iter("testcase"))


def check_totals(suite):
    cases = list(suite.iter("testcase"))
    counts = {"tests": len(cases), "errors": 0, "failures": 0, "skipped": 0}
    for key, name in (("errors", "error"), ("failures", "failure"), ("skipped", "skipped")):
        counts[key] = sum(node.find(name) is not None for node in cases)
    for key, actual in counts.items():
        if key in suite.attrib and int(suite.attrib[key]) != actual:
            raise Refusal("inconsistent test report totals")
    if int(suite.get("disabled", "0")) or any(
        suite.find(k) is not None for k in ("error", "failure", "skipped")
    ):
        raise Refusal("suite-level error or skipped check")


def read_cases(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise Refusal("runner did not write a regular report")
    raw = path.read_bytes()
    if raw.lstrip().startswith(b"<"):
        return xml_cases(raw)
    value = json.loads(raw)
    if (
        not isinstance(value, dict)
        or type(value.get("version")) is not int
        or value["version"] != 1
    ):
        raise Refusal("unexpected test report version")
    if not isinstance(value.get("cases"), list):
        raise Refusal("unexpected test report format")
    return unique_cases(value["cases"])


def _require_nodeid(msg):
    key = msg.get("nodeid")
    if not isinstance(key, str) or not key:
        raise Refusal("invalid case nodeid")
    return key


def _apply_outcome(cases, signals, msg):
    key, state = _require_nodeid(msg), msg.get("state")
    if cases.get(key) in {"error", "skipped"}:
        return
    if state in {"skipped", "error"}:
        cases[key] = state
    elif state == "assertion":
        site = msg.get("site")
        if not isinstance(site, str) or not site:
            raise Refusal("invalid assertion signal")
        cases[key] = "assertion"
        signals[key] = site
    elif state == "passed":
        cases.setdefault(key, "passed")
        if cases[key] == "unrun":
            cases[key] = "passed"
    else:
        raise Refusal("invalid case outcome")


def _apply_collect(acc, msg):
    nodeids = msg.get("nodeids")
    if not isinstance(nodeids, list):
        raise Refusal("invalid collection list")
    for key in nodeids:
        acc["cases"].setdefault(_require_nodeid({"nodeid": key}), "unrun")


def _apply_collect_issue(acc, msg):
    state = msg.get("state")
    if state not in {"error", "skipped"}:
        raise Refusal("invalid collection issue")
    acc["cases"][_require_nodeid(msg)] = state


def _apply_finish(acc, msg, exit_code):
    if type(msg.get("exit_code")) is not int or msg["exit_code"] != exit_code:
        raise Refusal("session exit code mismatch")
    acc["finished_session"] = True


def _apply_event(acc, msg, exit_code):
    event = msg.get("event")
    if event == "session_start":
        for key in ("cases", "signals", "started", "finished"):
            acc[key].clear()
    elif event == "collect_issue":
        _apply_collect_issue(acc, msg)
    elif event == "collect":
        _apply_collect(acc, msg)
    elif event == "start":
        acc["started"].add(_require_nodeid(msg))
    elif event == "teardown_ok":
        acc["finished"].add(_require_nodeid(msg))
    elif event == "outcome":
        _apply_outcome(acc["cases"], acc["signals"], msg)
    elif event == "session_finish":
        _apply_finish(acc, msg, exit_code)
    else:
        raise Refusal("unknown test event")


def read_stream(raw, token, exit_code):
    lines = raw.decode("utf-8").splitlines()
    if not lines:
        raise Refusal("missing test evidence")
    acc = {
        "cases": {},
        "signals": {},
        "started": set(),
        "finished": set(),
        "finished_session": False,
    }
    for line in lines:
        if acc["finished_session"]:
            raise Refusal("unexpected trailing test event")
        msg = json.loads(line)
        if not isinstance(msg, dict) or msg.get("token") != token:
            raise Refusal("unauthenticated test event")
        _apply_event(acc, msg, exit_code)
    if not acc["finished_session"]:
        raise Refusal("incomplete test session")
    complete = acc["started"] & acc["finished"]
    rows = []
    for key, state in acc["cases"].items():
        if key not in complete and state in {"passed", "assertion"}:
            state = "unrun"
        rows.append([key, state, acc["signals"][key]] if state == "assertion" else [key, state])
    return unique_cases(rows)
