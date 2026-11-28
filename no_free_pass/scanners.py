# SPDX-License-Identifier: Apache-2.0
"""Optional external policies. Receipts never contain a scanner's output."""

import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .revisions import git_env
from .verdict import Refusal


@dataclass
class Scanner:
    kind: str
    program: str
    pattern: Path | None = None


def run_tool(argv, cwd, payload, timeout):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITLEAKS_", "RIPGREP_"))}
    return subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
    )


def result_count(result, hits):
    if type(hits) is not int or hits < 0 or result.returncode != int(hits > 0):
        raise Refusal("scanner returned inconsistent results")
    return hits


def inspect_bytes(spec, executable, payload, cwd, timeout):
    if spec.kind == "name-pattern":
        result = run_tool(
            [
                executable,
                "--no-config",
                "-a",
                "-i",
                "--count-matches",
                "-f",
                str(spec.pattern),
                "--",
                "-",
            ],
            cwd,
            payload,
            timeout,
        )
        if result.returncode == 1 and not result.stdout.strip():
            return 0
        if result.returncode != 0 or not result.stdout.strip().isdigit():
            raise Refusal("name scanner failed")
        hits = int(result.stdout.strip())
        if not hits:
            raise Refusal("name scanner returned inconsistent results")
        return hits
    if spec.kind == "gitleaks":
        result = run_tool(
            [
                executable,
                "stdin",
                "--redact",
                "--no-banner",
                "--ignore-gitleaks-allow",
                "--report-format",
                "json",
                "--report-path",
                "-",
            ],
            cwd,
            payload,
            timeout,
        )
        findings = json.loads(result.stdout)
        if not isinstance(findings, list):
            raise Refusal("scanner returned malformed results")
        return result_count(result, len(findings))
    raise Refusal("unknown scanner")


def pii_count(exe, root, private, timeout):
    directory = Path(private) / "stage.git"
    env = git_env()
    opts = dict(
        cwd=root, env=env, timeout=timeout, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    def stage(*args):
        return subprocess.check_output(["git", *args], **opts)

    def refused():
        code = subprocess.run([exe, "commit"], stdout=subprocess.DEVNULL, **opts).returncode
        if code not in (0, 1):
            raise Refusal("PII guard failed")
        return code

    stage("init", "--bare", "--template=", str(directory))
    env.update(GIT_DIR=str(directory), GIT_WORK_TREE=str(root), GIT_LITERAL_PATHSPECS="1")
    info = directory / "info"
    info.mkdir(exist_ok=True)
    # Inspect all staged bytes even when the project normally filters a file or suppresses its diff.
    (info / "attributes").write_text("* diff -filter -text -ident !working-tree-encoding\n")
    stage("add", "--force", "--all")
    if not refused():
        return 0
    paths = stage("ls-files", "-z").split(b"\0")[:-1]
    hits = 0
    for name in paths:
        stage("read-tree", "--empty")
        stage("add", "--force", "--", os.fsdecode(name))
        hits += refused()
    if not hits:
        raise Refusal("could not attribute a PII refusal")
    return hits


def payloads(root):
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            data = os.fsencode(os.readlink(path))
        elif path.is_file():
            data = path.read_bytes()
        else:
            continue
        yield b"FILE:" + os.fsencode(path.relative_to(root)) + b"\n" + data + b"\n"


def scan_count(spec, root, cwd, timeout):
    exe = shutil.which(spec.program)
    if not exe:
        raise Refusal("scanner is unavailable")
    exe = os.path.abspath(exe)
    if spec.kind.startswith("external-"):
        result = run_tool([exe, str(root)], cwd, b"", timeout)
        return result_count(result, int(result.stdout.strip()))
    if spec.kind == "pii-guard":
        return pii_count(exe, root, cwd, timeout)
    if spec.pattern and (not spec.pattern.is_file() or not spec.pattern.stat().st_size):
        raise Refusal("pattern file unavailable or empty")
    return sum(inspect_bytes(spec, exe, data, cwd, timeout) for data in payloads(root))


def scan(spec, root, timeout):
    start = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="proof-scan-") as cwd:
            hits = scan_count(spec, root, cwd, timeout)
        status = "findings" if hits else "clean"
    except (OSError, ValueError, subprocess.SubprocessError):
        hits, status = None, "error"
    return {
        "scanner": spec.kind,
        "status": status,
        "hits": hits,
        "seconds": round(time.monotonic() - start, 6),
    }
