# SPDX-License-Identifier: Apache-2.0
"""Run all enabled controls against frozen revisions."""

import hashlib
import json
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .revisions import commit, compare, materialize, replace_paths, unprotect, verify_tree
from .runner import arguments, execute
from .scanners import Scanner, scan
from .verdict import GuardFailure, Refusal, Sample, classify, kills


@dataclass
class Request:
    repo: Path
    base: str
    fix: str
    command: str
    test_files: tuple[str, ...] = ()
    restore: tuple[str, ...] = ()
    timeout: int = 120
    known_file: Path | None = None
    scanners: list[Scanner] = field(default_factory=list)


def empty_receipt(request):
    return {
        "version": 1,
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "verdict": "refused",
        "reason": None,
        "refs": {"base": {"ref": request.base}, "fix": {"ref": request.fix}},
        "command": request.command,
        "timeout_seconds": request.timeout,
        "test_files": list(request.test_files),
        "runs": [],
        "scanners": [],
        "mutants": {"planned": 0, "tried": 0, "caught": 0},
    }


def run_phase(request, tree, stage, receipt, paths=()):
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="proof-phase-") as tmp:
        work = Path(tmp) / "tree"
        try:
            manifest = materialize(request.repo, tree, work, readonly=True)
            sample = execute(request.command, work, request.timeout)
            if sample.problem is None and not verify_tree(work, manifest):
                sample = Sample(
                    sample.code,
                    sample.cases,
                    problem="test modified workspace",
                    signals=sample.signals,
                )
        except GuardFailure:
            raise
        except (OSError, ValueError, subprocess.SubprocessError):
            sample = Sample(None, problem="could not prepare test snapshot")
        finally:
            unprotect(work)
    case_set = json.dumps(sorted(sample.cases), ensure_ascii=True).encode()
    row = {
        "phase": stage,
        "exit_code": sample.code,
        "outcome": classify(sample),
        "cases": sample.counts(),
        "case_set_digest": hashlib.sha256(case_set).hexdigest(),
        "problem": sample.problem,
        "seconds": round(time.monotonic() - start, 6),
    }
    if paths:
        row["restore"] = list(paths)
    if sample.failures():
        signals = sorted((key, sample.signals.get(key)) for key in sample.failures())
        row["failure_digest"] = hashlib.sha256(json.dumps(signals).encode()).hexdigest()
    receipt["runs"].append(row)
    return sample


def scan_candidate(request, files, receipt):
    with tempfile.TemporaryDirectory(prefix="proof-candidate-") as directory:
        for spec in request.scanners:
            if spec.pattern and spec.pattern.resolve().is_relative_to(request.repo.resolve()):
                raise Refusal("name pattern must be external to the repository")
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                work = Path(tmp) / "tree"
                materialize(request.repo, files, work)
                receipt["scanners"].append(scan(spec, work, request.timeout))
    if any(record["status"] != "clean" for record in receipt["scanners"]):
        raise Refusal("an enabled scanner found matches or could not complete")


def known_cases(request):
    if not request.known_file:
        return set()
    return set(request.known_file.read_text(encoding="utf-8").splitlines())


def prove(request, receipt, pair, controls, known):
    base = run_phase(request, pair.base, "base", receipt)
    if classify(base) == "green":
        raise Refusal("free pass: test already passes on base")
    if classify(base) != "red" or not base.failures() - known:
        raise Refusal("base has no proven new assertion failure")
    if base.failures() != base.cases.keys():
        raise Refusal("free pass: a selected case already passes on base")
    fix = run_phase(request, pair.fix, "fix", receipt)
    if classify(fix) != "green":
        raise Refusal("fix did not pass all checks with exit zero")
    if base.cases.keys() != fix.cases.keys():
        raise Refusal("base and fix ran different cases")
    prove_mutants(request, receipt, pair, controls, base, known)


def prove_mutants(request, receipt, pair, controls, base, known):
    caught_cases = set()
    for paths in controls:
        mutated = replace_paths(pair.fix, pair.base, paths)
        sample = run_phase(request, mutated, "mutant", receipt, paths)
        receipt["mutants"]["tried"] += 1
        caught = kills(base, sample, known)
        receipt["runs"][-1]["caught"] = caught
        receipt["mutants"]["caught"] += int(caught)
        if caught:
            caught_cases.update(sample.failures())
        if classify(sample) == "unproven" or sample.cases.keys() != base.cases.keys():
            raise Refusal("mutant check incomplete or case set changed")
    if not receipt["mutants"]["caught"]:
        raise Refusal("no mutant reproduced the base assertion failure")
    if receipt["mutants"]["caught"] != len(controls):
        raise Refusal("at least one changed production path was not caught by any test")
    if caught_cases != base.failures():
        raise Refusal("at least one selected case caught no mutant")


def check(request):
    start = time.monotonic()
    receipt = empty_receipt(request)
    try:
        if request.timeout <= 0:
            raise Refusal("timeout must be positive")
        argv = arguments(request.command)
        for record in receipt["refs"].values():
            record["sha"] = commit(request.repo, record["ref"])
        refs = receipt["refs"]
        pair = compare(
            request.repo, refs["base"]["sha"], refs["fix"]["sha"], request.test_files, argv
        )
        controls = pair.mutations(request.restore)
        receipt["mutants"]["planned"] = len(controls)
        if not controls:
            raise Refusal("no changed production path to restore")
        if request.scanners:
            scan_candidate(request, pair.fix, receipt)
        prove(request, receipt, pair, controls, known_cases(request))
        receipt.update(verdict="accepted", reason="regression reproduced")
    except Refusal as exc:
        receipt["reason"] = str(exc)
    except (OSError, ValueError, subprocess.SubprocessError):
        receipt["reason"] = "check setup failed"
    receipt["seconds"] = round(time.monotonic() - start, 6)
    return receipt
