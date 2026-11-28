# no-free-pass

An admission gate for a claimed bug fix. A test that is already green before and after a change gives the fix a free pass. This tool runs a focused regression command on the base, on the fix, and on fresh copies of the fix with selected production files restored to their base contents (red, green, then revert). It accepts the change only when that sequence proves the test catches the defect. Otherwise it refuses.

The source checkout can be dirty. Only the two named commits supply files.

A check requires Linux with Landlock ABI 4 or later. On any other host, or when the write sandbox cannot be applied, the check is refused rather than run unguarded.

## Install

Python 3.11 or later and Git are required. The tool itself has no Python package dependencies. Install the target project's own test dependencies so its regression command can run.

Clone this repository and run the `no-free-pass` executable from the checkout, or install the package into a virtual environment:

```sh
python -m pip install .
no-free-pass check --repo /path/to/project --base HEAD^ --fix HEAD \
  --test 'python -m pytest -q tests/test_bounds.py::test_empty_range'
```

It also works as `python -m no_free_pass` from the package root.

## Usage

```sh
./no-free-pass check --repo ../project --base HEAD^ --fix HEAD \
  --test 'python -m pytest -q tests/test_bounds.py::test_empty_range' \
  --receipt proof.json
```

Substitute the project's path, refs and regression test. For a runnable example using only temporary repositories, run `python -m pytest -q tests/test_self_proof.py` from this checkout. The example restores a defect in the verdict logic and requires the tool's own test to catch it.

Exit 0 means accepted. Exit 1 means refused, including inconclusive checks. Exit 2 indicates a usage or receipt-writing error. A check prints one JSON object to standard output. `--receipt FILE` also saves it atomically.

## What counts as proof

1. The base must exit 1. Every selected case must fail an assertion. A case already green gets a free pass even if another case genuinely fails.
2. The fix must exit 0, with the same nonempty set of cases all completed and passing. A nonzero run containing only known failures still fails this check.
3. At least one mutant must reproduce a base failure. Every selected case must be caught by at least one mutant. Pytest identifies an assertion by its case and source location. An incomplete mutant check refuses the run.

The two roles are test input and production input. All phases use the candidate's test files, including tests newly added by the fix. Recognized test paths include files under `tests/`, `test/`, `__tests__/` and `spec/`, common test filename conventions, and `conftest.py`. Tracked files named directly in the command and directly invoked Python modules are also held fixed. Supply `--test-file PATH` for each nonstandard fixture, configuration file or helper that determines the test. Keep the selected test narrow. A full regression suite usually contains cases already green on the base.

By default, each changed production path gets its own mutant. A file introduced by the fix disappears on its mutant. A deleted file returns and executable modes are restored. For a change that needs several paths to be rolled back together, pass one `--restore PATH` per member of that group. This selects one combined mutant. A test-only difference provides no production path to restore.

An optional `--known-failures FILE` lists exact runner case IDs, one per line. A known-only red cannot establish a regression. Skips, expected failures, unexpected passes, setup or teardown errors, timeouts, changed case sets and missing evidence all refuse admission. The default time limit is 120 seconds per test invocation.

## Using another test runner

Direct `pytest` and `python -m pytest` commands get a small reporting plugin. Other commands can write JUnit XML to `{report}` in an argument, or to the file named by `NO_FREE_PASS_REPORT`. The path is fresh for each invocation. For example, a runner exposing a JUnit option can use `--test 'run-tests --junit={report}'`. Commands are split into arguments. For a pipeline, explicitly invoke a shell and propagate the test runner's exit status.

A runner adapter can also write JSON. A completed assertion failure looks like this.

```json
{"version":1,"cases":[["bounds::empty","assertion","empty-range check"]]}
```

Report every selected case using `passed`, `assertion`, `skipped`, `error` or `unrun`. For an assertion, the optional third field is a stable failure signal that must match on replay. Give each case a single behavioral assertion or supply a signal to distinguish its failure sites. Return 1 for a completed assertion failure, 0 for a fully passing run, and a distinct code for a runner error. JUnit uses `classname::name` as the case ID and treats a failure's message as its signal when supplied. An opaque command that only returns an exit code cannot distinguish a skipped check from an executed assertion. It needs a reporting adapter.

## Threat model

The candidate is untrusted. Its tests, production code and configuration all run during a check. The gate's job is to refuse a change that only looks like a proven fix: a test that was already green, a fix that forges evidence, a test that carries state from one phase to the next, or a change that weakens or replaces the test instead of fixing the code.

Each test process is confined by a Linux Landlock write guard. Writes are allowed only in phase-private directories. The guard requires Landlock ABI 4 or later (so truncate and network rules are included). If Landlock is unavailable, below that ABI, or fails to apply at any step, the check refuses with a `write sandbox` reason and does not run the candidate unguarded. Non-Linux hosts are refused the same way.

### Holes it blocks

- **M1.** A test cannot overwrite a shipped default in the checkout before the code reads it, then claim the fix works.
- **M2.** A test cannot delete a tracked test file during teardown to hide cases.
- **M3.** A fix cannot weaken an existing test so a partial change looks complete.
- **N1.** A broken fix cannot forge a passing report and a zero exit code.
- **N2.** A test cannot leak state across phases through the process temporary directory.
- **N3.** A fix cannot add a pytest configuration that shadows a production module.
- **N4.** A fix cannot delete an existing test and replace it with a weaker renamed test.
- **N5.** A fix cannot satisfy a test by adding an unpinned fixtures directory that is not held fixed.
- **N6.** A fix cannot smuggle an untested production change alongside a real fix.
- **N7.** A test cannot leak state across phases by writing outside the tree.
- **N8.** A fix cannot shadow a pytest or runner dependency with a file in the repository.

## Scanners

Scanning is off by default. Each enabled scanner inspects a separate pristine copy of the candidate before any tests run. The built-in adapters scan filenames and file contents, including hidden files. Symbolic links contribute their target text. Scanner output and pattern text are kept out of receipts.

| Option | Tool contract |
|---|---|
| `--gitleaks` | Runs the installed gitleaks in redacted stdin mode per file, with its built-in rules and inline allow comments disabled. |
| `--pii-guard PROGRAM` | Stages the complete snapshot in a private, history-free Git index and invokes the supplied executable in `commit` mode. A refusal is checked file by file. The count is the number of files refused. Raw diagnostics are discarded. |
| `--name-pattern FILE` | Uses installed ripgrep with an external case-insensitive regex file and counts matches. |
| `--scanner PROGRAM` | Passes a candidate directory to a trusted executable. It must print one integer, exit 0 for zero findings and exit 1 for positive findings. Repeat for additional scanners. |

A finding, missing executable, unreadable rule file or malformed response refuses the check. No rule file is bundled.

## Receipt

| Field | What it records |
|---|---|
| `version`, `verdict`, `reason` | Format version, decision and explanation. |
| `refs`, `command`, `test_files`, `timeout_seconds` | Supplied base and fix refs, their resolved commit IDs, the original command, additional test inputs and the time limit. |
| `runs` | Ordered phases, exit code, outcome, case counts, case-set digest, failure digest when applicable, and elapsed seconds. A mutant also names its restored paths and kill result. A command that could not start or timed out has a null exit code. |
| `mutants` | Number planned, actually tried and caught. |
| `scanners` | Scanner type, status, count and time. Unknown counts are null. An empty array means none ran. |
| `started_utc`, `seconds` | UTC start and total elapsed time including preparation. |

## Limits

Use trusted code, commands and reporters in an appropriate execution environment. Fresh directories separate phases. Linux with Landlock ABI 4 or later is required; there is no unsandboxed fallback. The tool still executes with the caller's permissions inside the allowed write paths. Keep sensitive values out of command arguments and ref names because the receipt records them.

Snapshots include tracked blobs and executable modes. They omit Git history, untracked dependencies and submodule contents. External or parent-traversing symbolic links and submodules cause refusal. Make dependencies available outside the checkout or through a trusted wrapper. On POSIX, the runner cleans up the test process group on completion or timeout. Elsewhere it can terminate only the direct process.

A passing receipt covers the selected cases and reversals. It establishes neither independent authorship nor full suite coverage. Tests can still encode the wrong expectation, and a command that fabricates evidence defeats the trust assumption.

## Running the tests

From the repository root, with pytest installed:

```sh
python -m pytest -q
```

The suite is meant to pass on Python 3.11, 3.12 and 3.14. A number of tests start the tool as a subprocess and exercise the write sandbox, so they should be run on Linux with Landlock ABI 4 or later.

## License

Copyright 2026 CimTS.

Licensed under the Apache License, Version 2.0. See `LICENSE` and `NOTICE`.
