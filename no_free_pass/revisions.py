# SPDX-License-Identifier: Apache-2.0
"""Read committed blobs without checking out, filtering or writing to the source."""

import hashlib
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from .verdict import Refusal

TEST_DIRS = {
    "tests",
    "test",
    "__tests__",
    "spec",
    "fixtures",
    "testdata",
    "test_data",
    "__fixtures__",
}
CONFIG_NAMES = {
    "pytest.ini",
    ".pytest.ini",
    "pyproject.toml",
    "setup.cfg",
    "tox.ini",
    "conftest.py",
}


def git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_OPTIONAL_LOCKS="0",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
    )
    return env


def git(repo, *args):
    result = subprocess.run(
        ["git", "-C", repo, *args],
        env=git_env(),
        capture_output=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode:
        raise Refusal("git could not read the requested revision")
    return result.stdout


def commit(repo, ref):
    return (
        git(repo, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    )


def safe_name(name):
    parts = name.split("/")
    if (
        PureWindowsPath(name).drive
        or "\\" in name
        or any(p.lower() in {"", ".", "..", ".git"} for p in parts)
    ):
        raise Refusal("invalid repository-relative path")
    return name


def entries(repo, sha):
    files = {}
    for record in git(repo, "ls-tree", "-r", "-z", "--full-tree", sha).split(b"\0"):
        if not record:
            continue
        info, raw = record.split(b"\t", 1)
        mode, kind, oid = info.decode("ascii").split()
        if kind != "blob" or mode not in {"100644", "100755", "120000"}:
            raise Refusal("unsupported tree entry (including submodules)")
        files[safe_name(os.fsdecode(raw))] = (mode, oid)
    return files


def test_input(name):
    path = PurePosixPath(name)
    return (
        bool(TEST_DIRS & set(path.parts[:-1]))
        or path.name == "conftest.py"
        or path.name.startswith("test_")
        or ".test." in path.name
        or ".spec." in path.name
        or "_test." in path.name
    )


def runner_config(name):
    return PurePosixPath(name).name in CONFIG_NAMES


def replace_paths(tree, source, paths):
    result = tree.copy()
    for path in paths:
        if path in source:
            result[path] = source[path]
        else:
            result.pop(path, None)
    return result


@dataclass
class RevisionPair:
    base: dict
    fix: dict
    changes: list[str]

    def mutations(self, selected):
        if selected:
            if set(selected) - set(self.changes):
                raise Refusal("mutant must restore a changed production path")
            return [tuple(dict.fromkeys(selected))]
        return [(p,) for p in self.changes]


def command_inputs(argv, names):
    inputs = {arg.split("::", 1)[0].removeprefix("./") for arg in argv}
    if "-m" in argv and argv.index("-m") + 1 < len(argv):
        module = argv[argv.index("-m") + 1].replace(".", "/")
        inputs.update({module + ".py", module + "/__main__.py"})
    return inputs & names


def compare(repo, base_sha, fix_sha, extra_tests, argv):
    base, fix = entries(repo, base_sha), entries(repo, fix_sha)
    names = base.keys() | fix.keys()
    extra = {safe_name(path) for path in extra_tests}
    if extra - names:
        raise Refusal("declared test input is absent from both revisions")
    tests = extra | command_inputs(argv, names) | {path for path in names if test_input(path)}
    configs = {path for path in names if runner_config(path)}
    if any(fix.get(path) != base[path] for path in (tests | configs) & base.keys()):
        raise Refusal("candidate modified or deleted an existing test or runner config")
    pinned_base = replace_paths(base, fix, tests - configs)
    pinned_fix = replace_paths(fix, base, configs)
    changes = sorted(path for path in names - tests - configs if base.get(path) != fix.get(path))
    return RevisionPair(pinned_base, pinned_fix, changes)


def blob(process, oid):
    process.stdin.write(oid.encode() + b"\n")
    process.stdin.flush()
    header = process.stdout.readline().split()
    if len(header) != 3 or header[:2] != [oid.encode(), b"blob"]:
        raise Refusal("git blob unavailable")
    size = int(header[2])
    content = process.stdout.read(size)
    if len(content) != size or process.stdout.read(1) != b"\n":
        raise Refusal("incomplete git blob")
    return content


def link_target(content):
    target = os.fsdecode(content)
    parts = PurePosixPath(target).parts
    if (
        not parts
        or PurePosixPath(target).is_absolute()
        or PureWindowsPath(target).drive
        or "\\" in target
        or any(p.lower() in {"..", ".git"} for p in parts)
    ):
        raise Refusal("unsupported symbolic link target")
    return target


def _write_tree(repo, files, dest):
    links, manifest = [], {}
    with subprocess.Popen(
        ["git", "-C", repo, "cat-file", "--batch"],
        env=git_env(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            for name, (mode, oid) in files.items():
                path = dest / name
                path.parent.mkdir(parents=True, exist_ok=True)
                data = blob(process, oid)
                if mode == "120000":
                    target = link_target(data)
                    links.append((path, target))
                    manifest[name] = (mode, hashlib.sha256(os.fsencode(target)).hexdigest())
                else:
                    with path.open("xb") as stream:
                        stream.write(data)
                    manifest[name] = (mode, hashlib.sha256(data).hexdigest())
        finally:
            process.stdin.close()
        if process.wait():
            raise Refusal("git snapshot failed")
    # Create links last. No blob is ever written through a symlink.
    for path, target in links:
        path.symlink_to(target)
    return manifest


def _set_readonly(dest, files):
    dirs = {dest}
    for name, (mode, _) in files.items():
        path = dest / name
        if mode != "120000":
            path.chmod(0o555 if mode == "100755" else 0o444)
        for parent in path.relative_to(dest).parents:
            dirs.add(dest / parent)
    for directory in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
        directory.chmod(0o555)


def materialize(repo, files, dest, readonly=False):
    dest.mkdir()
    manifest = _write_tree(repo, files, dest)
    if readonly:
        _set_readonly(dest, files)
    return manifest


def unprotect(dest):
    if not dest.exists():
        return
    dirs = [dest]
    while dirs:
        current = dirs.pop()
        current.chmod(0o755)
        with os.scandir(current) as it:
            for entry in it:
                if entry.is_dir(follow_symlinks=False):
                    dirs.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    Path(entry.path).chmod(0o644)


def _entry_record(entry):
    if entry.is_symlink():
        return ("120000", hashlib.sha256(os.fsencode(os.readlink(entry.path))).hexdigest())
    if entry.is_file(follow_symlinks=False):
        exec_bit = entry.stat(follow_symlinks=False).st_mode & 0o111
        return (
            "100755" if exec_bit else "100644",
            hashlib.sha256(Path(entry.path).read_bytes()).hexdigest(),
        )
    return None


def verify_tree(dest, manifest):
    actual, seen_dirs = {}, {"."}
    dirs = [dest]
    while dirs:
        current = dirs.pop()
        with os.scandir(current) as it:
            for entry in it:
                rel = Path(entry.path).relative_to(dest).as_posix()
                if entry.is_dir(follow_symlinks=False):
                    seen_dirs.add(rel)
                    dirs.append(Path(entry.path))
                    continue
                record = _entry_record(entry)
                if record is None:
                    return False
                actual[rel] = record
    expected_dirs = {"."} | {p.as_posix() for name in manifest for p in PurePosixPath(name).parents}
    return actual == manifest and seen_dirs == expected_dirs
