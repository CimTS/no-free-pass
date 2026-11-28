# SPDX-License-Identifier: Apache-2.0
"""Restrict child test processes from writing outside phase-private directories.

The guard fails closed: when Landlock is unavailable or cannot be applied, the gate refuses the
candidate with a reason. There is no unsandboxed fallback.
"""

import ctypes
import os
import struct
import sys

from .verdict import GuardFailure

_SYS_CREATE_RULESET = 444
_SYS_ADD_RULE = 445
_SYS_RESTRICT_SELF = 446
_PR_SET_NO_NEW_PRIVS = 38
_MIN_ABI = 4
_RULE_PATH_BENEATH = 1

_FS_EXEC = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_READ_FILE = 1 << 2
_FS_READ_DIR = 1 << 3
_FS_ALL_V1 = (1 << 13) - 1
_FS_TRUNCATE = 1 << 14
_FS_RO = _FS_EXEC | _FS_READ_FILE | _FS_READ_DIR
_NET_ALL = (1 << 0) | (1 << 1)
_SCOPE_ALL = (1 << 0) | (1 << 1)


def _ruleset_attr(abi, handled_fs):
    if abi >= 6:
        return struct.pack("=QQQ", handled_fs, _NET_ALL, _SCOPE_ALL)
    if abi >= 4:
        return struct.pack("=QQ", handled_fs, _NET_ALL)
    return struct.pack("=Q", handled_fs)


def _add_path_rule(libc, ruleset_fd, path, access):
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    try:
        rule = struct.pack("=Qi", access, fd)
        if libc.syscall(_SYS_ADD_RULE, ruleset_fd, _RULE_PATH_BENEATH, rule, 0) < 0:
            raise OSError(ctypes.get_errno(), "landlock_add_rule failed")
    finally:
        os.close(fd)


def _libc():
    try:
        return ctypes.CDLL("libc.so.6", use_errno=True)
    except OSError as exc:
        raise GuardFailure("write sandbox unavailable: C library not loadable") from exc


def _describe(exc):
    name = os.strerror(exc.errno) if exc.errno else "unknown error"
    return f"{exc.strerror or 'failure'} ({name})"


def _landlock_abi(libc):
    abi = libc.syscall(_SYS_CREATE_RULESET, None, 0, 1)
    if abi < 0:
        raise GuardFailure(
            f"write sandbox unavailable: Landlock not supported ({os.strerror(ctypes.get_errno())})"
        )
    if abi < _MIN_ABI:
        raise GuardFailure(
            f"write sandbox unavailable: Landlock ABI {abi} is below {_MIN_ABI}; "
            f"ABI {_MIN_ABI} or later is required"
        )
    return abi


def _build_ruleset(libc, abi, rw_paths):
    handled_fs = _FS_ALL_V1 | (_FS_TRUNCATE if abi >= 3 else 0)
    attr = _ruleset_attr(abi, handled_fs)
    ruleset_fd = libc.syscall(_SYS_CREATE_RULESET, attr, len(attr), 0)
    if ruleset_fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")
    try:
        _add_path_rule(libc, ruleset_fd, "/", _FS_RO)
        for path in rw_paths:
            _add_path_rule(libc, ruleset_fd, str(path), handled_fs)
        if os.path.exists("/dev/null"):
            null_access = _FS_READ_FILE | _FS_WRITE_FILE | (_FS_TRUNCATE if abi >= 3 else 0)
            _add_path_rule(libc, ruleset_fd, "/dev/null", null_access)
    except BaseException:
        os.close(ruleset_fd)
        raise
    return ruleset_fd


def _apply_landlock(rw_paths):
    """Runs in the child before exec. Any failure aborts the spawn; it never returns unguarded."""
    libc = _libc()
    ruleset_fd = _build_ruleset(libc, _landlock_abi(libc), rw_paths)
    try:
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "prctl PR_SET_NO_NEW_PRIVS failed")
        if libc.syscall(_SYS_RESTRICT_SELF, ruleset_fd, 0) != 0:
            raise OSError(ctypes.get_errno(), "landlock_restrict_self failed")
    finally:
        os.close(ruleset_fd)


def _preflight(rw_paths):
    """Build, but do not enforce, the ruleset in the parent so a failure has a clear reason."""
    libc = _libc()
    abi = _landlock_abi(libc)
    try:
        os.close(_build_ruleset(libc, abi, rw_paths))
    except OSError as exc:
        raise GuardFailure(f"write sandbox could not be applied: {_describe(exc)}") from exc


def write_guard(rw_paths):
    if sys.platform != "linux":
        raise GuardFailure("write sandbox unavailable: Landlock requires Linux")
    targets = tuple(str(path) for path in rw_paths)
    _preflight(targets)
    return lambda: _apply_landlock(targets)
