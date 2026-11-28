# SPDX-License-Identifier: Apache-2.0
"""Bootstrap pytest before any repository module can shadow runner dependencies."""

import sys
from pathlib import Path

_cwd = Path.cwd().resolve()
sys.path[:] = [entry for entry in sys.path if entry and Path(entry).resolve() != _cwd]

import pytest  # noqa: E402

_blocked = (
    set(sys.stdlib_module_names)
    | {name.split(".")[0] for name in sys.modules}
    | {"_proof_observer", "_proof_boot"}
)
for _item in _cwd.iterdir():
    if _item.suffix == ".py" and _item.stem in _blocked:
        raise SystemExit(2)
    if _item.is_dir() and (_item / "__init__.py").is_file() and _item.name in _blocked:
        raise SystemExit(2)

sys.path.insert(0, str(_cwd))
raise SystemExit(pytest.console_main())
