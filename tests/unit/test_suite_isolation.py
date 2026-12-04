"""Scratch-repository Git commands must not inherit developer configuration.

Without session-wide Git environment isolation, global hooks can run inside
fixture commits and make otherwise unrelated tests fail.

Covers existing behaviour: the fix is `tests/conftest.py`, and
`tools/prove_falsifiers.py` carries this change's `tests/` to the base with
these tests, so the fixture cannot be removed there. Both were watched
failing locally before the fixture was written (2 failed).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def test_no_git_in_this_suite_reads_developer_configuration() -> None:
    assert os.environ["GIT_CONFIG_NOSYSTEM"] == "1"
    global_config = Path(os.environ["GIT_CONFIG_GLOBAL"])
    assert global_config.is_file()
    assert global_config.read_bytes() == b""

    result = subprocess.run(
        ["git", "config", "--global", "--list"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""


def test_a_fixture_commit_runs_no_inherited_hook(tmp_path: Path) -> None:
    subprocess.run(
        ["git", "init", str(tmp_path)], check=True, capture_output=True, text=True, timeout=30
    )
    result = subprocess.run(
        ["git", "config", "--show-origin", "--get", "core.hooksPath"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode != 0
