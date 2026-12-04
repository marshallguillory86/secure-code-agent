"""Suite-wide fixtures."""

from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True, scope="session")
def _git_reads_no_developer_configuration(tmp_path_factory):
    """Every git this suite runs sees no global or system configuration.

    The scratch repositories in the authorship and release tests commit with
    plain `git`, so they inherited whatever the developer had configured. On a
    machine whose global config sets `core.hooksPath`, the machine-wide hooks
    fired inside those fixture commits and failed them, while CI, whose runner
    has no global configuration, stayed green. Environment rather than command
    arguments, so it reaches every git a test spawns, including those inside
    the workflow steps it runs.

    `GIT_CONFIG_GLOBAL` rather than `HOME`, so scanners and caches keep the
    real home directory; no test here writes `git config --global`.
    `tests/unit/test_suite_isolation.py` fails if this stops holding.
    """
    empty = tmp_path_factory.mktemp("git-isolation") / "gitconfig"
    empty.write_bytes(b"")
    names = ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM")
    previous = {name: os.environ.get(name) for name in names}
    os.environ["GIT_CONFIG_GLOBAL"] = str(empty)
    os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
    os.environ.pop("GIT_CONFIG_SYSTEM", None)
    try:
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
