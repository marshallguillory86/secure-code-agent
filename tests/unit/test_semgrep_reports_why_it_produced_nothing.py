"""When Semgrep produces no SARIF, preserve the tool's diagnosis.

The empty-output branch used to discard Semgrep's return code and stderr.
That made a Semgrep failure on CI look like an unexplained missing report,
even when Semgrep had printed the actionable error that caused it.
"""

from __future__ import annotations

import json
from pathlib import Path
from subprocess import CompletedProcess

from secure_code_audit.config import Config
from secure_code_audit.scanner_status import ScannerOutcome
from secure_code_audit.scanners.semgrep_scanner import SemgrepScanner

_EMPTY_SARIF = json.dumps(
    {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": []}]}
)


def _mock(monkeypatch, *, code: int, stderr: str, sarif: str | None):
    """Run SemgrepScanner with a controlled process and output file."""
    monkeypatch.setattr(SemgrepScanner, "is_available", lambda self, cfg=None: True)

    def fake_exec(self, args, **kwargs):
        if sarif is not None:
            output = Path(args[args.index("--output") + 1])
            output.write_text(sarif, encoding="utf-8")
        return CompletedProcess(args=args, returncode=code, stdout="", stderr=stderr)

    monkeypatch.setattr(SemgrepScanner, "_exec", fake_exec)
    scanner = SemgrepScanner()
    scanner._resolved_command = ("semgrep",)
    return scanner


def test_no_sarif_exit_zero_reports_exit_code_and_fails(monkeypatch, tmp_path):
    scanner = _mock(monkeypatch, code=0, stderr="", sarif=None)

    result = scanner.scan(tmp_path, Config())

    assert result.outcome is ScannerOutcome.FAILED
    assert "semgrep emitted no SARIF output" in result.reason
    assert "(exit 0)" in result.reason
    assert result.findings[0].rule_id == "semgrep.tool_error"


def test_no_sarif_exit_one_reports_exit_code_and_stderr_tail(monkeypatch, tmp_path):
    final_error = "[ERROR] Invalid rule schema in semgrep-offline.yaml"
    stderr = "progress " * 250 + final_error
    scanner = _mock(monkeypatch, code=1, stderr=stderr, sarif=None)

    result = scanner.scan(tmp_path, Config())

    assert result.outcome is ScannerOutcome.FAILED
    assert "semgrep emitted no SARIF output" in result.reason
    assert "(exit 1)" in result.reason
    assert final_error in result.reason
    assert result.findings[0].rule_id == "semgrep.tool_error"


def test_silent_no_sarif_failure_still_has_a_clear_reason(monkeypatch, tmp_path):
    """Covers existing behaviour: a silent tool already got a non-blank reason; the fix must keep it."""

    scanner = _mock(monkeypatch, code=0, stderr="", sarif=None)

    result = scanner.scan(tmp_path, Config())

    assert result.outcome is ScannerOutcome.FAILED
    assert result.reason and result.reason.strip()
    assert "SARIF" in result.reason
    assert result.findings[0].rule_id == "semgrep.tool_error"


def test_exit_one_with_valid_sarif_is_still_completed(monkeypatch, tmp_path):
    """Covers existing behaviour: exit 1 with usable SARIF is a completed scan."""

    scanner = _mock(monkeypatch, code=1, stderr="semgrep found findings", sarif=_EMPTY_SARIF)

    result = scanner.scan(tmp_path, Config())

    assert result.outcome is ScannerOutcome.COMPLETED, result.reason


def test_exit_two_still_fails_with_stderr(monkeypatch, tmp_path):
    """Covers existing behaviour: the hard-failure exit already carried stderr."""

    scanner = _mock(monkeypatch, code=2, stderr="semgrep: unknown flag --nope", sarif=None)

    result = scanner.scan(tmp_path, Config())

    assert result.outcome is ScannerOutcome.FAILED
    assert "unknown flag" in result.reason
