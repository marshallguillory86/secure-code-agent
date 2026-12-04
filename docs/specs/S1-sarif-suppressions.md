# S1 — Which SARIF results are suppressed, and what reaches code scanning

Version 0.1.0 · 2026-12-04 · Owner: the maintainer · Status: **Draft** (written from the code, the closing tests and D22, D24 and D28; not yet approved)

Changelog: 0.1.0 first draft. It states the rule `sarif._suppressions` and `sarif.emit` apply, including the declared-axis suppression added on 2026-12-04, so the rule is written down and not only in the code.

## 1. Purpose

Every finding is written to the SARIF record. Code-scanning platforms turn each uploaded result into an alert, and GitHub code scanning does not act on the SARIF `suppressions` field (D22). A finding that the product reports but does not ask anyone to patch must therefore be marked suppressed in the record and left out of the upload, or it becomes an alert nobody should act on.

## 2. Traces to

Product intent: [product-intent.md](../product-intent.md), a green gate means something.
Decisions: D22 (what reaches code scanning is what should become an alert), D24 (a project may declare what it is), D28 (a declared capability's findings are not patch targets).
Code: `_suppressions` and `emit` in `src/secure_code_audit/sarif.py`; `AXIS_PREFIX` in `capabilities.py`; `GATED_FROM_ANY_AXIS` in `scoring.py`.

## 3. Interface

`_suppressions(finding, axis) -> list | None` returns the SARIF `suppressions` array for one result, or `None` to raise an alert. `emit(findings, coverage, axis_of, alerts_only=False)` builds the document; `alerts_only=True` builds the code-scanning upload.

## 4. The rule

A result is suppressed, with one entry of kind `external` and a justification, when any of these holds.

1. **An operator suppression.** The finding matched a `.scignore.yaml` entry; the justification is the entry's note.
2. **A side axis.** The axis is `test tree` or `documentation`.
3. **A declared axis.** The axis starts with `declared: `, for any capability, present or future (D28).

The upload omits every suppressed result, except a side-axis or declared-axis result in a category the gate escalates from any axis (a secret), which is uploaded without the marker. An operator suppression is omitted whatever its category.

## 5. Acceptance criteria

1. WHEN a finding's axis is `test tree`, `documentation`, or starts with `declared: `, the record SHALL carry one `external` suppression whose justification names the axis.
2. WHEN a finding is on the primary axis and not operator-suppressed, the record SHALL carry no suppression and the upload SHALL include it.
3. WHEN the upload is built, it SHALL omit every suppressed result, except a non-operator result in a category in `GATED_FROM_ANY_AXIS`.
4. WHEN the record is built, it SHALL keep every result.

## 6. Held by

`tests/unit/test_code_scanning_sarif_raises_only_alerts.py`, parametrised over every capability in `CAPABILITY_RULES`.
