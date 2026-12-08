#!/usr/bin/env python3
"""Lint AWS SCP and IAM policy documents in this repository.

Checks (offline, no AWS credentials needed):
  * valid JSON, ``Version`` is 2012-10-17, ``Statement`` is a non-empty list
  * every statement has a unique ``Sid``
  * SCP documents fit the 5,120 character limit (whitespace excluded)
  * SCPs: statements are Deny, or an explicit allow-list is documented
  * IAM identity policies: flag Allow + Action "*" + Resource "*"
  * flag Allow statements that use NotAction (easy to over-grant)
  * flag likely hard-coded secrets (AKIA... access keys)

Usage:
    python scripts/validate_policies.py scps iam
Exit status is 1 when any error is found, so it can gate CI.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

SCP_MAX_CHARS = 5120
ACCESS_KEY_RE = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")


@dataclass(frozen=True)
class Finding:
    path: str
    level: str  # "error" | "warning"
    message: str

    def __str__(self) -> str:
        return f"{self.level.upper():7} {self.path}: {self.message}"


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def compact_length(raw: str) -> int:
    """Length of the JSON with insignificant whitespace removed (how AWS counts)."""
    return len(json.dumps(json.loads(raw), separators=(",", ":")))


def validate_document(raw: str, path: str, kind: str) -> list[Finding]:
    """Validate one policy document. ``kind`` is ``scp`` or ``iam``."""
    findings: list[Finding] = []

    def err(msg: str) -> None:
        findings.append(Finding(path, "error", msg))

    def warn(msg: str) -> None:
        findings.append(Finding(path, "warning", msg))

    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return [Finding(path, "error", f"invalid JSON: {exc}")]

    if doc.get("Version") != "2012-10-17":
        err('Version must be "2012-10-17"')

    statements = _as_list(doc.get("Statement"))
    if not statements:
        err("Statement must be a non-empty list")
        return findings

    if kind == "scp" and compact_length(raw) > SCP_MAX_CHARS:
        err(f"SCP exceeds {SCP_MAX_CHARS} characters")

    if ACCESS_KEY_RE.search(raw):
        err("looks like it contains an AWS access key id")

    seen: set[str] = set()
    for idx, stmt in enumerate(statements):
        sid = stmt.get("Sid")
        label = f"statement[{idx}]" + (f" ({sid})" if sid else "")
        if not sid:
            warn(f"{label}: missing Sid")
        elif sid in seen:
            err(f"{label}: duplicate Sid")
        else:
            seen.add(sid)

        effect = stmt.get("Effect")
        if effect not in ("Allow", "Deny"):
            err(f"{label}: Effect must be Allow or Deny")
            continue
        if "Action" not in stmt and "NotAction" not in stmt:
            err(f"{label}: needs Action or NotAction")
        if "Action" in stmt and "NotAction" in stmt:
            err(f"{label}: Action and NotAction are mutually exclusive")

        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))

        if effect == "Allow" and "NotAction" in stmt:
            warn(f"{label}: Allow with NotAction grants everything not listed")
        if kind == "scp" and effect == "Allow":
            warn(f"{label}: Allow in an SCP only filters; make sure FullAWSAccess stays attached")
        full_admin = effect == "Allow" and "*" in actions and "*" in resources
        if kind == "iam" and full_admin and "Principal" not in stmt:
            err(f"{label}: Allow Action * on Resource * is full admin")
    return findings


def validate_paths(paths: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for root in paths:
        kind = "scp" if root.name.startswith("scp") else "iam"
        files = sorted(root.rglob("*.json")) if root.is_dir() else [root]
        for file in files:
            findings.extend(validate_document(file.read_text(), str(file), kind))
    return findings


def main(argv: list[str]) -> int:
    targets = [Path(a) for a in argv] or [Path("scps"), Path("iam")]
    findings = validate_paths(targets)
    for finding in findings:
        print(finding)
    errors = sum(f.level == "error" for f in findings)
    warnings = len(findings) - errors
    print(f"\n{errors} error(s), {warnings} warning(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
