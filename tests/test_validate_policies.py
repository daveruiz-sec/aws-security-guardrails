import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import validate_policies as vp

ROOT = Path(__file__).resolve().parents[1]


def doc(*stmts):
    return json.dumps({"Version": "2012-10-17", "Statement": list(stmts)})


def levels(findings):
    return [f.level for f in findings]


def test_repository_policies_have_no_errors():
    findings = vp.validate_paths([ROOT / "scps", ROOT / "iam"])
    assert [f for f in findings if f.level == "error"] == []


def test_guardduty_cannot_be_disabled_except_break_glass():
    policy = json.loads((ROOT / "scps" / "protect-security-services.json").read_text())
    denied = [
        stmt
        for stmt in policy["Statement"]
        if stmt.get("Effect") == "Deny" and "guardduty:UpdateDetector" in stmt.get("Action", [])
    ]
    assert len(denied) == 1
    assert denied[0]["Condition"]["ArnNotLike"]["aws:PrincipalArn"].endswith("role/security-break-glass")


def test_list_virtual_mfa_devices_allows_wildcard_resource():
    policy = json.loads((ROOT / "iam" / "require-mfa.json").read_text())
    allows = [
        stmt
        for stmt in policy["Statement"]
        if stmt.get("Effect") == "Allow" and "iam:ListVirtualMFADevices" in vp._as_list(stmt.get("Action"))
    ]
    assert allows
    assert all(stmt.get("Resource") == "*" for stmt in allows)


def test_invalid_json_is_error():
    assert levels(vp.validate_document("{nope", "x.json", "scp")) == ["error"]


def test_wrong_version_is_error():
    raw = json.dumps(
        {
            "Version": "2008-10-17",
            "Statement": [{"Sid": "A", "Effect": "Deny", "Action": "*", "Resource": "*"}],
        }
    )
    assert "error" in levels(vp.validate_document(raw, "x.json", "scp"))


def test_duplicate_sid_is_error():
    stmt = {"Sid": "Same", "Effect": "Deny", "Action": "s3:*", "Resource": "*"}
    findings = vp.validate_document(doc(stmt, stmt), "x.json", "scp")
    assert any("duplicate Sid" in f.message for f in findings)


def test_iam_full_admin_is_error():
    raw = doc({"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "*"})
    findings = vp.validate_document(raw, "x.json", "iam")
    assert any("full admin" in f.message for f in findings)


def test_scp_allow_star_is_only_warning():
    raw = doc({"Sid": "Allow", "Effect": "Allow", "Action": "*", "Resource": "*"})
    assert "error" not in levels(vp.validate_document(raw, "x.json", "scp"))


def test_missing_sid_is_warning():
    raw = doc({"Effect": "Deny", "Action": "s3:*", "Resource": "*"})
    assert levels(vp.validate_document(raw, "x.json", "scp")) == ["warning"]


def test_scp_size_limit():
    big = {
        "Sid": "Big",
        "Effect": "Deny",
        "Action": [f"s3:Action{i:04d}" for i in range(400)],
        "Resource": "*",
    }
    findings = vp.validate_document(doc(big), "x.json", "scp")
    assert any("5120" in f.message for f in findings)


def test_access_key_detected():
    raw = doc(
        {
            "Sid": "Leak",
            "Effect": "Deny",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:username": "AKIAABCDEFGHIJKLMNOP"}},
        }
    )
    assert any("access key" in f.message for f in vp.validate_document(raw, "x.json", "scp"))


def test_action_and_notaction_conflict():
    raw = doc({"Sid": "Both", "Effect": "Deny", "Action": "s3:*", "NotAction": "iam:*", "Resource": "*"})
    assert any("mutually exclusive" in f.message for f in vp.validate_document(raw, "x.json", "scp"))
