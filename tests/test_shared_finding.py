"""Tests for the shared-ecosystem finding schema adapter."""

from __future__ import annotations

import json

from iam_privesc.detect import Finding
from iam_privesc.shared_finding import SOURCE, to_shared_finding, write_shared_findings_jsonl

_REQUIRED_SCHEMA_FIELDS = {"id", "source", "timestamp", "severity", "category", "title", "description"}


def _finding(technique_id: str, **overrides) -> Finding:
    kwargs = dict(
        principal_arn="arn:aws:iam::111111111111:user/alice",
        principal_name="alice",
        technique_id=technique_id,
        technique_name=technique_id,
        severity="critical",
        description="test description",
        enabling_permissions=["iam:CreatePolicyVersion"],
        target="AdminPolicy",
        target_arn="arn:aws:iam::111111111111:policy/AdminPolicy",
    )
    kwargs.update(overrides)
    return Finding(**kwargs)


def test_self_grant_technique_maps_to_privesc_category_and_account_manipulation_mitre():
    d = to_shared_finding(_finding("create_policy_version"))
    assert _REQUIRED_SCHEMA_FIELDS <= d.keys()
    assert d["source"] == SOURCE
    assert d["category"] == "privesc"
    assert d["mitre_attack"] == ["T1098.003"]
    assert d["raw"]["technique_category"] == "self_grant"


def test_pass_role_technique_maps_to_temporary_elevated_access_mitre():
    d = to_shared_finding(_finding("passrole_lambda"))
    assert d["mitre_attack"] == ["T1548.005"]
    assert d["raw"]["technique_category"] == "pass_role"


def test_assume_role_technique_maps_to_valid_cloud_accounts_mitre():
    d = to_shared_finding(_finding("assume_role_chain"))
    assert d["mitre_attack"] == ["T1078.004"]
    assert d["raw"]["technique_category"] == "assume_role"


def test_owasp_left_empty_since_this_is_not_a_web_app_taxonomy():
    d = to_shared_finding(_finding("create_policy_version"))
    assert d["owasp"] == []


def test_resource_is_the_escalating_principal_arn():
    d = to_shared_finding(_finding("create_policy_version"))
    assert d["resource"] == "arn:aws:iam::111111111111:user/alice"


def test_raw_carries_enabling_permissions_and_target():
    d = to_shared_finding(_finding("create_policy_version"))
    assert d["raw"]["enabling_permissions"] == ["iam:CreatePolicyVersion"]
    assert d["raw"]["target"] == "AdminPolicy"
    assert d["raw"]["target_arn"] == "arn:aws:iam::111111111111:policy/AdminPolicy"


def test_write_shared_findings_jsonl_overwrites_not_appends(tmp_path):
    out = tmp_path / "findings.jsonl"
    write_shared_findings_jsonl([_finding("create_policy_version")], out)
    write_shared_findings_jsonl([_finding("passrole_lambda"), _finding("assume_role_chain")], out)

    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    techniques = [json.loads(line)["raw"]["technique_id"] for line in lines]
    assert techniques == ["passrole_lambda", "assume_role_chain"]
