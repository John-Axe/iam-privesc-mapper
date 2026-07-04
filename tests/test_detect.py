import os

import pytest

from iam_privesc.detect import run_detection
from iam_privesc.parser import load_authorization_details

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "..", "fixtures", "sample_account.json")


@pytest.fixture(scope="module")
def detection_result():
    auth_details = load_authorization_details(FIXTURE_PATH)
    return run_detection(auth_details)


def _findings_for(detection_result, principal_name):
    _principals, _graph, findings = detection_result
    return [f for f in findings if f.principal_name == principal_name]


def test_alice_create_policy_version(detection_result):
    findings = _findings_for(detection_result, "alice")
    assert any(f.technique_id == "create_policy_version" for f in findings)


def test_bob_passrole_lambda(detection_result):
    findings = _findings_for(detection_result, "bob")
    assert any(f.technique_id == "passrole_lambda" and f.target == "AppRole" for f in findings)


def test_carol_put_user_policy(detection_result):
    findings = _findings_for(detection_result, "carol")
    assert any(f.technique_id == "put_user_policy" for f in findings)


def test_eve_assume_role_chain_to_admin(detection_result):
    findings = _findings_for(detection_result, "eve")
    assert any(f.technique_id == "assume_role_chain" and "AdminRole" in (f.target or "") for f in findings)


def test_frank_create_access_key(detection_result):
    findings = _findings_for(detection_result, "frank")
    assert any(f.technique_id == "create_access_key" for f in findings)


def test_grace_iam_wildcard(detection_result):
    findings = _findings_for(detection_result, "grace")
    assert any(f.technique_id == "iam_wildcard" for f in findings)


def test_henry_rollback_to_admin_version(detection_result):
    findings = _findings_for(detection_result, "henry")
    assert any(f.technique_id == "set_default_policy_version" for f in findings)


def test_irene_passrole_ec2(detection_result):
    findings = _findings_for(detection_result, "irene")
    assert any(f.technique_id == "passrole_ec2" for f in findings)


def test_judy_attach_user_policy(detection_result):
    findings = _findings_for(detection_result, "judy")
    assert any(f.technique_id == "attach_user_policy" for f in findings)


def test_dave_clean_principal_has_no_findings(detection_result):
    findings = _findings_for(detection_result, "dave")
    assert findings == []


def test_all_findings_are_ranked_by_severity(detection_result):
    from iam_privesc.techniques import SEVERITY_ORDER

    _principals, _graph, findings = detection_result
    ranks = [SEVERITY_ORDER[f.severity] for f in findings]
    assert ranks == sorted(ranks)


def test_no_crash_on_empty_account():
    _principals, graph, findings = run_detection(
        {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    )
    assert findings == []
    assert graph.number_of_nodes() == 0


def test_pass_role_escalation_edge_keeps_pass_role_kind(detection_result):
    """Bob's passrole_lambda finding promotes his existing pass_role capability
    edge to an escalation, but must not clobber its `kind` -- to_mermaid/render_png
    both branch on `kind == "pass_role"` to draw a dashed arrow, independent of
    the `escalation` flag used for coloring.
    """
    _principals, graph, _findings = detection_result
    bob = "arn:aws:iam::123456789012:user/bob"
    app_role = "arn:aws:iam::123456789012:role/AppRole"
    assert graph.has_edge(bob, app_role)
    edge = graph[bob][app_role]
    assert edge["kind"] == "pass_role"
    assert edge["escalation"] is True


def test_group_inherited_attached_policy_detected_for_rollback():
    """A user with no directly-attached policies, but who inherits a risky
    (non-default-version) managed policy through group membership, should
    still be flagged for set_default_policy_version -- detect_rollback must
    walk GroupList -> GroupDetailList, not just the user's own
    AttachedManagedPolicies.
    """
    auth_details = {
        "UserDetailList": [
            {
                "UserName": "ivan",
                "Arn": "arn:aws:iam::123456789012:user/ivan",
                "AttachedManagedPolicies": [],
                "UserPolicyList": [
                    {
                        "PolicyName": "RollbackPolicyVersion",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {"Effect": "Allow", "Action": "iam:SetDefaultPolicyVersion", "Resource": "*"}
                            ],
                        },
                    }
                ],
                "GroupList": ["Admins"],
            }
        ],
        "GroupDetailList": [
            {
                "GroupName": "Admins",
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "LegacyAdminVersions",
                        "PolicyArn": "arn:aws:iam::123456789012:policy/LegacyAdminVersions",
                    }
                ],
            }
        ],
        "RoleDetailList": [],
        "Policies": [
            {
                "PolicyName": "LegacyAdminVersions",
                "Arn": "arn:aws:iam::123456789012:policy/LegacyAdminVersions",
                "DefaultVersionId": "v2",
                "PolicyVersionList": [
                    {
                        "VersionId": "v1",
                        "IsDefaultVersion": False,
                        "Document": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                        },
                    },
                    {
                        "VersionId": "v2",
                        "IsDefaultVersion": True,
                        "Document": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}],
                        },
                    },
                ],
            }
        ],
    }

    _principals, _graph, findings = run_detection(auth_details)
    assert any(
        f.technique_id == "set_default_policy_version" and f.principal_name == "ivan" for f in findings
    )


def test_public_trust_principal_does_not_crash_passrole_detection():
    """A role trusted via `"Principal": "*"` (a string, not a dict with a
    "Service"/"AWS" key) must not crash _role_trust_allows_service/_trust_allows,
    and since no explicit service principal is listed, no passrole finding
    should be raised for it either.
    """
    auth_details = {
        "UserDetailList": [
            {
                "UserName": "mallory",
                "Arn": "arn:aws:iam::123456789012:user/mallory",
                "AttachedManagedPolicies": [],
                "UserPolicyList": [
                    {
                        "PolicyName": "PassRoleToPublicRole",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "iam:PassRole",
                                        "lambda:CreateFunction",
                                        "lambda:InvokeFunction",
                                    ],
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
                "GroupList": [],
            }
        ],
        "GroupDetailList": [],
        "RoleDetailList": [
            {
                "RoleName": "PubliclyTrustedRole",
                "Arn": "arn:aws:iam::123456789012:role/PubliclyTrustedRole",
                "AssumeRolePolicyDocument": {
                    "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]
                },
                "AttachedManagedPolicies": [],
                "RolePolicyList": [
                    {
                        "PolicyName": "AdminInline",
                        "PolicyDocument": {
                            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                        },
                    }
                ],
            }
        ],
        "Policies": [],
    }

    principals, graph, findings = run_detection(auth_details)

    mallory = "arn:aws:iam::123456789012:user/mallory"
    public_role = "arn:aws:iam::123456789012:role/PubliclyTrustedRole"
    assert graph.has_edge(mallory, public_role)
    assert not any(f.technique_id == "passrole_lambda" for f in findings)
