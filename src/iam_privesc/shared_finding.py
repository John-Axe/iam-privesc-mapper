"""Map this tool's Finding onto the ecosystem-wide shared finding schema.

Zero new runtime dependency, matching this repo's existing dependency
discipline (networkx/graphviz only). Anyone who wants strict validation
against the schema can install `finding-schema` (../finding-schema) and pass
these dicts to `finding_schema.Finding(**d)`; this module doesn't require it.

Schema: ../finding-schema/schema/finding.schema.json
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .detect import Finding
from .techniques import TECHNIQUES

SOURCE = "iam-privesc-mapper"

# technique_id -> fine-grained technique category (self_grant/wildcard/pass_role/
# rollback/assume_role), read straight from the catalog rather than duplicated
# here, so this can't drift from techniques.py.
_TECHNIQUE_CATEGORY = {t["id"]: t["category"] for t in TECHNIQUES}

# Fine-grained category -> MITRE ATT&CK technique. These are the ATT&CK Cloud
# techniques that actually match each category, not a per rule_id guess:
#   T1098.003 Account Manipulation: Additional Cloud Roles -- granting a
#     principal more permissions/roles directly (self_grant, wildcard, rollback).
#   T1548.005 Abuse Elevation Control Mechanism: Temporary Elevated Cloud
#     Access -- exercising a more-privileged role's permissions via PassRole.
#   T1078.004 Valid Accounts: Cloud Accounts -- escalating by assuming another
#     principal's role.
_CATEGORY_MITRE = {
    "self_grant": ["T1098.003"],
    "rollback": ["T1098.003"],
    "wildcard": ["T1098.003"],
    "pass_role": ["T1548.005"],
    "assume_role": ["T1078.004"],
}

# OWASP Top 10 (2021) is a web-application taxonomy; an AWS IAM privilege-
# escalation path isn't cleanly one of its categories, so this is left empty
# rather than forcing a mapping that wouldn't be honest.


def to_shared_finding(finding: Finding) -> dict:
    """Map one iam_privesc Finding onto a dict matching finding.schema.json."""
    technique_category = _TECHNIQUE_CATEGORY.get(finding.technique_id)
    return {
        "id": str(uuid.uuid4()),
        "source": SOURCE,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "severity": finding.severity,
        "category": "privesc",
        "title": finding.technique_name,
        "description": finding.description,
        "resource": finding.principal_arn,
        "mitre_attack": _CATEGORY_MITRE.get(technique_category, []),
        "owasp": [],
        "remediation": None,
        "raw": {
            "technique_id": finding.technique_id,
            "technique_category": technique_category,
            "principal_name": finding.principal_name,
            "enabling_permissions": finding.enabling_permissions,
            "target": finding.target,
            "target_arn": finding.target_arn,
        },
    }


def write_shared_findings_jsonl(findings: list[Finding], path: str | Path) -> None:
    """Write findings.jsonl for the observability stack's Promtail to tail.

    Overwrites the file each run -- a scan is a fresh point-in-time snapshot,
    not an append-only event log.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        for finding in findings:
            f.write(json.dumps(to_shared_finding(finding)))
            f.write("\n")
