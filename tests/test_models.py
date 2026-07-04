from iam_privesc.models import Statement


def test_missing_resource_key_defaults_to_wildcard():
    stmt = Statement.from_dict({"Effect": "Allow", "Action": "s3:GetObject"})
    assert stmt.resources == ["*"]


def test_explicit_empty_resource_list_stays_empty():
    """An explicit `"Resource": []` must not be coerced to `["*"]` -- that
    would silently turn an (unusual but explicit) empty resource scope into
    an over-permissive wildcard.
    """
    stmt = Statement.from_dict({"Effect": "Allow", "Action": "s3:GetObject", "Resource": []})
    assert stmt.resources == []


def test_single_string_resource_becomes_list():
    stmt = Statement.from_dict(
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"}
    )
    assert stmt.resources == ["arn:aws:s3:::bucket/*"]
