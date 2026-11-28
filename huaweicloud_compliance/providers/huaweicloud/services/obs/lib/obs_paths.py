"""Tolerant readers for OBS API answers and the bucket policy analysis.

The OBS answers are read through a list of candidate field paths, because the field names of
the SDK models can differ between SDK versions. The rule that keeps the checks honest:

  * a field that does not exist on the answer (the SDK has no such field) is UNKNOWN,
    the caller must report MANUAL;
  * a field that exists but is None means "not configured".

A wrong field name therefore never turns into a false PASS or FAIL.
"""
import fnmatch
import json
from typing import Any, Iterable, List, Optional, Tuple


def has_field(node: Any, name: str) -> bool:
    """True when the field exists on the node (for SDK models: it is part of the model)."""
    if hasattr(type(node), "openapi_types"):
        return name in node.openapi_types
    if isinstance(node, dict):
        return name in node
    return hasattr(node, name)


def _value(node: Any, name: str):
    return node.get(name) if isinstance(node, dict) else getattr(node, name, None)


def resolve(node: Any, path: str) -> Tuple[bool, List[Any]]:
    """Follow a dotted path (``a.b[].c``). Returns (path_exists, values).

    ``[]`` marks a list. A None value ends the walk: the path exists, there are no values.
    """
    nodes = [node]
    for step in path.split("."):
        many = step.endswith("[]")
        name = step[:-2] if many else step
        following = []
        for current in nodes:
            if current is None:
                continue
            if not has_field(current, name):
                return False, []
            value = _value(current, name)
            if value is None:
                continue
            following.extend(value if isinstance(value, (list, tuple)) else [value])
        nodes = following
    return True, nodes


def first_valid(node: Any, paths: Iterable[str]) -> Tuple[bool, List[Any]]:
    """The values of the first candidate path that exists on the answer."""
    for path in paths:
        exists, values = resolve(node, path)
        if exists:
            return True, values
    return False, []


def texts(values: Iterable[Any]) -> List[str]:
    """The non-empty strings among the values."""
    return [v for v in values if isinstance(v, str) and v.strip()]


# --------------------------------------------------------------------------- #
# Bucket policy analysis
# --------------------------------------------------------------------------- #
READ_ACTIONS = ("GetObject", "GetObjectVersion", "GetObjectAcl", "GetObjectVersionAcl", "ListBucket", "ListBucketVersions")
WRITE_ACTIONS = (
    "PutObject", "DeleteObject", "DeleteObjectVersion", "PutObjectAcl", "PutObjectVersionAcl",
    "AbortMultipartUpload", "PutBucketAcl", "PutBucketPolicy", "DeleteBucketPolicy",
)


def _listify(value) -> List[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _is_public_principal(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any("*" == str(p).strip() for key in principal for p in _listify(principal[key]))
    return False


def _action_matches(statement_actions: List[str], known: Tuple[str, ...]) -> bool:
    patterns = [a.rsplit(":", 1)[-1].lower() for a in statement_actions]
    return any(fnmatch.fnmatchcase(k.lower(), p) for k in known for p in patterns)


def analyze_policy(document: Any) -> dict:
    """What a bucket policy document grants to everyone.

    A statement is public when it Allows a "*" principal and has no condition other than
    Referer (a SourceIp or similar condition restricts who can use it). Returns
    {"public_read", "public_write", "has_referer_condition"}.
    """
    result = {"public_read": False, "public_write": False, "has_referer_condition": False}
    statements = document.get("Statement", []) if isinstance(document, dict) else []
    for statement in _listify(statements):
        if not isinstance(statement, dict):
            continue
        condition = statement.get("Condition") or {}
        condition_keys = {
            str(key).lower()
            for operator in (condition.values() if isinstance(condition, dict) else [])
            if isinstance(operator, dict)
            for key in operator
        }
        if any("referer" in key for key in condition_keys):
            result["has_referer_condition"] = True
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        if not _is_public_principal(statement.get("Principal")):
            continue
        if any("referer" not in key for key in condition_keys):
            continue  # restricted by something other than the referer
        actions = [str(a) for a in _listify(statement.get("Action"))]
        if _action_matches(actions, READ_ACTIONS):
            result["public_read"] = True
        if _action_matches(actions, WRITE_ACTIONS):
            result["public_write"] = True
    return result


def parse_policy(text: Optional[str]) -> dict:
    """Parse the policy text of the API answer. Raises ValueError when it is not a policy."""
    document = json.loads(text)
    if not isinstance(document, dict):
        raise ValueError("the bucket policy is not a JSON object")
    return analyze_policy(document)
