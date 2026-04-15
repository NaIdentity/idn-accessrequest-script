from __future__ import annotations

from typing import Dict, Iterable, List


ALLOWED_REQUEST_TYPES = {"GRANT_ACCESS", "REVOKE_ACCESS"}
ALLOWED_ACCESS_TYPES = {"ACCESS_PROFILE", "ROLE", "ENTITLEMENT"}
ALLOWED_IDENTITY_PROPERTIES = {"", "name", "email", "mail"}


class ValidationError(Exception):
    pass


def validate_headers(actual_headers: List[str], required_headers: List[str]) -> None:
    missing = [header for header in required_headers if header not in actual_headers]
    if missing:
        raise ValidationError(f"Missing required headers: {', '.join(missing)}")


def normalize_record(record: Dict[str, str]) -> Dict[str, str]:
    normalized = {key.strip(): (value or "").strip() for key, value in record.items()}
    normalized["RequestType"] = normalized.get("RequestType", "").upper()
    normalized["AccessType"] = normalized.get("AccessType", "").upper()
    normalized["IdentityProperty"] = normalized.get("IdentityProperty", "").lower()
    return normalized


def validate_record(record: Dict[str, str], default_identity_property: str = "name") -> None:
    request_type = record.get("RequestType", "")
    access_type = record.get("AccessType", "")
    access_name = record.get("AccessName", "")
    identity_property = record.get("IdentityProperty", "")
    assign_to = record.get("AssignTo", "")

    if request_type not in ALLOWED_REQUEST_TYPES:
        raise ValidationError(
            f"Invalid RequestType '{request_type}'. Allowed: {', '.join(sorted(ALLOWED_REQUEST_TYPES))}"
        )
    if access_type not in ALLOWED_ACCESS_TYPES:
        raise ValidationError(
            f"Invalid AccessType '{access_type}'. Allowed: {', '.join(sorted(ALLOWED_ACCESS_TYPES))}"
        )
    if not access_name:
        raise ValidationError("AccessName is required.")

    effective_identity_property = identity_property or default_identity_property
    if effective_identity_property not in ALLOWED_IDENTITY_PROPERTIES:
        raise ValidationError(
            "Invalid IdentityProperty "
            f"'{identity_property}'. Allowed: blank, name, email, mail"
        )
    if not assign_to.strip():
        raise ValidationError("AssignTo is required.")

    split_targets = [item.strip() for item in assign_to.split(",")]
    if any(not item for item in split_targets):
        raise ValidationError("AssignTo contains an empty value after splitting by comma.")
