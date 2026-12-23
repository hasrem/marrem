"""Strict input validation for AOUN Strategic Consequence Engine 0.2."""

import math
import re
from typing import Any


ACTIONS = {"none", "warn", "restrict", "revoke", "quarantine"}
STRONG_ACTIONS = {"revoke", "quarantine"}

MAX_ID_LENGTH = 256
MAX_EVENT_TYPE_LENGTH = 128


class ValidationError(ValueError):
    """Raised when an input fails security validation."""


def validate_risk_score(value: Any) -> float:
    """Accept only finite numeric risk values in [0.0, 1.0]."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError("risk_score must be a number, not bool")

    result = float(value)

    if not math.isfinite(result):
        raise ValidationError("risk_score must be finite")

    if not 0.0 <= result <= 1.0:
        raise ValidationError("risk_score must be between 0 and 1")

    return result


def validate_action(action: Any) -> str:
    if not isinstance(action, str) or action not in ACTIONS:
        raise ValidationError("Unsupported action")

    return action


def validate_positive_integer(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer")

    if value <= 0:
        raise ValidationError(f"{field} must be positive")

    return value


def validate_identifier(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")

    value = value.strip()

    if not value or len(value) > MAX_ID_LENGTH:
        raise ValidationError(f"Invalid {field}")

    if any(ord(char) < 32 for char in value):
        raise ValidationError(f"{field} contains control characters")

    return value


def validate_event_type(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("event_type must be a string")

    value = value.strip()

    if not value or len(value) > MAX_EVENT_TYPE_LENGTH:
        raise ValidationError("Invalid event_type")

    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", value):
        raise ValidationError("Invalid event_type characters")

    return value
