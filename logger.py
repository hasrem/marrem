#!/usr/bin/env python3

import os
import json
import hashlib
import fcntl
import re

from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager


# ==================================================
# AOUN Cyber Shield - Secure Hash Chain Logger
# ==================================================

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"

# New independent chain. Historical log remains untouched.
LOG_FILE = LOG_DIR / "security_events_chain.jsonl"
LEGACY_LOG_FILE = LOG_DIR / "security_events_legacy.jsonl"

LOCK_FILE = LOG_DIR / "security_events_chain.lock"

GENESIS_HASH = "0" * 64

BASE_FIELDS = {
    "timestamp",
    "type",
    "severity",
    "description",
    "previous_hash",
}

ALL_FIELDS = BASE_FIELDS | {"hash"}

HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


# ==================================================
# Canonical serialization and hashing
# ==================================================

def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def calculate_hash(event):
    if set(event.keys()) != BASE_FIELDS:
        raise ValueError("Invalid event fields")

    return hashlib.sha256(canonical_json(event)).hexdigest()


# ==================================================
# Strict JSON parsing
# ==================================================

def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value

    return result


def reject_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def validate_event(event, expected_previous):
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    if set(event.keys()) != ALL_FIELDS:
        raise ValueError("Invalid event schema")

    for field in (
        "timestamp",
        "type",
        "severity",
        "description",
        "previous_hash",
        "hash",
    ):
        if not isinstance(event[field], str):
            raise ValueError(f"Invalid field type: {field}")

    for field in ("type", "severity"):
        if not event[field].strip():
            raise ValueError(f"Empty field: {field}")

    if not isinstance(event["description"], str):
        raise ValueError("Invalid description")

    try:
        parsed_time = datetime.fromisoformat(
            event["timestamp"].replace("Z", "+00:00")
        )
        if parsed_time.tzinfo is None:
            raise ValueError("Timestamp must include timezone")
    except (ValueError, OverflowError):
        raise ValueError("Invalid timestamp")

    if event["previous_hash"] != expected_previous:
        raise ValueError("Previous hash mismatch")

    if not HASH_PATTERN.fullmatch(event["hash"]):
        raise ValueError("Invalid hash format")

    base_event = {
        key: event[key]
        for key in BASE_FIELDS
    }

    calculated = calculate_hash(base_event)

    if calculated != event["hash"]:
        raise ValueError("Event hash mismatch")

    return event["hash"]


# ==================================================
# Internal full-chain verification
# Caller must hold the lock.
# ==================================================

def _verify_log_unlocked(path):
    path = Path(path)

    if not path.exists():
        return True

    try:
        raw = path.read_bytes()

        if not raw:
            return True

        content = raw.decode("utf-8")

        if not content.endswith("\n"):
            return False

        lines = content.splitlines()

        if not lines:
            return False

        expected_previous = GENESIS_HASH

        for line in lines:
            if not line.strip():
                return False

            event = json.loads(
                line,
                object_pairs_hook=reject_duplicate_keys,
                parse_constant=reject_constant,
            )

            expected_previous = validate_event(
                event,
                expected_previous,
            )

        return True

    except (OSError, UnicodeError, ValueError, TypeError,
            json.JSONDecodeError):
        return False


# ==================================================
# File locking
# ==================================================

@contextmanager
def _exclusive_lock():
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    fd = os.open(
        str(LOCK_FILE),
        os.O_CREAT | os.O_RDWR,
        0o600,
    )

    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


# ==================================================
# Public verification
# ==================================================

def verify_log(path=None):
    try:
        with _exclusive_lock():
            return _verify_log_unlocked(path or LOG_FILE)
    except OSError:
        return False


# ==================================================
# Secure append
# ==================================================

def log_event(event_type, severity, description):
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("Invalid event type")

    if not isinstance(severity, str) or not severity.strip():
        raise ValueError("Invalid severity")

    if not isinstance(description, str):
        raise ValueError("Description must be a string")

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    with _exclusive_lock():

        # Never append to a damaged chain.
        if not _verify_log_unlocked(LOG_FILE):
            raise RuntimeError(
                "SECURITY ERROR: Existing hash chain is invalid"
            )

        previous_hash = GENESIS_HASH

        if LOG_FILE.exists() and LOG_FILE.stat().st_size:
            last_line = LOG_FILE.read_bytes().decode(
                "utf-8"
            ).splitlines()[-1]

            last_event = json.loads(
                last_line,
                object_pairs_hook=reject_duplicate_keys,
                parse_constant=reject_constant,
            )

            previous_hash = last_event["hash"]

        event = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "type": event_type,
            "severity": severity,
            "description": description,
            "previous_hash": previous_hash,
        }

        event_hash = calculate_hash(event)

        complete_event = {
            **event,
            "hash": event_hash,
        }

        encoded = (
            json.dumps(
                complete_event,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ) + "\n"
        ).encode("utf-8")

        fd = os.open(
            str(LOG_FILE),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )

        try:
            remaining = memoryview(encoded)

            while remaining:
                written = os.write(fd, remaining)

                if written <= 0:
                    raise OSError("Incomplete log write")

                remaining = remaining[written:]

            os.fsync(fd)

        finally:
            os.close(fd)

        return event_hash


# ==================================================
# Safe direct execution: no production writes
# ==================================================

if __name__ == "__main__":
    print("AOUN Cyber Shield Logger")
    print("Chain file:", LOG_FILE)
    print("CHAIN STATUS:", "VALID" if verify_log() else "INVALID")
    print("No event was written.")
