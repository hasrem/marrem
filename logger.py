#!/usr/bin/env python3

import os
import json
import hashlib
import fcntl
import re
import stat

from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager

# ============================================================
# AOUN Cyber Shield - Secure Hash Chain Logger
# Hardened descriptor-based file access
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"

LOG_FILE = LOG_DIR / "security_events_chain.jsonl"
LEGACY_LOG_FILE = LOG_DIR / "security_events_legacy.jsonl"

LOG_NAME = LOG_FILE.name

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

DIR_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

FILE_FLAGS = (
    getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

if not getattr(os, "O_NOFOLLOW", 0):
    raise RuntimeError("O_NOFOLLOW is required")

if not getattr(os, "O_DIRECTORY", 0):
    raise RuntimeError("O_DIRECTORY is required")

# ============================================================
# Canonical serialization and hashing
# ============================================================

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


# ============================================================
# Strict JSON parsing
# ============================================================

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


# ============================================================
# Secure directory and file descriptors
# ============================================================

def _open_log_directory(create=False, base_fd=None):
    own_base = base_fd is None

    if own_base:
        base_fd = os.open(str(BASE_DIR), DIR_FLAGS)

    try:
        base_info = os.fstat(base_fd)

        if not stat.S_ISDIR(base_info.st_mode):
            raise OSError("Base path is not a directory")

        try:
            dir_fd = os.open(
                LOG_DIR.name,
                DIR_FLAGS,
                dir_fd=base_fd,
            )
        except FileNotFoundError:
            if not create:
                return None

            os.mkdir(LOG_DIR.name, 0o700, dir_fd=base_fd)
            os.fsync(base_fd)

            dir_fd = os.open(
                LOG_DIR.name,
                DIR_FLAGS,
                dir_fd=base_fd,
            )

        try:
            info = os.fstat(dir_fd)

            if not stat.S_ISDIR(info.st_mode):
                raise OSError("Log path is not a directory")

            if info.st_uid != os.geteuid():
                raise PermissionError("Unexpected log directory owner")

            if stat.S_IMODE(info.st_mode) & 0o077:
                raise PermissionError("Log directory permissions too broad")

            return dir_fd

        except BaseException:
            os.close(dir_fd)
            raise

    finally:
        if own_base:
            os.close(base_fd)


def _open_regular_at(dir_fd, name, flags, mode=0o600):
    fd = os.open(
        name,
        flags | FILE_FLAGS,
        mode,
        dir_fd=dir_fd,
    )

    try:
        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            raise OSError("Target is not a regular file")

        if info.st_nlink != 1:
            raise OSError("Unexpected hard-link count")

        if stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError("File permissions too broad")

        return fd

    except BaseException:
        os.close(fd)
        raise


def _read_fd(fd):
    chunks = []

    while True:
        chunk = os.read(fd, 65536)

        if not chunk:
            break

        chunks.append(chunk)

    return b"".join(chunks)


def _read_log_bytes_unlocked(dir_fd):
    try:
        fd = _open_regular_at(
            dir_fd,
            LOG_NAME,
            os.O_RDONLY,
        )

    except FileNotFoundError:
        return None

    try:
        return _read_fd(fd)

    finally:
        os.close(fd)


# ============================================================
# Internal full-chain verification
# Caller must hold the lock.
# ============================================================


def _read_verified_log_unlocked(path, dir_fd=None):
    """
    Read the log once and verify the exact bytes returned.
    None means missing log.
    False means invalid log.
    Bytes mean verified log content.
    """
    if Path(path) != LOG_FILE:
        return False

    own_dir = dir_fd is None

    try:
        if own_dir:
            try:
                dir_fd = _open_log_directory(create=False)
            except FileNotFoundError:
                return None

            if dir_fd is None:
                return None

        raw = _read_log_bytes_unlocked(dir_fd)

        if raw is None:
            return None

        if not raw:
            return False

        content = raw.decode("utf-8")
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

        return raw

    except (
        OSError,
        UnicodeError,
        ValueError,
        TypeError,
        json.JSONDecodeError,
    ):
        return False

    finally:
        if own_dir and dir_fd is not None:
            os.close(dir_fd)


def _verify_log_unlocked(path, dir_fd=None):
    result = _read_verified_log_unlocked(path, dir_fd)

    # A missing log is valid for the logger's first append.
    return result is None or (
        isinstance(result, bytes) and bool(result)
    )



# ============================================================
# File locking and identity verification
# ============================================================

def _assert_log_directory_identity(dir_fd, base_fd=None):
    own_base = base_fd is None

    if own_base:
        base_fd = os.open(str(BASE_DIR), DIR_FLAGS)

    try:
        actual = os.fstat(dir_fd)
        named = os.stat(
            LOG_DIR.name,
            dir_fd=base_fd,
            follow_symlinks=False,
        )

        if not stat.S_ISDIR(named.st_mode):
            raise OSError("Log directory path is not a directory")

        if (
            actual.st_dev != named.st_dev
            or actual.st_ino != named.st_ino
        ):
            raise OSError("Log directory identity changed")

        if actual.st_uid != os.geteuid():
            raise PermissionError("Unexpected log directory owner")

        if stat.S_IMODE(actual.st_mode) & 0o077:
            raise PermissionError("Log directory permissions too broad")

    finally:
        if own_base:
            os.close(base_fd)




@contextmanager
def _exclusive_lock():
    """
    Serialize logger operations using the parent directory inode.
    The project directory is opened relative to that locked descriptor.
    """

    parent_fd = None
    base_fd = None
    dir_fd = None
    locked = False

    try:
        parent_fd = os.open(str(BASE_DIR.parent), DIR_FLAGS)

        parent_info = os.fstat(parent_fd)

        if not stat.S_ISDIR(parent_info.st_mode):
            raise OSError("Parent path is not a directory")

        if parent_info.st_uid != os.geteuid():
            raise PermissionError("Unexpected parent directory owner")

        if stat.S_IMODE(parent_info.st_mode) & 0o022:
            raise PermissionError("Parent directory is writable by others")

        fcntl.flock(parent_fd, fcntl.LOCK_EX)
        locked = True

        base_fd = os.open(
            BASE_DIR.name,
            DIR_FLAGS,
            dir_fd=parent_fd,
        )

        base_info = os.fstat(base_fd)
        named_base = os.stat(
            BASE_DIR.name,
            dir_fd=parent_fd,
            follow_symlinks=False,
        )

        if not stat.S_ISDIR(base_info.st_mode):
            raise OSError("Base path is not a directory")

        if not stat.S_ISDIR(named_base.st_mode):
            raise OSError("Project path is not a directory")

        if (
            base_info.st_dev != named_base.st_dev
            or base_info.st_ino != named_base.st_ino
        ):
            raise OSError("Project directory identity changed")

        if base_info.st_uid != os.geteuid():
            raise PermissionError("Unexpected base directory owner")

        if stat.S_IMODE(base_info.st_mode) & 0o022:
            raise PermissionError("Base directory is writable by others")

        dir_fd = _open_log_directory(create=True, base_fd=base_fd)
        _assert_log_directory_identity(dir_fd, base_fd)

        yield dir_fd

        _assert_log_directory_identity(dir_fd, base_fd)

        named_base = os.stat(
            BASE_DIR.name,
            dir_fd=parent_fd,
            follow_symlinks=False,
        )

        if (
            base_info.st_dev != named_base.st_dev
            or base_info.st_ino != named_base.st_ino
        ):
            raise OSError("Project directory identity changed")

    finally:
        if dir_fd is not None:
            os.close(dir_fd)

        if base_fd is not None:
            os.close(base_fd)

        if parent_fd is not None:
            try:
                if locked:
                    fcntl.flock(parent_fd, fcntl.LOCK_UN)
            finally:
                os.close(parent_fd)


# ============================================================
# Public verification
# ============================================================

def verify_log():
    try:
        with _exclusive_lock() as dir_fd:
            return _verify_log_unlocked(
                LOG_FILE,
                dir_fd,
            )

    except (OSError, ValueError):
        return False


# ============================================================
# Secure append
# ============================================================

def log_event(event_type, severity, description):
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("Invalid event type")

    if not isinstance(severity, str) or not severity.strip():
        raise ValueError("Invalid severity")

    if not isinstance(description, str):
        raise ValueError("Description must be a string")

    with _exclusive_lock() as dir_fd:

        raw = _read_verified_log_unlocked(
            LOG_FILE,
            dir_fd,
        )

        if raw is False:
            raise RuntimeError(
                "SECURITY ERROR: Existing hash chain is invalid"
            )

        if raw is None:
            raw = b""

        elif not isinstance(raw, bytes):
            raise RuntimeError(
                "SECURITY ERROR: Unexpected log read result"
            )

        previous_hash = GENESIS_HASH

        if raw:
            last_line = raw.decode("utf-8").splitlines()[-1]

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
            canonical_json(complete_event) + b"\n"
        )

        created = False

        try:
            fd = _open_regular_at(
                dir_fd,
                LOG_NAME,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_APPEND,
            )
            created = True

        except FileExistsError:
            fd = _open_regular_at(
                dir_fd,
                LOG_NAME,
                os.O_WRONLY | os.O_APPEND,
            )

        try:
            opened_info = os.fstat(fd)
            named_info = os.stat(
                LOG_NAME,
                dir_fd=dir_fd,
                follow_symlinks=False,
            )

            if not stat.S_ISREG(named_info.st_mode):
                raise OSError("Log path is no longer a regular file")

            if (
                opened_info.st_dev != named_info.st_dev
                or opened_info.st_ino != named_info.st_ino
            ):
                raise OSError("Log file changed before append")

            remaining = memoryview(encoded)

            while remaining:
                written = os.write(fd, remaining)

                if written <= 0:
                    raise OSError("Incomplete log write")

                remaining = remaining[written:]

            os.fsync(fd)

        finally:
            os.close(fd)

        if created:
            os.fsync(dir_fd)

        return event_hash


# ============================================================
# Safe direct execution: no production writes
# ============================================================

if __name__ == "__main__":
    print("AOUN Cyber Shield Logger")
    print("Chain file:", LOG_FILE)
    print("CHAIN STATUS:", "VALID" if verify_log() else "INVALID")
    print("No event was written.")
