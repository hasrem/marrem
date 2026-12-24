#!/usr/bin/env python3

import json
import os
import re
import stat
import tempfile

from pathlib import Path
import logger


BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = logger.LOG_FILE
ANCHOR_DIR = BASE_DIR / "anchors"
ANCHOR_FILE = ANCHOR_DIR / "chain_anchor.json"

EXPECTED_LOG = "logs/security_events_chain.jsonl"
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")



_PINNED_IDENTITY = None
def _pin_check():
    global _PINNED_IDENTITY
    st = os.lstat(ANCHOR_FILE)
    ident = (st.st_dev, st.st_ino)
    if _PINNED_IDENTITY is None:
        _PINNED_IDENTITY = ident
    elif ident != _PINNED_IDENTITY:
        raise ValueError("anchor identity changed")

def read_anchor():
    _pin_check()
    directory_info = ANCHOR_DIR.lstat()

    if not stat.S_ISDIR(directory_info.st_mode):
        raise ValueError("Anchor directory is not a real directory")

    if stat.S_IMODE(directory_info.st_mode) & 0o077:
        raise PermissionError("Anchor directory permissions are too broad")

    info = ANCHOR_FILE.lstat()

    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Anchor is not a regular file")

    if stat.S_IMODE(info.st_mode) & 0o077:
        raise PermissionError("Anchor permissions are too broad")

    raw = ANCHOR_FILE.read_bytes()

    anchor = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    fields = {"version", "log_file", "event_count", "last_hash"}

    if not isinstance(anchor, dict) or set(anchor) != fields:
        raise ValueError("Invalid anchor structure")

    if (
        isinstance(anchor["version"], bool)
        or not isinstance(anchor["version"], int)
        or anchor["version"] != 1
    ):
        raise ValueError("Unsupported anchor version")

    if anchor["log_file"] != EXPECTED_LOG:
        raise ValueError("Anchor belongs to another log")

    count = anchor["event_count"]

    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise ValueError("Invalid anchored event count")

    digest = anchor["last_hash"]

    if not isinstance(digest, str) or not HASH_PATTERN.fullmatch(digest):
        raise ValueError("Invalid anchored hash")

    return anchor, raw


def read_verified_events():
    if not logger._verify_log_unlocked(LOG_FILE):
        raise ValueError("Production hash chain is invalid")

    raw = LOG_FILE.read_bytes()

    if not raw or not raw.endswith(b"\n"):
        raise ValueError("Invalid or empty production log")

    events = []

    for number, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        event = json.loads(
            line,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )

        if not isinstance(event, dict):
            raise ValueError(f"Invalid event at line {number}")

        events.append(event)

    if not events:
        raise ValueError("Production log is empty")

    return events


class AnchorDurabilityUnconfirmed(RuntimeError):
    """The anchor was replaced, but directory durability was not confirmed."""


def atomic_write_anchor(anchor, old_raw):
    directory_info = ANCHOR_DIR.lstat()

    if not stat.S_ISDIR(directory_info.st_mode):
        raise ValueError("Anchor directory is not a real directory")

    if stat.S_IMODE(directory_info.st_mode) & 0o077:
        raise PermissionError("Anchor directory permissions are too broad")

    # Refuse to overwrite an anchor changed outside this operation.
    if ANCHOR_FILE.read_bytes() != old_raw:
        raise RuntimeError("Anchor changed during update")

    data = (
        json.dumps(anchor, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")

    fd, temporary_name = tempfile.mkstemp(
        prefix=".chain_anchor_",
        suffix=".tmp",
        dir=str(ANCHOR_DIR),
    )

    replaced = False

    try:
        os.fchmod(fd, 0o600)

        with os.fdopen(fd, "wb") as temporary:
            temporary.write(data)
            temporary.flush()
            os.fsync(temporary.fileno())

        if ANCHOR_FILE.read_bytes() != old_raw:
            raise RuntimeError("Anchor changed before replacement")

        os.replace(temporary_name, ANCHOR_FILE)
        replaced = True

        dir_fd = os.open(str(ANCHOR_DIR), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    except Exception as error:
        if replaced:
            raise AnchorDurabilityUnconfirmed(
                "Anchor was replaced, but directory fsync/close "
                f"was not confirmed: {error}"
            ) from error

        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def advance_anchor():
    if not ANCHOR_FILE.is_file():
        raise FileNotFoundError("Existing production anchor is required")

    with logger._exclusive_lock():
        old_anchor, old_raw = read_anchor()
        events = read_verified_events()

        old_count = old_anchor["event_count"]
        new_count = len(events)

        if new_count < old_count:
            raise ValueError("Rollback detected: production log is shorter")

        # The previously trusted prefix must remain exactly intact.
        trusted_prefix_hash = events[old_count - 1]["hash"]

        if trusted_prefix_hash != old_anchor["last_hash"]:
            raise ValueError(
                "SECURITY ERROR: Previously anchored history changed"
            )

        new_hash = events[-1]["hash"]

        if new_count == old_count:
            if new_hash != old_anchor["last_hash"]:
                raise ValueError("Anchor hash mismatch")

            print("ANCHOR STATUS: ALREADY CURRENT")
            print("EVENTS:", new_count)
            print("HASH:", new_hash)
            return True

        new_anchor = {
            "version": 1,
            "log_file": EXPECTED_LOG,
            "event_count": new_count,
            "last_hash": new_hash,
        }

        atomic_write_anchor(new_anchor, old_raw)
        _st = os.lstat(ANCHOR_FILE)
        globals().__setitem__('_PINNED_IDENTITY', (_st.st_dev, _st.st_ino))

        print("ANCHOR STATUS: ADVANCED")
        print("PREVIOUS EVENTS:", old_count)
        print("NEW EVENTS:", new_count)
        print("PREVIOUS HASH:", old_anchor["last_hash"])
        print("NEW HASH:", new_hash)
        print("ANCHOR PERMISSIONS:",
              oct(stat.S_IMODE(ANCHOR_FILE.stat().st_mode)))

    return True


if __name__ == "__main__":
    try:
        advance_anchor()
    except AnchorDurabilityUnconfirmed as error:
        print("ANCHOR UPDATE: REPLACED, DURABILITY UNCONFIRMED")
        print("WARNING:", error)
        raise SystemExit(2)
    except Exception as error:
        print("ANCHOR UPDATE: REJECTED")
        print("REASON:", error)
        raise SystemExit(1)
