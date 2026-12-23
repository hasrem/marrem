#!/usr/bin/env python3

import json
import re
import stat
import sys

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


def read_anchor():
    from advance_anchor import read_anchor as read_anchor_fd

    anchor, _raw = read_anchor_fd()
    return anchor



def verify_chain():
    # Keep log and anchor verification under the same exclusive lock.
    with logger._exclusive_lock() as dir_fd:

        raw = logger._read_verified_log_unlocked(
            LOG_FILE,
            dir_fd,
        )

        if not raw:
            raise ValueError("Production hash chain is invalid")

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

        anchor = read_anchor()

        event_count = len(events)
        last_hash = events[-1]["hash"]

        print("EVENTS:", event_count)
        print("CALCULATED HASH:", last_hash)
        print("ANCHORED EVENTS:", anchor["event_count"])
        print("ANCHORED HASH:", anchor["last_hash"])

        if event_count != anchor["event_count"]:
            raise ValueError("Event count does not match anchor")

        if last_hash != anchor["last_hash"]:
            raise ValueError("Last hash does not match anchor")

        print("RESULT: PASS - Production chain matches anchor")
        return True


if __name__ == "__main__":
    try:
        verify_chain()
    except Exception as error:
        print("RESULT: FAIL")
        print("REASON:", error)
        sys.exit(1)
