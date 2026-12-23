import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import advance_anchor


def canonical(data):
    return (
        json.dumps(data, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")


def prepare(directory):
    directory.mkdir(mode=0o700)

    path = directory / advance_anchor.ANCHOR_FILE.name

    old = {
        "version": 1,
        "log_file": advance_anchor.EXPECTED_LOG,
        "event_count": 1,
        "last_hash": "a" * 64,
    }

    new = {
        "version": 1,
        "log_file": advance_anchor.EXPECTED_LOG,
        "event_count": 2,
        "last_hash": "b" * 64,
    }

    old_raw = canonical(old)

    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        os.write(fd, old_raw)
        os.fsync(fd)
    finally:
        os.close(fd)

    os.chmod(path, 0o600)

    return path, old_raw, new


def collision_then_success():
    original_dir = advance_anchor.ANCHOR_DIR
    original_file = advance_anchor.ANCHOR_FILE

    try:
        with tempfile.TemporaryDirectory(
            prefix="aoun_collision_success_"
        ) as tmp:

            directory = Path(tmp) / "anchors"
            path, old_raw, new = prepare(directory)

            advance_anchor.ANCHOR_DIR = directory
            advance_anchor.ANCHOR_FILE = path

            collision = directory / (
                ".chain_anchor_" + "a" * 32 + ".tmp"
            )
            collision_data = b"DO NOT OVERWRITE"

            collision.write_bytes(collision_data)
            os.chmod(collision, 0o600)

            with patch.object(
                advance_anchor.secrets,
                "token_hex",
                side_effect=["a" * 32, "b" * 32],
            ) as mocked:

                advance_anchor.atomic_write_anchor(new, old_raw)

            if mocked.call_count != 2:
                raise AssertionError("Expected exactly two name attempts")

            if collision.read_bytes() != collision_data:
                raise AssertionError("Collision file was modified")

            if path.read_bytes() != canonical(new):
                raise AssertionError("Anchor update failed")

            remaining = list(directory.glob(".chain_anchor_*.tmp"))

            if remaining != [collision]:
                raise AssertionError(
                    f"Unexpected temporary files: {remaining}"
                )

        print("PASS: collision followed by successful retry")

    finally:
        advance_anchor.ANCHOR_DIR = original_dir
        advance_anchor.ANCHOR_FILE = original_file


def ten_collisions():
    original_dir = advance_anchor.ANCHOR_DIR
    original_file = advance_anchor.ANCHOR_FILE

    try:
        with tempfile.TemporaryDirectory(
            prefix="aoun_collision_exhaustion_"
        ) as tmp:

            directory = Path(tmp) / "anchors"
            path, old_raw, new = prepare(directory)

            advance_anchor.ANCHOR_DIR = directory
            advance_anchor.ANCHOR_FILE = path

            collision = directory / (
                ".chain_anchor_" + "c" * 32 + ".tmp"
            )
            collision_data = b"PROTECTED COLLISION FILE"

            collision.write_bytes(collision_data)
            os.chmod(collision, 0o600)

            with patch.object(
                advance_anchor.secrets,
                "token_hex",
                side_effect=["c" * 32] * 10,
            ) as mocked:

                try:
                    advance_anchor.atomic_write_anchor(new, old_raw)
                except FileExistsError as exc:
                    if "Could not create unique anchor temp file" not in str(exc):
                        raise AssertionError(
                            f"Unexpected error message: {exc}"
                        )
                else:
                    raise AssertionError(
                        "Expected FileExistsError after 10 collisions"
                    )

            if mocked.call_count != 10:
                raise AssertionError(
                    f"Expected 10 attempts, got {mocked.call_count}"
                )

            if path.read_bytes() != old_raw:
                raise AssertionError("Original anchor was modified")

            if collision.read_bytes() != collision_data:
                raise AssertionError("Collision file was modified")

            remaining = list(directory.glob(".chain_anchor_*.tmp"))

            if remaining != [collision]:
                raise AssertionError(
                    f"Unexpected temporary files: {remaining}"
                )

        print("PASS: ten collisions rejected without overwrite")

    finally:
        advance_anchor.ANCHOR_DIR = original_dir
        advance_anchor.ANCHOR_FILE = original_file


def main():
    print("===== ANCHOR TEMP NAME COLLISION TEST =====")

    passed = 0
    failed = 0

    for test in (collision_then_success, ten_collisions):
        try:
            test()
            passed += 1
        except Exception as exc:
            print(f"FAIL: {type(exc).__name__}: {exc}")
            failed += 1

    print("===== SUMMARY =====")
    print("PASS:", passed)
    print("FAIL:", failed)

    if failed:
        raise SystemExit("ANCHOR COLLISION TEST: FAIL")

    print("ANCHOR COLLISION TEST: PASS")


if __name__ == "__main__":
    main()
