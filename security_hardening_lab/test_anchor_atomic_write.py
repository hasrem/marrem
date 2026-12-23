import json
import os
import stat
import tempfile
from pathlib import Path
from unittest.mock import patch

import advance_anchor


def canonical(data):
    return (
        json.dumps(data, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")


def no_temp_files(directory):
    return list(directory.glob(".chain_anchor_*.tmp"))


def expect_error(function, error_type, message_part=None):
    try:
        function()
    except error_type as exc:
        if message_part and message_part not in str(exc):
            raise AssertionError(
                f"Unexpected error message: {exc}"
            )
        return exc

    raise AssertionError(
        f"Expected {error_type.__name__} was not raised"
    )


def run_case(name, test_function):
    original_dir = advance_anchor.ANCHOR_DIR
    original_file = advance_anchor.ANCHOR_FILE

    try:
        with tempfile.TemporaryDirectory(
            prefix="aoun_atomic_"
        ) as tmp:

            directory = Path(tmp) / "anchors"
            directory.mkdir(mode=0o700)

            anchor_file = directory / original_file.name

            old_anchor = {
                "version": 1,
                "log_file": advance_anchor.EXPECTED_LOG,
                "event_count": 1,
                "last_hash": "a" * 64,
            }

            new_anchor = {
                "version": 1,
                "log_file": advance_anchor.EXPECTED_LOG,
                "event_count": 2,
                "last_hash": "b" * 64,
            }

            old_raw = canonical(old_anchor)

            fd = os.open(
                anchor_file,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            try:
                os.write(fd, old_raw)
                os.fsync(fd)
            finally:
                os.close(fd)

            os.chmod(anchor_file, 0o600)

            advance_anchor.ANCHOR_DIR = directory
            advance_anchor.ANCHOR_FILE = anchor_file

            test_function(
                directory,
                anchor_file,
                old_raw,
                old_anchor,
                new_anchor,
            )

            if no_temp_files(directory):
                raise AssertionError("Temporary files were left behind")

        print(f"PASS: {name}")
        return True

    except Exception as exc:
        print(f"FAIL: {name}: {type(exc).__name__}: {exc}")
        return False

    finally:
        advance_anchor.ANCHOR_DIR = original_dir
        advance_anchor.ANCHOR_FILE = original_file


def test_success(directory, path, old_raw, old, new):
    advance_anchor.atomic_write_anchor(new, old_raw)

    expected = canonical(new)

    if path.read_bytes() != expected:
        raise AssertionError("New anchor bytes mismatch")

    mode = stat.S_IMODE(path.stat().st_mode)

    if mode != 0o600:
        raise AssertionError(f"Unexpected permissions: {oct(mode)}")


def test_stale_old_raw(directory, path, old_raw, old, new):
    expect_error(
        lambda: advance_anchor.atomic_write_anchor(
            new, b"stale-anchor-data"
        ),
        RuntimeError,
        "Anchor changed during update",
    )

    if path.read_bytes() != old_raw:
        raise AssertionError("Old anchor was modified")


def test_write_failure(directory, path, old_raw, old, new):
    with patch.object(
        advance_anchor,
        "_write_all",
        side_effect=OSError("Injected write failure"),
    ):
        expect_error(
            lambda: advance_anchor.atomic_write_anchor(new, old_raw),
            OSError,
            "Injected write failure",
        )

    if path.read_bytes() != old_raw:
        raise AssertionError("Old anchor changed after write failure")


def test_temp_fsync_failure(directory, path, old_raw, old, new):
    real_fsync = os.fsync
    calls = 0

    def injected_fsync(fd):
        nonlocal calls
        calls += 1

        if calls == 1:
            raise OSError("Injected temporary file fsync failure")

        return real_fsync(fd)

    with patch.object(
        advance_anchor.os,
        "fsync",
        side_effect=injected_fsync,
    ):
        expect_error(
            lambda: advance_anchor.atomic_write_anchor(new, old_raw),
            OSError,
            "Injected temporary file fsync failure",
        )

    if path.read_bytes() != old_raw:
        raise AssertionError("Old anchor changed after temp fsync failure")


def test_replace_failure(directory, path, old_raw, old, new):
    with patch.object(
        advance_anchor.os,
        "replace",
        side_effect=OSError("Injected replace failure"),
    ):
        expect_error(
            lambda: advance_anchor.atomic_write_anchor(new, old_raw),
            OSError,
            "Injected replace failure",
        )

    if path.read_bytes() != old_raw:
        raise AssertionError("Old anchor changed after replace failure")


def test_directory_fsync_failure(directory, path, old_raw, old, new):
    real_fsync = os.fsync
    calls = 0

    def injected_fsync(fd):
        nonlocal calls
        calls += 1

        if calls == 2:
            raise OSError("Injected directory fsync failure")

        return real_fsync(fd)

    with patch.object(
        advance_anchor.os,
        "fsync",
        side_effect=injected_fsync,
    ):
        expect_error(
            lambda: advance_anchor.atomic_write_anchor(new, old_raw),
            advance_anchor.AnchorDurabilityUnconfirmed,
            "durability or verification was not confirmed",
        )

    if path.read_bytes() != canonical(new):
        raise AssertionError("Expected replaced anchor was not found")


def test_postwrite_verification_failure(
    directory, path, old_raw, old, new
):
    real_reader = advance_anchor._read_anchor_bytes_at
    calls = 0

    def injected_reader(dir_fd):
        nonlocal calls
        calls += 1

        if calls <= 2:
            return old_raw

        return b"incorrect-post-write-data"

    with patch.object(
        advance_anchor,
        "_read_anchor_bytes_at",
        side_effect=injected_reader,
    ):
        expect_error(
            lambda: advance_anchor.atomic_write_anchor(new, old_raw),
            advance_anchor.AnchorDurabilityUnconfirmed,
            "durability or verification was not confirmed",
        )

    if path.read_bytes() != canonical(new):
        raise AssertionError("Replacement did not occur as expected")

    if calls != 3:
        raise AssertionError(f"Unexpected reader call count: {calls}")


def main():
    print("===== ATOMIC ANCHOR WRITE TEST =====")

    tests = [
        ("successful_atomic_update", test_success),
        ("stale_old_raw_rejected", test_stale_old_raw),
        ("write_failure_cleanup", test_write_failure),
        ("temporary_file_fsync_failure", test_temp_fsync_failure),
        ("replace_failure", test_replace_failure),
        ("directory_fsync_failure", test_directory_fsync_failure),
        ("postwrite_verification_failure", test_postwrite_verification_failure),
    ]

    passed = 0
    failed = 0

    for name, function in tests:
        if run_case(name, function):
            passed += 1
        else:
            failed += 1

    print("===== SUMMARY =====")
    print("PASS:", passed)
    print("FAIL:", failed)

    if failed:
        raise SystemExit("ATOMIC ANCHOR WRITE TEST: FAIL")

    print("ATOMIC ANCHOR WRITE TEST: PASS")


if __name__ == "__main__":
    main()
