import json
import os
import tempfile
from pathlib import Path

import advance_anchor


def write_bytes(path, data, mode=0o600):
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        mode,
    )
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)

    os.chmod(path, mode)


def main():
    print("===== ANCHOR FD SECURITY REJECTION TEST =====")

    original_dir = advance_anchor.ANCHOR_DIR
    original_file = advance_anchor.ANCHOR_FILE

    passed = 0
    failed = 0
    skipped = 0

    try:
        with tempfile.TemporaryDirectory(
            prefix="aoun_anchor_reject_"
        ) as tmp:

            def run_test(name, setup, expected_error=None):
                nonlocal passed, failed, skipped

                test_dir = Path(tmp) / name
                test_dir.mkdir(mode=0o700)

                advance_anchor.ANCHOR_DIR = test_dir
                advance_anchor.ANCHOR_FILE = (
                    test_dir / original_file.name
                )

                try:
                    setup(advance_anchor.ANCHOR_FILE)
                    advance_anchor.read_anchor()

                except NotImplementedError as exc:
                    print(f"SKIP: {name}: {exc}")
                    skipped += 1

                except (OSError, ValueError, RuntimeError) as exc:
                    if expected_error and expected_error not in str(exc):
                        print(
                            f"FAIL: {name}: unexpected error: {exc}"
                        )
                        failed += 1
                        return

                    print(
                        f"PASS: {name}: rejected "
                        f"({type(exc).__name__})"
                    )
                    passed += 1

                else:
                    print(
                        f"FAIL: {name}: unsafe anchor was accepted"
                    )
                    failed += 1

            run_test(
                "malformed_json",
                lambda path: write_bytes(path, b'{"version":'),
            )

            duplicate = (
                b'{"version":1,"version":1,'
                b'"log_file":"logs/security_events_chain.jsonl",'
                b'"event_count":1,"last_hash":"'
                + b'a' * 64 + b'"}' + b"\n"
            )

            run_test(
                "duplicate_keys",
                lambda path: write_bytes(path, duplicate),
                "Duplicate JSON key",
            )

            def make_symlink(path):
                target = path.parent / "real_anchor"
                write_bytes(target, b'{}')
                os.symlink(target.name, path)

            run_test(
                "symlink_anchor",
                make_symlink,
            )

            valid_shape = json.dumps(
                {
                    "version": 1,
                    "log_file": advance_anchor.EXPECTED_LOG,
                    "event_count": 1,
                    "last_hash": "a" * 64,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode() + b"\n"

            def make_broad_permissions(path):
                write_bytes(path, valid_shape, 0o644)

                actual_mode = path.stat().st_mode & 0o777
                print(
                    "BROAD PERMISSIONS ACTUAL MODE:",
                    oct(actual_mode),
                )

                if actual_mode != 0o644:
                    raise RuntimeError(
                        "Test setup failed: expected mode 0o644"
                    )

            run_test(
                "broad_permissions",
                make_broad_permissions,
                "Anchor permissions are too broad",
            )

    finally:
        advance_anchor.ANCHOR_DIR = original_dir
        advance_anchor.ANCHOR_FILE = original_file

    print("===== SUMMARY =====")
    print("PASS:", passed)
    print("FAIL:", failed)
    print("SKIP:", skipped)

    if failed:
        raise SystemExit("SECURITY REJECTION TEST: FAIL")

    if passed + skipped != 4:
        raise SystemExit("SECURITY REJECTION TEST: INCOMPLETE")

    if skipped:
        raise SystemExit("SECURITY REJECTION TEST: INCOMPLETE")

    print("SECURITY REJECTION TEST: PASS")


if __name__ == "__main__":
    main()
