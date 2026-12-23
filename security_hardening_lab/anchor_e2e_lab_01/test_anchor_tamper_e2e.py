import json
import os
import stat
from pathlib import Path

import logger
import advance_anchor
import verify_integrity


def rejected(callable_obj):
    try:
        result = callable_obj()
        print("RETURN:", repr(result))
        return result is False
    except BaseException as exc:
        print("REJECTED:", type(exc).__name__, str(exc))
        return True


def restore(path, raw, mode):
    path.write_bytes(raw)
    os.chmod(path, mode)


def main():
    print("===== ANCHOR TAMPER E2E TEST =====")

    log_path = Path(logger.LOG_FILE)
    anchor_path = Path(advance_anchor.ANCHOR_FILE)

    if not log_path.is_file() or not anchor_path.is_file():
        raise RuntimeError("STOP: E2E log or anchor is missing")

    original_log = log_path.read_bytes()
    original_anchor = anchor_path.read_bytes()

    log_mode = stat.S_IMODE(log_path.stat().st_mode)
    anchor_mode = stat.S_IMODE(anchor_path.stat().st_mode)

    try:
        # Confirm the original state first.
        initial_result = verify_integrity.verify_chain()
        print("INITIAL VERIFY:", repr(initial_result))

        if initial_result is not True:
            raise AssertionError("Original chain is not verified")

        # Modify the first event without updating its hash.
        lines = original_log.splitlines()
        if len(lines) < 2:
            raise AssertionError("Expected at least two events")

        event = json.loads(lines[0])
        if "description" not in event:
            raise AssertionError("Event has no description field")

        original_description = event["description"]
        event["description"] = original_description + " [TAMPERED]"

        lines[0] = json.dumps(
            event,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()

        tampered_log = b"\n".join(lines) + b"\n"
        log_path.write_bytes(tampered_log)
        os.chmod(log_path, log_mode)

        print("PASS: Test log tampered without hash update")

        # Verification must reject the modified chain.
        verify_rejected = rejected(verify_integrity.verify_chain)

        if not verify_rejected:
            raise AssertionError(
                "verify_chain did not explicitly reject tampered log"
            )

        print("PASS: Tampered chain rejected by verify_chain")

        # Anchor advancement must also reject the modified chain.
        anchor_before_advance = anchor_path.read_bytes()

        advance_rejected = rejected(advance_anchor.advance_anchor)

        if not advance_rejected:
            raise AssertionError(
                "advance_anchor did not explicitly reject tampered log"
            )

        if anchor_path.read_bytes() != anchor_before_advance:
            raise AssertionError(
                "Anchor changed after tampered-log rejection"
            )

        print("PASS: Anchor advancement rejected tampered log")
        print("PASS: Anchor remained unchanged")

    finally:
        # Restore both files even if an assertion or test fails.
        restore(log_path, original_log, log_mode)
        restore(anchor_path, original_anchor, anchor_mode)

        print("PASS: Original log and anchor restored")

    # Confirm restoration.
    final_result = verify_integrity.verify_chain()
    print("RESTORED VERIFY:", repr(final_result))

    if final_result is not True:
        raise AssertionError("Restored chain failed verification")

    if log_path.read_bytes() != original_log:
        raise AssertionError("Original log restoration mismatch")

    if anchor_path.read_bytes() != original_anchor:
        raise AssertionError("Original anchor restoration mismatch")

    print("PASS: Original chain and anchor verified")
    print("===== TAMPER E2E SUMMARY =====")
    print("ANCHOR TAMPER E2E TEST: PASS")


if __name__ == "__main__":
    main()
