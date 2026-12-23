import os
import stat
from pathlib import Path

import logger
import advance_anchor
import verify_integrity


def must_reject_corruption(callable_obj, name):
    try:
        result = callable_obj()
        print(name, "RETURN:", repr(result))

        if result is False:
            return True

        raise AssertionError(
            name + " accepted a corrupted anchor"
        )

    except (ValueError, OSError) as exc:
        print(name, "REJECTED:", type(exc).__name__, str(exc))
        return True


def main():
    print("===== ANCHOR CORRUPTION E2E TEST =====")

    log_path = Path(logger.LOG_FILE)
    anchor_path = Path(advance_anchor.ANCHOR_FILE)

    if not log_path.is_file() or not anchor_path.is_file():
        raise RuntimeError("STOP: E2E log or anchor is missing")

    original_log = log_path.read_bytes()
    original_anchor = anchor_path.read_bytes()

    log_mode = stat.S_IMODE(log_path.stat().st_mode)
    anchor_mode = stat.S_IMODE(anchor_path.stat().st_mode)

    try:
        initial = verify_integrity.verify_chain()
        print("INITIAL VERIFY:", repr(initial))

        if initial is not True:
            raise AssertionError("Original chain is not verified")

        print("PASS: Original chain and anchor verified")

        # Corrupt anchor JSON while leaving the log untouched.
        corrupted_anchor = b'{"version":'
        anchor_path.write_bytes(corrupted_anchor)
        os.chmod(anchor_path, anchor_mode)

        print("PASS: Anchor JSON corrupted")
        print("PASS: Production log left unchanged")

        verify_rejected = must_reject_corruption(
            verify_integrity.verify_chain,
            "VERIFY"
        )

        if not verify_rejected:
            raise AssertionError(
                "verify_chain accepted corrupted anchor"
            )

        if log_path.read_bytes() != original_log:
            raise AssertionError(
                "Log changed during verification"
            )

        if anchor_path.read_bytes() != corrupted_anchor:
            raise AssertionError(
                "Corrupted anchor was unexpectedly replaced"
            )

        print("PASS: verify_chain rejected corrupted anchor")
        print("PASS: Log and corrupted anchor remained unchanged")

        advance_rejected = must_reject_corruption(
            advance_anchor.advance_anchor,
            "ADVANCE"
        )

        if not advance_rejected:
            raise AssertionError(
                "advance_anchor accepted corrupted anchor"
            )

        if log_path.read_bytes() != original_log:
            raise AssertionError(
                "Log changed during anchor advancement"
            )

        if anchor_path.read_bytes() != corrupted_anchor:
            raise AssertionError(
                "advance_anchor replaced corrupted anchor"
            )

        print("PASS: advance_anchor rejected corrupted anchor")
        print("PASS: No automatic anchor replacement")

    finally:
        log_path.write_bytes(original_log)
        os.chmod(log_path, log_mode)

        anchor_path.write_bytes(original_anchor)
        os.chmod(anchor_path, anchor_mode)

        print("PASS: Original log and anchor restored")

    final_result = verify_integrity.verify_chain()
    print("RESTORED VERIFY:", repr(final_result))

    if final_result is not True:
        raise AssertionError("Restored chain failed verification")

    if log_path.read_bytes() != original_log:
        raise AssertionError("Original log restoration mismatch")

    if anchor_path.read_bytes() != original_anchor:
        raise AssertionError("Original anchor restoration mismatch")

    print("PASS: Original bytes restored and verified")
    print("===== CORRUPTION E2E SUMMARY =====")
    print("ANCHOR CORRUPTION E2E TEST: PASS")


if __name__ == "__main__":
    main()
