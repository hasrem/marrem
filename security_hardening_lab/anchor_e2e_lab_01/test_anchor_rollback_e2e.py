import os as _os, shutil as _sh, subprocess as _sp, sys as _sys, tempfile as _tf
from pathlib import Path as _P
if not _os.environ.get("AOUN_ISOLATED"):
    _src = _P(__file__).resolve().parent
    with _tf.TemporaryDirectory() as _td:
        for _f in _src.glob("*.py"):
            _sh.copy2(_f, _P(_td) / _f.name)
        _sp.run([_sys.executable, str(_P(_td) / "test_anchor_e2e.py")], cwd=_td, env={**_os.environ, "AOUN_ISOLATED": "1"}, capture_output=True)
        _r = _sp.run([_sys.executable, str(_P(_td) / _P(__file__).name)],
                     cwd=_td, env={**_os.environ, "AOUN_ISOLATED": "1"})
        raise SystemExit(_r.returncode)
import os
import stat
from pathlib import Path

import logger
import advance_anchor
import verify_integrity


def must_reject_rollback(callable_obj, name):
    try:
        result = callable_obj()
        print(name, "RETURN:", repr(result))

        if result is False:
            return True

        raise AssertionError(
            name + " did not reject the rolled-back log"
        )

    except ValueError as exc:
        print(name, "REJECTED:", type(exc).__name__, str(exc))
        return True


def main():
    print("===== ANCHOR ROLLBACK E2E TEST =====")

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

        lines = original_log.splitlines(keepends=True)

        if len(lines) != 2:
            raise AssertionError(
                "Expected exactly two events; got " + str(len(lines))
            )

        print("PASS: Original two-event chain verified")

        # Simulate rollback: restore the log to its first event,
        # while keeping the latest anchor unchanged.
        rolled_back_log = lines[0]

        log_path.write_bytes(rolled_back_log)
        os.chmod(log_path, log_mode)

        print("PASS: Log rolled back to one event")
        print("PASS: Latest anchor left unchanged")

        # The verifier must detect that the log is older than its anchor.
        verify_rejected = must_reject_rollback(
            verify_integrity.verify_chain,
            "VERIFY"
        )

        if not verify_rejected:
            raise AssertionError("Rollback verification was not rejected")

        if anchor_path.read_bytes() != original_anchor:
            raise AssertionError("Anchor changed during verification")

        print("PASS: verify_chain rejected rollback")
        print("PASS: Anchor unchanged after verification")

        # Anchor advancement must not accept or overwrite the newer anchor.
        advance_rejected = must_reject_rollback(
            advance_anchor.advance_anchor,
            "ADVANCE"
        )

        if not advance_rejected:
            raise AssertionError("Anchor advancement accepted rollback")

        if anchor_path.read_bytes() != original_anchor:
            raise AssertionError("Anchor changed after rollback rejection")

        print("PASS: advance_anchor rejected rollback")
        print("PASS: Latest anchor remained unchanged")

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
    print("===== ROLLBACK E2E SUMMARY =====")
    print("ANCHOR ROLLBACK E2E TEST: PASS")


if __name__ == "__main__":
    main()
