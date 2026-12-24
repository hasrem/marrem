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
import os
import stat
from pathlib import Path

import logger
import advance_anchor
import verify_integrity


def must_reject(callable_obj, name):
    try:
        result = callable_obj()
        print(name, "RETURN:", repr(result))

        if result is False:
            return True

        raise AssertionError(
            name + " accepted replaced anchor identity"
        )

    except (ValueError, OSError) as exc:
        print(name, "REJECTED:", type(exc).__name__, str(exc))
        return True


def main():
    print("===== ANCHOR IDENTITY REPLACEMENT E2E =====")

    log_path = Path(logger.LOG_FILE)
    anchor_path = Path(advance_anchor.ANCHOR_FILE)

    if not log_path.is_file() or not anchor_path.is_file():
        raise RuntimeError("STOP: E2E log or anchor is missing")

    original_log = log_path.read_bytes()
    original_anchor = anchor_path.read_bytes()
    original_stat = anchor_path.stat()
    original_mode = stat.S_IMODE(original_stat.st_mode)

    replacement_path = anchor_path.with_name(
        anchor_path.name + ".identity_replacement_test"
    )

    if replacement_path.exists() or replacement_path.is_symlink():
        raise RuntimeError(
            "STOP: Replacement test path already exists"
        )

    replacement_created = False

    try:
        initial = verify_integrity.verify_chain()
        print("INITIAL VERIFY:", repr(initial))

        if initial is not True:
            raise AssertionError("Original chain is not verified")

        print("PASS: Original chain verified")

        # Create a separate regular file with identical valid anchor bytes.
        fd = os.open(
            str(replacement_path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )

        replacement_created = True

        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(original_anchor)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            raise

        os.chmod(replacement_path, original_mode)

        replacement_stat = replacement_path.stat()

        if (
            replacement_stat.st_dev == original_stat.st_dev
            and replacement_stat.st_ino == original_stat.st_ino
        ):
            raise AssertionError(
                "Replacement unexpectedly has original inode"
            )

        print("PASS: Separate replacement file created")
        print("PASS: Replacement content matches original anchor")
        print("ORIGINAL INODE:", original_stat.st_ino)
        print("REPLACEMENT INODE:", replacement_stat.st_ino)

        # Replace the anchor pathname with the separate valid file.
        os.replace(replacement_path, anchor_path)
        replacement_created = False

        current_stat = anchor_path.stat()

        if current_stat.st_ino != replacement_stat.st_ino:
            raise AssertionError(
                "Anchor pathname does not reference replacement inode"
            )

        print("PASS: Anchor pathname now references replacement inode")

        # The verifier should reject the changed file identity.
        verify_rejected = must_reject(
            verify_integrity.verify_chain,
            "VERIFY"
        )

        if not verify_rejected:
            raise AssertionError(
                "verify_chain accepted replaced anchor identity"
            )

        print("PASS: verify_chain rejected replacement identity")

        # Advancement must not silently accept or repair the replacement.
        replacement_bytes_before = anchor_path.read_bytes()
        replacement_inode_before = anchor_path.stat().st_ino

        advance_rejected = must_reject(
            advance_anchor.advance_anchor,
            "ADVANCE"
        )

        if not advance_rejected:
            raise AssertionError(
                "advance_anchor accepted replaced anchor identity"
            )

        if anchor_path.read_bytes() != replacement_bytes_before:
            raise AssertionError(
                "Replacement anchor bytes unexpectedly changed"
            )

        if anchor_path.stat().st_ino != replacement_inode_before:
            raise AssertionError(
                "Replacement anchor identity unexpectedly changed"
            )

        print("PASS: advance_anchor rejected replacement identity")
        print("PASS: Replacement anchor remained unchanged")

        if log_path.read_bytes() != original_log:
            raise AssertionError("Production log changed")

        print("PASS: Production log remained unchanged")

    finally:
        # Restore the original anchor bytes and permissions.
        if replacement_created and (
            replacement_path.exists() or replacement_path.is_symlink()
        ):
            replacement_path.unlink()

        restore_tmp = anchor_path.with_name(
            anchor_path.name + ".restore_identity_test"
        )

        if restore_tmp.exists() or restore_tmp.is_symlink():
            restore_tmp.unlink()

        fd = os.open(
            str(restore_tmp),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )

        with os.fdopen(fd, "wb") as stream:
            stream.write(original_anchor)
            stream.flush()
            os.fsync(stream.fileno())

        os.chmod(restore_tmp, original_mode)
        os.replace(restore_tmp, anchor_path)

        print("PASS: Original anchor content restored")

    import advance_anchor as _aa; _aa._PINNED_IDENTITY = None  # operator restore + restart
    final_result = verify_integrity.verify_chain()
    print("RESTORED VERIFY:", repr(final_result))

    if final_result is not True:
        raise AssertionError("Restored chain failed verification")

    if log_path.read_bytes() != original_log:
        raise AssertionError("Original log restoration mismatch")

    if anchor_path.read_bytes() != original_anchor:
        raise AssertionError("Original anchor restoration mismatch")

    print("PASS: Original bytes restored and verified")
    print("===== IDENTITY REPLACEMENT SUMMARY =====")
    print("ANCHOR IDENTITY REPLACEMENT E2E: PASS")


if __name__ == "__main__":
    main()
