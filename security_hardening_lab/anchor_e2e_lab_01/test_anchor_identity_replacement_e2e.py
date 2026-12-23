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
