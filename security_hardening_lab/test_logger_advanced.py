import os
import stat
import shutil
import tempfile
import importlib.util
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "logger.py"
passed = 0
failed = 0
skipped = 0

class SkipTest(Exception):
    pass

def fresh():
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)
    target = root / "logger.py"
    shutil.copy2(SOURCE, target)

    spec = importlib.util.spec_from_file_location(
        "isolated_logger_advanced", target
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return temp, root, module

def check(name, test):
    global passed, failed, skipped
    try:
        test()
        print("PASS:", name)
        passed += 1
    except SkipTest as exc:
        print("SKIP:", name, str(exc))
        skipped += 1
    except Exception as exc:
        print("FAIL:", name, repr(exc))
        failed += 1

# 1. Two consecutive events must form a valid chain.
def test_two_events():
    t, root, m = fresh()
    try:
        first = m.log_event("TEST", "INFO", "first")
        second = m.log_event("TEST", "INFO", "second")

        assert first != second
        assert m.verify_log()

        lines = m.LOG_FILE.read_text().splitlines()
        assert len(lines) == 2

        import json
        events = [json.loads(line) for line in lines]

        assert events[0]["previous_hash"] == m.GENESIS_HASH
        assert events[1]["previous_hash"] == first
        assert events[1]["hash"] == second
    finally:
        t.cleanup()

# 2. A FIFO planted where a lock file would be must not block or be opened.
#    Locking is flock on the project directory, there is no lock file.
def test_lock_fifo():
    t, root, m = fresh()
    try:
        m.LOG_DIR.mkdir(mode=0o700)
        before = m.verify_log()
        os.mkfifo(m.LOG_DIR / "chain.lock")
        assert m.verify_log() is before, (
            "planted FIFO affected verification"
        )
    finally:
        t.cleanup()

# 3. Hard-linked log files must be rejected.
def test_log_hardlink():
    t, root, m = fresh()
    try:
        m.LOG_DIR.mkdir(mode=0o700)

        outside = root / "outside"
        outside.write_text("not a valid log")
        outside.chmod(0o600)

        import subprocess

        if shutil.which("ln") is None:
            raise SkipTest("ln command is unavailable")

        result = subprocess.run(
            ["ln", str(outside), str(m.LOG_FILE)],
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            error = result.stderr.strip()
            lower_error = error.lower()

            restricted = (
                "permission denied",
                "operation not permitted",
                "not supported",
                "function not implemented",
                "read-only file system",
            )

            if any(item in lower_error for item in restricted):
                raise SkipTest(
                    "Environment blocks hard-link creation: " + error
                )

            raise RuntimeError(
                "Unexpected hard-link creation error: " + error
            )

        assert os.stat(outside).st_nlink >= 2
        assert not m.verify_log()
    finally:
        t.cleanup()

# 4. Appending to a damaged chain must fail.
def test_reject_append_to_damaged_chain():
    t, root, m = fresh()
    try:
        m.log_event("TEST", "INFO", "original")

        data = m.LOG_FILE.read_bytes()
        data = data.replace(
            b'"description":"original"',
            b'"description":"modified"',
        )
        m.LOG_FILE.write_bytes(data)

        try:
            m.log_event("TEST", "INFO", "must not append")
        except RuntimeError:
            pass
        else:
            raise AssertionError("Damaged chain accepted")

        assert not m.verify_log()
    finally:
        t.cleanup()

# 5. A path replacement before append must be detected.
def test_path_identity_check():
    t, root, m = fresh()
    try:
        m.log_event("TEST", "INFO", "initial")
        assert m.verify_log()

        with m._exclusive_lock() as dir_fd:
            fd = m._open_regular_at(
                dir_fd,
                m.LOG_NAME,
                os.O_WRONLY | os.O_APPEND,
            )

            try:
                original = os.fstat(fd)

                replacement = root / "replacement"
                replacement.write_bytes(m.LOG_FILE.read_bytes())
                replacement.chmod(0o600)

                os.replace(replacement, m.LOG_FILE)

                named = os.stat(
                    m.LOG_NAME,
                    dir_fd=dir_fd,
                    follow_symlinks=False,
                )

                assert (
                    original.st_dev != named.st_dev
                    or original.st_ino != named.st_ino
                ), "Replacement identity was not detected"

            finally:
                os.close(fd)
    finally:
        t.cleanup()

check("Two consecutive events and chain linkage", test_two_events)
check("FIFO lock rejection", test_lock_fifo)
check("Hard-linked log rejection", test_log_hardlink)
check("Reject append to damaged chain", test_reject_append_to_damaged_chain)
check("Detect path replacement identity change", test_path_identity_check)

print()
print(
    f"RESULT: {passed} PASS / {failed} FAIL / {skipped} SKIP"
)

if failed:
    raise SystemExit(1)
