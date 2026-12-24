import os
import stat
import shutil
import tempfile
import importlib.util
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "logger.py"
passed = 0
failed = 0

def fresh():
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)
    target = root / "logger.py"
    shutil.copy2(SOURCE, target)

    spec = importlib.util.spec_from_file_location(
        "isolated_logger", target
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return temp, root, module

def check(name, test):
    global passed, failed
    try:
        test()
        print("PASS:", name)
        passed += 1
    except Exception as exc:
        print("FAIL:", name, repr(exc))
        failed += 1

def test_append():
    t, root, m = fresh()
    try:
        m.log_event("TEST", "INFO", "isolated test")
        assert m.verify_log()
    finally:
        t.cleanup()

def test_tamper():
    t, root, m = fresh()
    try:
        m.log_event("TEST", "INFO", "original")
        data = m.LOG_FILE.read_bytes()
        data = data.replace(b'"description":"original"',
                            b'"description":"tampered"')
        m.LOG_FILE.write_bytes(data)
        assert not m.verify_log()
    finally:
        t.cleanup()

def test_log_symlink():
    t, root, m = fresh()
    try:
        m.LOG_DIR.mkdir(mode=0o700)
        target = root / "outside"
        target.write_text("outside")
        target.chmod(0o600)
        m.LOG_FILE.symlink_to(target)
        assert not m.verify_log()
    finally:
        t.cleanup()

def test_log_fifo():
    t, root, m = fresh()
    try:
        m.LOG_DIR.mkdir(mode=0o700)
        os.mkfifo(m.LOG_FILE)
        assert not m.verify_log()
    finally:
        t.cleanup()

def test_lock_symlink():
    t, root, m = fresh()
    try:
        m.LOG_DIR.mkdir(mode=0o700)
        target = root / "outside"
        target.write_text("outside")
        target.chmod(0o600)
        before = m.verify_log()
        (m.LOG_DIR / "chain.lock").symlink_to(target)
        assert m.verify_log() is before
        assert target.read_text() == "outside"
    finally:
        t.cleanup()

def test_directory_symlink():
    t, root, m = fresh()
    try:
        target = root / "outside_dir"
        target.mkdir(mode=0o700)
        m.LOG_DIR.symlink_to(target)
        assert not m.verify_log()
    finally:
        t.cleanup()

def test_broad_log_permissions():
    t, root, m = fresh()
    try:
        m.log_event("TEST", "INFO", "permission test")
        m.LOG_FILE.chmod(0o644)
        assert not m.verify_log()
    finally:
        t.cleanup()

def test_broad_directory_permissions():
    t, root, m = fresh()
    try:
        m.LOG_DIR.mkdir(mode=0o755)
        m.LOG_DIR.chmod(0o755)
        assert not m.verify_log()
    finally:
        t.cleanup()

check("Append and verify", test_append)
check("Tampering detection", test_tamper)
check("Log symlink rejection", test_log_symlink)
check("FIFO rejection", test_log_fifo)
check("Lock symlink rejection", test_lock_symlink)
check("Directory symlink rejection", test_directory_symlink)
check("Broad log permissions rejection", test_broad_log_permissions)
check("Broad directory permissions rejection", test_broad_directory_permissions)

print()
print(f"RESULT: {passed} PASS / {failed} FAIL")
if failed:
    raise SystemExit(1)
