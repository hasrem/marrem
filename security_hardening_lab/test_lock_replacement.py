import os
import fcntl
import shutil
import tempfile
import importlib.util
from pathlib import Path

source = Path("logger.py").resolve()
temp = tempfile.TemporaryDirectory()
root = Path(temp.name)
target = root / "logger.py"

shutil.copy2(source, target)

spec = importlib.util.spec_from_file_location(
    "lock_replacement_test",
    target,
)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

new_fd = None

try:
    try:
        with m._exclusive_lock() as dir_fd:
            old_path = root / "logs" / "old.lock"

            os.replace(m.LOCK_FILE, old_path)

            new_fd = os.open(
                m.LOCK_FILE,
                os.O_CREAT | os.O_EXCL | os.O_RDWR,
                0o600,
            )

            try:
                fcntl.flock(
                    new_fd,
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
                print(
                    "CONFIRMED GAP: Replacement lock acquired "
                    "while original lock was held"
                )
            except BlockingIOError:
                print("PASS: Replacement lock remained blocked")

    except OSError as exc:
        print("Identity change detected:", repr(exc))

finally:
    if new_fd is not None:
        os.close(new_fd)
    temp.cleanup()
