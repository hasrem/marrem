import os, fcntl, shutil, tempfile, importlib.util
from pathlib import Path

source = Path(__file__).resolve().parent.parent / "logger.py"
temp = tempfile.TemporaryDirectory()
root = Path(temp.name)
target = root / "logger.py"
shutil.copy2(source, target)
spec = importlib.util.spec_from_file_location("lock_replacement_test", target)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

try:
    with m._exclusive_lock():
        fd = os.open(m.BASE_DIR.parent, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raise SystemExit("FAIL: second lock acquired while first held")
        except BlockingIOError:
            print("PASS: directory lock remained blocked")
        finally:
            os.close(fd)
finally:
    temp.cleanup()
