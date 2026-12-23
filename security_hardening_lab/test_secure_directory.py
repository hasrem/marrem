import os
import stat
import tempfile
from pathlib import Path

def secure_open_directory(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(str(path), flags)

    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise ValueError("Not a directory")
        return fd
    except BaseException:
        os.close(fd)
        raise

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    real_dir = root / "logs"
    real_dir.mkdir()

    fd = secure_open_directory(real_dir)
    os.close(fd)
    print("PASS: real directory accepted")

    link = root / "logs_link"
    link.symlink_to(real_dir, target_is_directory=True)

    try:
        secure_open_directory(link)
    except OSError:
        print("PASS: directory symlink rejected")
    else:
        raise AssertionError("Directory symlink was accepted")

print("ALL DIRECTORY TESTS PASSED")
