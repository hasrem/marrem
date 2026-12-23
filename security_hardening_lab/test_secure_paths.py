import os
import stat
import tempfile
from pathlib import Path

def secure_open(path, flags, mode=0o600):
    path = Path(path)

    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("O_NOFOLLOW is unavailable")

    fd = os.open(
        str(path),
        flags | os.O_NOFOLLOW | os.O_NONBLOCK,
        mode,
    )

    try:
        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Not a regular file")

        return fd
    except BaseException:
        os.close(fd)
        raise

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)

    regular = root / "regular.log"
    regular.write_text("test\n", encoding="utf-8")

    fd = secure_open(regular, os.O_RDONLY)
    os.close(fd)
    print("PASS: regular file accepted")

    target = root / "target.log"
    target.write_text("test\n", encoding="utf-8")

    link = root / "link.log"
    link.symlink_to(target)

    try:
        secure_open(link, os.O_RDONLY)
    except OSError:
        print("PASS: symbolic link rejected")
    else:
        raise AssertionError("Symbolic link was accepted")

    try:
        secure_open(root, os.O_RDONLY | os.O_DIRECTORY)
    except ValueError:
        print("PASS: directory rejected as regular file")
    else:
        raise AssertionError("Directory was accepted")

print("ALL SECURE PATH TESTS PASSED")
