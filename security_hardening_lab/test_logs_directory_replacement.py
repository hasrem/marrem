#!/usr/bin/env python3

import os
import fcntl
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    logs = root / "logs"
    logs.mkdir()

    old_fd = os.open(
        str(logs),
        os.O_RDONLY | os.O_DIRECTORY
    )

    fcntl.flock(old_fd, fcntl.LOCK_EX)

    moved = root / "logs_old"
    os.rename(logs, moved)
    logs.mkdir()

    new_fd = os.open(
        str(logs),
        os.O_RDONLY | os.O_DIRECTORY
    )

    try:
        fcntl.flock(
            new_fd,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )
        print(
            "CONFIRMED GAP: Replacement logs directory "
            "acquired an independent lock"
        )
    except BlockingIOError:
        print("PASS: Replacement directory lock remained blocked")

    finally:
        os.close(new_fd)
        fcntl.flock(old_fd, fcntl.LOCK_UN)
        os.close(old_fd)

print("RESULT: Directory replacement test completed")
