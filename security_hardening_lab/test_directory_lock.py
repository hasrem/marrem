#!/usr/bin/env python3

import os
import fcntl
import tempfile
import stat
from pathlib import Path

def read_byte(fd):
    data = os.read(fd, 1)
    if not data:
        raise RuntimeError("Unexpected pipe closure")
    return data

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    logs = root / "logs"
    logs.mkdir()
    lock_path = logs / "security_events_chain.lock"
    lock_path.write_text("original")

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)

    # Parent obtains a lock on the project directory.
    parent_fd = os.open(str(root), flags)
    fcntl.flock(parent_fd, fcntl.LOCK_EX)

    # Replace the ordinary lock file while directory lock is held.
    os.replace(lock_path, logs / "old.lock")
    lock_path.write_text("replacement")

    read_fd, write_fd = os.pipe()
    release_read, release_write = os.pipe()

    pid = os.fork()

    if pid == 0:
        try:
            os.close(read_fd)
            os.close(release_write)

            child_fd = os.open(str(root), flags)

            try:
                fcntl.flock(
                    child_fd,
                    fcntl.LOCK_EX | fcntl.LOCK_NB
                )
                os.write(write_fd, b"F")
            except BlockingIOError:
                os.write(write_fd, b"B")

                # Wait until parent releases its directory lock.
                read_byte(release_read)

                fcntl.flock(child_fd, fcntl.LOCK_EX)
                os.write(write_fd, b"A")

            os.close(child_fd)
        except Exception:
            os.write(write_fd, b"E")
        finally:
            os._exit(0)

    os.close(write_fd)
    os.close(release_read)

    try:
        first = read_byte(read_fd)

        if first == b"B":
            print("PASS: Second process blocked by directory lock")
        elif first == b"F":
            print("FAIL: Second process acquired directory lock")
            raise SystemExit(1)
        else:
            print("FAIL: Child process encountered an error")
            raise SystemExit(1)

        # Release the parent lock.
        fcntl.flock(parent_fd, fcntl.LOCK_UN)
        os.write(release_write, b"R")

        second = read_byte(read_fd)

        if second == b"A":
            print("PASS: Second process acquired lock after release")
        else:
            print("FAIL: Second process did not acquire released lock")
            raise SystemExit(1)

    finally:
        try:
            fcntl.flock(parent_fd, fcntl.LOCK_UN)
        except OSError:
            pass

        os.close(parent_fd)
        os.close(read_fd)
        os.close(release_write)
        os.waitpid(pid, 0)

print("RESULT: Directory lock test completed")
