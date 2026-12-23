from pathlib import Path

path = Path("logger.py")
source = path.read_text()

start = source.find("@contextmanager\ndef _exclusive_lock():")
end_marker = "# ============================================================\n# Public verification"
end = source.find(end_marker, start)

if start < 0 or end < 0:
    raise SystemExit("PATCH ABORTED: Lock section boundaries not found")

replacement = '''@contextmanager
def _exclusive_lock():
    """
    Serialize logger operations using the project directory inode.
    The lock file inside logs is no longer the synchronization primitive.
    """
    base_fd = None
    dir_fd = None
    locked = False

    try:
        base_fd = os.open(str(BASE_DIR), DIR_FLAGS)

        base_info = os.fstat(base_fd)

        if not stat.S_ISDIR(base_info.st_mode):
            raise OSError("Base path is not a directory")

        if base_info.st_uid != os.geteuid():
            raise PermissionError("Unexpected base directory owner")

        if stat.S_IMODE(base_info.st_mode) & 0o022:
            raise PermissionError("Base directory is writable by others")

        fcntl.flock(base_fd, fcntl.LOCK_EX)
        locked = True

        # Open logs only after obtaining the stable project-directory lock.
        dir_fd = _open_log_directory(create=True)
        _assert_log_directory_identity(dir_fd)

        yield dir_fd

        # Detect logs directory replacement during the protected operation.
        _assert_log_directory_identity(dir_fd)

    finally:
        if dir_fd is not None:
            os.close(dir_fd)

        if base_fd is not None:
            try:
                if locked:
                    fcntl.flock(base_fd, fcntl.LOCK_UN)
            finally:
                os.close(base_fd)

'''

updated = source[:start] + replacement + source[end:]
path.write_text(updated)

print("PASS: Project-directory locking patch applied")
