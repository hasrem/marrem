from pathlib import Path

p = Path("logger.py")
s = p.read_text()

def replace_between(source, start, end, replacement):
    a = source.find(start)
    if a < 0:
        raise RuntimeError(f"Start marker missing: {start}")
    b = source.find(end, a)
    if b < 0:
        raise RuntimeError(f"End marker missing: {end}")
    return source[:a] + replacement + "\n\n" + source[b:]

new_open = '''def _open_log_directory(create=False, base_fd=None):
    own_base = base_fd is None

    if own_base:
        base_fd = os.open(str(BASE_DIR), DIR_FLAGS)

    try:
        base_info = os.fstat(base_fd)

        if not stat.S_ISDIR(base_info.st_mode):
            raise OSError("Base path is not a directory")

        try:
            dir_fd = os.open(
                LOG_DIR.name,
                DIR_FLAGS,
                dir_fd=base_fd,
            )
        except FileNotFoundError:
            if not create:
                return None

            os.mkdir(LOG_DIR.name, 0o700, dir_fd=base_fd)
            os.fsync(base_fd)

            dir_fd = os.open(
                LOG_DIR.name,
                DIR_FLAGS,
                dir_fd=base_fd,
            )

        try:
            info = os.fstat(dir_fd)

            if not stat.S_ISDIR(info.st_mode):
                raise OSError("Log path is not a directory")

            if info.st_uid != os.geteuid():
                raise PermissionError("Unexpected log directory owner")

            if stat.S_IMODE(info.st_mode) & 0o077:
                raise PermissionError("Log directory permissions too broad")

            return dir_fd

        except BaseException:
            os.close(dir_fd)
            raise

    finally:
        if own_base:
            os.close(base_fd)
'''

new_assert = '''def _assert_log_directory_identity(dir_fd, base_fd=None):
    own_base = base_fd is None

    if own_base:
        base_fd = os.open(str(BASE_DIR), DIR_FLAGS)

    try:
        actual = os.fstat(dir_fd)
        named = os.stat(
            LOG_DIR.name,
            dir_fd=base_fd,
            follow_symlinks=False,
        )

        if not stat.S_ISDIR(named.st_mode):
            raise OSError("Log directory path is not a directory")

        if (
            actual.st_dev != named.st_dev
            or actual.st_ino != named.st_ino
        ):
            raise OSError("Log directory identity changed")

        if actual.st_uid != os.geteuid():
            raise PermissionError("Unexpected log directory owner")

        if stat.S_IMODE(actual.st_mode) & 0o077:
            raise PermissionError("Log directory permissions too broad")

    finally:
        if own_base:
            os.close(base_fd)
'''

new_lock = '''@contextmanager
def _exclusive_lock():
    """
    Serialize logger operations using the parent directory inode.
    The project directory is opened relative to that locked descriptor.
    """

    parent_fd = None
    base_fd = None
    dir_fd = None
    locked = False

    try:
        parent_fd = os.open(str(BASE_DIR.parent), DIR_FLAGS)

        parent_info = os.fstat(parent_fd)

        if not stat.S_ISDIR(parent_info.st_mode):
            raise OSError("Parent path is not a directory")

        if parent_info.st_uid != os.geteuid():
            raise PermissionError("Unexpected parent directory owner")

        if stat.S_IMODE(parent_info.st_mode) & 0o022:
            raise PermissionError("Parent directory is writable by others")

        fcntl.flock(parent_fd, fcntl.LOCK_EX)
        locked = True

        base_fd = os.open(
            BASE_DIR.name,
            DIR_FLAGS,
            dir_fd=parent_fd,
        )

        base_info = os.fstat(base_fd)
        named_base = os.stat(
            BASE_DIR.name,
            dir_fd=parent_fd,
            follow_symlinks=False,
        )

        if not stat.S_ISDIR(base_info.st_mode):
            raise OSError("Base path is not a directory")

        if not stat.S_ISDIR(named_base.st_mode):
            raise OSError("Project path is not a directory")

        if (
            base_info.st_dev != named_base.st_dev
            or base_info.st_ino != named_base.st_ino
        ):
            raise OSError("Project directory identity changed")

        if base_info.st_uid != os.geteuid():
            raise PermissionError("Unexpected base directory owner")

        if stat.S_IMODE(base_info.st_mode) & 0o022:
            raise PermissionError("Base directory is writable by others")

        dir_fd = _open_log_directory(create=True, base_fd=base_fd)
        _assert_log_directory_identity(dir_fd, base_fd)

        yield dir_fd

        _assert_log_directory_identity(dir_fd, base_fd)

        named_base = os.stat(
            BASE_DIR.name,
            dir_fd=parent_fd,
            follow_symlinks=False,
        )

        if (
            base_info.st_dev != named_base.st_dev
            or base_info.st_ino != named_base.st_ino
        ):
            raise OSError("Project directory identity changed")

    finally:
        if dir_fd is not None:
            os.close(dir_fd)

        if base_fd is not None:
            os.close(base_fd)

        if parent_fd is not None:
            try:
                if locked:
                    fcntl.flock(parent_fd, fcntl.LOCK_UN)
            finally:
                os.close(parent_fd)
'''

try:
    s = replace_between(
        s,
        "def _open_log_directory(create=False):",
        "def _open_regular_at(",
        new_open,
    )

    s = replace_between(
        s,
        "def _assert_log_directory_identity(",
        "def _assert_lock_identity(",
        new_assert,
    )

    s = replace_between(
        s,
        "@contextmanager\ndef _exclusive_lock():",
        "# ============================================================\n# Public verification",
        new_lock,
    )

    compile(s, str(p), "exec")
    p.write_text(s)
    print("PATCH PASS: Parent-directory lock installed")
    print("PATCH PASS: Python syntax valid")

except Exception as exc:
    print("PATCH FAILED:", repr(exc))
    raise
