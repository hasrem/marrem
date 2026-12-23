import ast
import os
import re
import secrets
import stat
from pathlib import Path

P = Path("advance_anchor.py")

if not P.is_file():
    raise SystemExit("FAIL: advance_anchor.py not found")

source = P.read_text(encoding="utf-8")
tree = ast.parse(source)

targets = {"read_anchor", "atomic_write_anchor", "advance_anchor"}
nodes = {
    n.name: n for n in tree.body
    if isinstance(n, ast.FunctionDef) and n.name in targets
}

if set(nodes) != targets:
    raise SystemExit(
        "FAIL: Expected functions not found: "
        + ", ".join(sorted(targets - set(nodes)))
    )

if "def _open_anchor_directory(" in source:
    raise SystemExit("STOP: Anchor FD helpers already exist")

for required in ("ANCHOR_DIR", "ANCHOR_FILE", "BASE_DIR",
                 "logger", "read_verified_events"):
    if not re.search(rf"\b{required}\b", source):
        raise SystemExit(f"FAIL: Required symbol missing: {required}")

helpers = r'''
# ============================================================
# Anchor file-descriptor security helpers
# ============================================================

def _anchor_directory_flags():
    required = ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC")
    if any(not hasattr(os, name) for name in required):
        raise RuntimeError("Required safe directory-open flags unavailable")

    return (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )


def _open_anchor_directory():
    fd = os.open(str(ANCHOR_DIR), _anchor_directory_flags())

    try:
        info = os.fstat(fd)

        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Anchor directory is not a real directory")

        if info.st_uid != os.getuid():
            raise PermissionError("Unexpected anchor directory owner")

        if stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError("Anchor directory permissions are too broad")

        named = os.stat(ANCHOR_DIR, follow_symlinks=False)

        if not stat.S_ISDIR(named.st_mode):
            raise ValueError("Anchor directory path is not a real directory")

        if (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino):
            raise RuntimeError("Anchor directory identity changed")

        return fd

    except BaseException:
        os.close(fd)
        raise


def _read_anchor_bytes_at(dir_fd):
    flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
        | getattr(os, "O_NONBLOCK", 0)
    )

    fd = os.open(ANCHOR_FILE.name, flags, dir_fd=dir_fd)

    try:
        before = os.fstat(fd)

        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Anchor is not a regular file")

        if before.st_uid != os.getuid():
            raise PermissionError("Unexpected anchor file owner")

        if before.st_nlink != 1:
            raise PermissionError("Anchor hard links are not permitted")

        if stat.S_IMODE(before.st_mode) & 0o077:
            raise PermissionError("Anchor permissions are too broad")

        named = os.stat(
            ANCHOR_FILE.name,
            dir_fd=dir_fd,
            follow_symlinks=False,
        )

        if not stat.S_ISREG(named.st_mode):
            raise ValueError("Anchor path is not a regular file")

        if (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino):
            raise RuntimeError("Anchor file identity changed before read")

        chunks = []
        total = 0

        while True:
            chunk = os.read(fd, 8192)

            if not chunk:
                break

            total += len(chunk)

            if total > 65536:
                raise ValueError("Anchor file exceeds maximum allowed size")

            chunks.append(chunk)

        after = os.fstat(fd)

        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise RuntimeError("Anchor changed during read")

        named_after = os.stat(
            ANCHOR_FILE.name,
            dir_fd=dir_fd,
            follow_symlinks=False,
        )

        if (named_after.st_dev, named_after.st_ino) != (
            after.st_dev, after.st_ino
        ):
            raise RuntimeError("Anchor path identity changed during read")

        return b"".join(chunks)

    finally:
        os.close(fd)


def _write_all(fd, data):
    view = memoryview(data)

    while view:
        written = os.write(fd, view)

        if written <= 0:
            raise OSError("Short write while writing anchor")

        view = view[written:]


'''

new_read = r'''
def read_anchor(dir_fd=None):
    owned_fd = dir_fd is None

    if owned_fd:
        dir_fd = _open_anchor_directory()

    try:
        raw = _read_anchor_bytes_at(dir_fd)

        anchor = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )

        fields = {"version", "log_file", "event_count", "last_hash"}

        if not isinstance(anchor, dict) or set(anchor) != fields:
            raise ValueError("Invalid anchor structure")

        if (
            isinstance(anchor["version"], bool)
            or not isinstance(anchor["version"], int)
            or anchor["version"] != 1
        ):
            raise ValueError("Unsupported anchor version")

        if anchor["log_file"] != EXPECTED_LOG:
            raise ValueError("Anchor belongs to another log")

        count = anchor["event_count"]

        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError("Invalid anchored event count")

        digest = anchor["last_hash"]

        if not isinstance(digest, str) or not HASH_PATTERN.fullmatch(digest):
            raise ValueError("Invalid anchored hash")

        return anchor, raw

    finally:
        if owned_fd:
            os.close(dir_fd)


'''

new_atomic = r'''
def atomic_write_anchor(anchor, old_raw, dir_fd=None):
    owned_fd = dir_fd is None

    if owned_fd:
        dir_fd = _open_anchor_directory()

    temporary_name = None
    replaced = False
    temp_fd = None

    try:
        current_raw = _read_anchor_bytes_at(dir_fd)

        if current_raw != old_raw:
            raise RuntimeError("Anchor changed during update")

        data = (
            json.dumps(anchor, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("utf-8")

        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
        )

        for _ in range(10):
            candidate = ".chain_anchor_" + secrets.token_hex(16) + ".tmp"

            try:
                temp_fd = os.open(
                    candidate,
                    flags,
                    0o600,
                    dir_fd=dir_fd,
                )
                temporary_name = candidate
                break
            except FileExistsError:
                continue

        if temp_fd is None:
            raise FileExistsError("Could not create unique anchor temp file")

        os.fchmod(temp_fd, 0o600)
        _write_all(temp_fd, data)
        os.fsync(temp_fd)

        os.close(temp_fd)
        temp_fd = None

        # Recheck the trusted original immediately before replacement.
        if _read_anchor_bytes_at(dir_fd) != old_raw:
            raise RuntimeError("Anchor changed before replacement")

        os.replace(
            temporary_name,
            ANCHOR_FILE.name,
            src_dir_fd=dir_fd,
            dst_dir_fd=dir_fd,
        )
        replaced = True
        temporary_name = None

        os.fsync(dir_fd)

        # Confirm the exact bytes now stored under the anchor name.
        if _read_anchor_bytes_at(dir_fd) != data:
            raise RuntimeError("Anchor post-write verification failed")

    except Exception as error:
        if replaced:
            raise AnchorDurabilityUnconfirmed(
                "Anchor was replaced, but durability or verification "
                f"was not confirmed: {error}"
            ) from error
        raise

    finally:
        if temp_fd is not None:
            try:
                os.close(temp_fd)
            except OSError:
                pass

        if temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass

        if owned_fd:
            os.close(dir_fd)


'''

new_advance = r'''
def advance_anchor():
    with logger._exclusive_lock() as dir_fd:
        anchor_dir_fd = _open_anchor_directory()

        try:
            old_anchor, old_raw = read_anchor(anchor_dir_fd)
            events = read_verified_events(dir_fd)

            old_count = old_anchor["event_count"]
            new_count = len(events)

            if new_count < old_count:
                raise ValueError(
                    "Rollback detected: production log is shorter"
                )

            if not events:
                raise ValueError("Verified event log is empty")

            trusted_prefix_hash = events[old_count - 1]["hash"]

            if trusted_prefix_hash != old_anchor["last_hash"]:
                raise ValueError(
                    "SECURITY ERROR: Previously anchored history changed"
                )

            new_hash = events[-1]["hash"]

            if new_count == old_count:
                if new_hash != old_anchor["last_hash"]:
                    raise ValueError("Anchor hash mismatch")

                print("ANCHOR STATUS: ALREADY CURRENT")
                print("EVENTS:", new_count)
                print("HASH:", new_hash)
                return True

            new_anchor = {
                "version": 1,
                "log_file": EXPECTED_LOG,
                "event_count": new_count,
                "last_hash": new_hash,
            }

            atomic_write_anchor(new_anchor, old_raw, anchor_dir_fd)

            print("ANCHOR STATUS: ADVANCED")
            print("PREVIOUS EVENTS:", old_count)
            print("NEW EVENTS:", new_count)
            print("PREVIOUS HASH:", old_anchor["last_hash"])
            print("NEW HASH:", new_hash)
            print(
                "ANCHOR PERMISSIONS:",
                oct(stat.S_IMODE(
                    os.stat(
                        ANCHOR_FILE.name,
                        dir_fd=anchor_dir_fd,
                        follow_symlinks=False,
                    ).st_mode
                )),
            )

            return True

        finally:
            os.close(anchor_dir_fd)


'''

replacements = {
    "read_anchor": new_read,
    "atomic_write_anchor": new_atomic,
    "advance_anchor": new_advance,
}

lines = source.splitlines(keepends=True)

for name, node in nodes.items():
    replacements[name] = replacements[name].strip("\n") + "\n"

# Replace functions from bottom to top to preserve line positions.
for name, node in sorted(
    nodes.items(),
    key=lambda item: item[1].lineno,
    reverse=True,
):
    start = node.lineno - 1
    end = node.end_lineno
    lines[start:end] = [replacements[name]]

updated = "".join(lines)

# Add the helpers immediately before read_anchor.
updated_tree = ast.parse(updated)
read_node = next(
    n for n in updated_tree.body
    if isinstance(n, ast.FunctionDef) and n.name == "read_anchor"
)

updated_lines = updated.splitlines(keepends=True)
updated_lines.insert(read_node.lineno - 1, helpers)
updated = "".join(updated_lines)

# Ensure required import exists.
if not re.search(r"(?m)^import secrets\s*$", updated):
    updated = "import secrets\n" + updated

compile(updated, str(P), "exec")

backup = Path("advance_anchor.py.pre_anchor_fd")
if backup.exists():
    raise SystemExit("STOP: Backup already exists; refusing to overwrite")

with backup.open("xb") as f:
    f.write(source.encode("utf-8"))

P.write_text(updated, encoding="utf-8")

# Re-parse the written file.
ast.parse(P.read_text(encoding="utf-8"))

print("PATCH PASS: Anchor FD hardening installed")
print("BACKUP:", backup)
print("PATCH PASS: Python syntax valid")
