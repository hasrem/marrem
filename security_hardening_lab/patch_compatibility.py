import ast
import re
from pathlib import Path

def replace_function(source, name, replacement):
    tree = ast.parse(source)
    node = next(
        (n for n in tree.body
         if isinstance(n, ast.FunctionDef) and n.name == name),
        None
    )
    if node is None:
        raise RuntimeError(f"Function not found: {name}")

    lines = source.splitlines(keepends=True)
    return (
        "".join(lines[:node.lineno - 1])
        + replacement.rstrip() + "\n\n"
        + "".join(lines[node.end_lineno:])
    )

def remove_function(source, name):
    tree = ast.parse(source)
    node = next(
        (n for n in tree.body
         if isinstance(n, ast.FunctionDef) and n.name == name),
        None
    )
    if node is None:
        return source

    lines = source.splitlines(keepends=True)
    return (
        "".join(lines[:node.lineno - 1])
        + "".join(lines[node.end_lineno:])
    )

# 1. logger.py
p = Path("logger.py")
s = p.read_text()

s = re.sub(r'(?m)^LOCK_FILE\s*=.*\n', '', s)
s = re.sub(r'(?m)^LOCK_NAME\s*=.*\n', '', s)
s = remove_function(s, "_assert_lock_identity")

new_function = '''
def _read_verified_log_unlocked(path, dir_fd=None):
    """
    Read the log once and verify the exact bytes returned.
    None means missing log.
    False means invalid log.
    Bytes mean verified log content.
    """
    if Path(path) != LOG_FILE:
        return False

    own_dir = dir_fd is None

    try:
        if own_dir:
            try:
                dir_fd = _open_log_directory(create=False)
            except FileNotFoundError:
                return None

            if dir_fd is None:
                return None

        raw = _read_log_bytes_unlocked(dir_fd)

        if raw is None:
            return None

        if not raw:
            return False

        content = raw.decode("utf-8")
        lines = content.splitlines()

        if not lines:
            return False

        expected_previous = GENESIS_HASH

        for line in lines:
            if not line.strip():
                return False

            event = json.loads(
                line,
                object_pairs_hook=reject_duplicate_keys,
                parse_constant=reject_constant,
            )

            expected_previous = validate_event(
                event,
                expected_previous,
            )

        return raw

    except (
        OSError,
        UnicodeError,
        ValueError,
        TypeError,
        json.JSONDecodeError,
    ):
        return False

    finally:
        if own_dir and dir_fd is not None:
            os.close(dir_fd)


def _verify_log_unlocked(path, dir_fd=None):
    result = _read_verified_log_unlocked(path, dir_fd)

    # A missing log is valid for the logger's first append.
    return result is None or (
        isinstance(result, bytes) and bool(result)
    )
'''

s = replace_function(s, "_verify_log_unlocked", new_function)

ast.parse(s)
p.write_text(s)
print("PASS: logger.py updated")

# 2. verify_integrity.py
p = Path("verify_integrity.py")
s = p.read_text()

old = '''    with logger._exclusive_lock():

        if not logger._verify_log_unlocked(LOG_FILE):
            raise ValueError("Production hash chain is invalid")

        raw = LOG_FILE.read_bytes()
'''

new = '''    with logger._exclusive_lock() as dir_fd:

        raw = logger._read_verified_log_unlocked(
            LOG_FILE,
            dir_fd,
        )

        if not raw:
            raise ValueError("Production hash chain is invalid")
'''

if old not in s:
    raise RuntimeError("verify_integrity target block not found")

s = s.replace(old, new, 1)
ast.parse(s)
p.write_text(s)
print("PASS: verify_integrity.py updated")

# 3. advance_anchor.py
p = Path("advance_anchor.py")
s = p.read_text()

old = '''def read_verified_events():
    if not logger._verify_log_unlocked(LOG_FILE):
        raise ValueError("Production hash chain is invalid")

    raw = LOG_FILE.read_bytes()
'''

new = '''def read_verified_events(dir_fd):
    raw = logger._read_verified_log_unlocked(
        LOG_FILE,
        dir_fd,
    )

    if not raw:
        raise ValueError("Production hash chain is invalid")
'''

if old not in s:
    raise RuntimeError("advance_anchor reader block not found")

s = s.replace(old, new, 1)

old = '''    with logger._exclusive_lock():
        old_anchor, old_raw = read_anchor()
        events = read_verified_events()
'''

new = '''    with logger._exclusive_lock() as dir_fd:
        old_anchor, old_raw = read_anchor()
        events = read_verified_events(dir_fd)
'''

if old not in s:
    raise RuntimeError("advance_anchor lock block not found")

s = s.replace(old, new, 1)

ast.parse(s)
p.write_text(s)
print("PASS: advance_anchor.py updated")

print("PATCH COMPLETE")
