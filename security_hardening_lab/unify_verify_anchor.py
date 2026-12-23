import ast
import shutil
from pathlib import Path

target = Path("verify_integrity.py")
advance = Path("advance_anchor.py")

if not target.is_file() or not advance.is_file():
    raise SystemExit("STOP: Required source file missing")

source = target.read_text(encoding="utf-8")
advance_source = advance.read_text(encoding="utf-8")

if "def read_anchor(dir_fd=None):" not in advance_source:
    raise SystemExit("STOP: FD-based read_anchor not found")

if "from verify_integrity import" in advance_source or \
   "import verify_integrity" in advance_source:
    raise SystemExit("STOP: Possible circular import")

tree = ast.parse(source)

functions = [
    node for node in tree.body
    if isinstance(node, ast.FunctionDef)
    and node.name == "read_anchor"
]

if len(functions) != 1:
    raise SystemExit("STOP: Expected exactly one read_anchor definition")

old = functions[0]

if old.args.args or old.args.kwonlyargs:
    raise SystemExit("STOP: Unexpected read_anchor signature")

lines = source.splitlines(keepends=True)
start = old.lineno - 1
end = old.end_lineno

replacement = '''def read_anchor():
    from advance_anchor import read_anchor as read_anchor_fd

    anchor, _raw = read_anchor_fd()
    return anchor

'''

backup = target.with_name("verify_integrity.py.pre_fd_unification")

if backup.exists():
    raise SystemExit("STOP: Backup already exists")

shutil.copy2(target, backup)

updated = "".join(lines[:start]) + replacement + "".join(lines[end:])

ast.parse(updated)
target.write_text(updated, encoding="utf-8")

compile(target.read_text(encoding="utf-8"), str(target), "exec")

print("PATCH PASS: Shared FD anchor reader installed")
print("BACKUP:", backup)
print("COMPILE PASS")
