import glob, subprocess, sys
files = sorted(glob.glob("test_*.py"))
for f in files:
    out = subprocess.run(
        [sys.executable, f],
        capture_output=True,
        text=True).stdout
    blocked = out.count("BLOCKED")
    allowed = out.count("ALLOWED")
    last = out.strip().splitlines()
    tail = last[-1] if last else ""
    print(f, "blocked:", blocked,
          "allowed:", allowed,
          "|", tail)
