import subprocess, sys, os, glob

files = sorted(
    glob.glob("tests/test_*.py")
    + glob.glob("strategic_consequence/tests/test_*.py")
    + ["test_attack_library.py", "test_brake_permissions.py",
       "test_brake_processes.py", "test_brake_temp_cleanup.py",
       "test_suite_100.py", "test_benign.py", "test_evasion.py", "test_evasion2.py"]
)
env = dict(os.environ, PYTHONPATH=".")
passed, failed = [], []
jobs = [(f, [sys.executable, f]) for f in files]
jobs.append(("test_server.py", [sys.executable, "-m", "unittest", "test_server"]))
for name, cmd in jobs:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)
    (passed if r.returncode == 0 else failed).append(name)
    print(("PASS " if r.returncode == 0 else "FAIL ") + name)
    if r.returncode != 0:
        print("\n".join((r.stdout + r.stderr).splitlines()[-5:]))
print(f"\n{len(passed)} passed, {len(failed)} failed, {len(jobs)} files")
sys.exit(1 if failed else 0)
