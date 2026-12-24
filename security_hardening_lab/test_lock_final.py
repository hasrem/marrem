import os
import shutil
import tempfile
import subprocess
import importlib.util
import select
import time
from pathlib import Path

source = Path(__file__).resolve().parent.parent / "logger.py"

def load_logger(path):
    spec = importlib.util.spec_from_file_location(
        "logger_final_test", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


passed = 0
failed = 0


def result(name, ok, detail=""):
    global passed, failed

    if ok:
        passed += 1
        print("PASS:", name)
    else:
        failed += 1
        print("FAIL:", name, detail)


with tempfile.TemporaryDirectory() as tmp:
    parent = Path(tmp)
    project = parent / "project"
    project.mkdir(mode=0o700)

    shutil.copy2(source, project / "logger.py")

    m = load_logger(project / "logger.py")

    child_code = (
        "import logger\n"
        "print('READY', flush=True)\n"
        "with logger._exclusive_lock():\n"
        "    print('ACQUIRED', flush=True)\n"
    )

    # ========================================================
    # TEST 1: Independent process lock exclusion
    # ========================================================

    try:
        with m._exclusive_lock():

            proc = subprocess.Popen(
                ["python", "-c", child_code],
                cwd=project,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            ready = False
            blocked = False
            detail = ""

            try:
                readable, _, _ = select.select(
                    [proc.stdout], [], [], 10
                )

                if readable:
                    first_line = proc.stdout.readline().strip()

                    if first_line == "READY":
                        ready = True

                        time.sleep(1)

                        blocked = proc.poll() is None
                    else:
                        detail = (
                            "Unexpected child output: "
                            + first_line
                        )
                else:
                    detail = "Child did not become ready"

            finally:
                if proc.poll() is None:
                    proc.terminate()

                try:
                    stdout, stderr = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    stdout, stderr = proc.communicate()

            if not ready and stderr:
                detail += " " + stderr.strip()

            result(
                "Independent process blocked by parent lock",
                ready and blocked,
                detail,
            )

        # After releasing the lock, child must acquire it.
        released = subprocess.run(
            ["python", "-c", child_code],
            cwd=project,
            capture_output=True,
            text=True,
            timeout=10,
        )

        result(
            "Independent process acquires lock after release",
            (
                released.returncode == 0
                and "READY" in released.stdout
                and "ACQUIRED" in released.stdout
            ),
            released.stderr,
        )

    except Exception as exc:
        result(
            "Independent process lock test",
            False,
            repr(exc),
        )

    # ========================================================
    # TEST 2: Project directory replacement detection
    # ========================================================

    moved = parent / "project_moved"

    try:
        detected = False

        try:
            with m._exclusive_lock():
                project.rename(moved)
                project.mkdir(mode=0o700)

        except OSError:
            detected = True

        result(
            "Project directory replacement detected",
            detected,
        )

    except Exception as exc:
        result(
            "Project directory replacement test",
            False,
            repr(exc),
        )


print()
print("=" * 45)
print(f"FINAL RESULT: {passed} PASS / {failed} FAIL")
print("=" * 45)

if failed:
    raise SystemExit(1)
