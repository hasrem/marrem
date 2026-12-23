import os
import stat
import tempfile
from pathlib import Path

from strategic_consequence.safety.safety_brake import SafetyBrake

with tempfile.TemporaryDirectory() as temp:
    state = Path(temp) / "brake.json"
    brake = SafetyBrake(state, max_strong_actions_per_minute=1)

    lock = brake.lock_path

    for name, path in (
        ("state", state),
        ("lock", lock),
    ):
        mode = stat.S_IMODE(path.stat().st_mode)
        print(f"{name} permissions: {oct(mode)}")

        if mode & 0o077:
            print(f"WARNING: {name} is accessible by group or others")
        else:
            print(f"PASS: {name} has restricted permissions")

print("INSPECTION COMPLETE")
