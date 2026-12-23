import tempfile
from pathlib import Path
from unittest.mock import patch

from strategic_consequence.safety.safety_brake import (
    SafetyBrake,
    SafetyBrakeError,
)

with tempfile.TemporaryDirectory() as temp:
    folder = Path(temp)
    state = folder / "brake.json"

    brake = SafetyBrake(state, max_strong_actions_per_minute=1)

    with patch(
        "strategic_consequence.safety.safety_brake.os.replace",
        side_effect=OSError("simulated replace failure"),
    ):
        try:
            brake.reserve("revoke", now=17000)
        except SafetyBrakeError:
            print("PASS: replace failure was blocked")
        else:
            print("FAIL: replace failure was not blocked")
            raise SystemExit(1)

    leftovers = list(folder.glob(".safety_brake_*.tmp"))

    if not leftovers:
        print("PASS: temporary files were cleaned up")
    else:
        print(f"FAIL: temporary files remain: {leftovers}")
        raise SystemExit(1)

print("RESULT: 2 PASS / 0 FAIL")
