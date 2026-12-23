import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import strategic_consequence.safety.safety_brake as brake_module

from strategic_consequence.safety.safety_brake import (
    SafetyBrake,
    SafetyBrakeError,
)


class SafetyBrakeAtomicWriteTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.state_path = Path(self.temp_dir.name) / "brake_state.json"
        self.brake = SafetyBrake(self.state_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_directory_fsync_failure_after_replace(self):
        old_state = {"version": 1, "events": []}
        new_state = {
            "version": 1,
            "events": [
                {"action": "revoke", "ts": 9000.0}
            ],
        }

        self.state_path.write_text(
            json.dumps(old_state),
            encoding="utf-8",
        )

        real_fsync = brake_module.os.fsync
        calls = {"count": 0}

        def controlled_fsync(fd):
            calls["count"] += 1

            if calls["count"] == 1:
                return real_fsync(fd)

            if calls["count"] == 2:
                raise OSError("Simulated directory fsync failure")

            return real_fsync(fd)

        with patch.object(
            brake_module.os,
            "fsync",
            side_effect=controlled_fsync,
        ):
            with self.assertRaises(SafetyBrakeError):
                self.brake._write_state(new_state)

        self.assertEqual(calls["count"], 2)

        visible_state = json.loads(
            self.state_path.read_text(encoding="utf-8")
        )

        self.assertEqual(visible_state, new_state)

        print(
            "PASS: directory fsync failure raised SafetyBrakeError"
        )
        print(
            "PASS: replacement had already made new state visible"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
