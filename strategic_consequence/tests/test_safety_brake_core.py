import json
import tempfile
import unittest
from pathlib import Path

from strategic_consequence.safety.safety_brake import (
    SafetyBrake,
    SafetyBrakeError,
)


class SafetyBrakeCoreTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.state_path = Path(self.temp_dir.name) / "brake_state.json"
        self.brake = SafetyBrake(
            self.state_path,
            max_strong_actions_per_minute=2,
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_initial_state_and_quota(self):
        self.assertTrue(self.brake.is_allowed("revoke", now=1000))
        self.assertTrue(self.brake.reserve("revoke", now=1000))
        self.assertTrue(self.brake.reserve("quarantine", now=1001))
        self.assertFalse(self.brake.is_allowed("revoke", now=1002))

        with self.assertRaises(SafetyBrakeError):
            self.brake.reserve("revoke", now=1002)

    def test_is_allowed_does_not_consume_quota(self):
        self.assertTrue(self.brake.is_allowed("revoke", now=2000))
        self.assertTrue(self.brake.is_allowed("revoke", now=2000))
        self.assertTrue(self.brake.reserve("revoke", now=2000))
        self.assertTrue(self.brake.reserve("quarantine", now=2001))

    def test_non_strong_action_does_not_consume_quota(self):
        self.assertTrue(self.brake.reserve("warn", now=3000))
        self.assertTrue(self.brake.reserve("restrict", now=3000))
        self.assertTrue(self.brake.is_allowed("revoke", now=3000))

    def test_corrupt_state_fails_closed(self):
        self.state_path.write_text(
            '{"version":',
            encoding="utf-8",
        )
        with self.assertRaises(SafetyBrakeError):
            self.brake.reserve("revoke", now=4000)

    def test_duplicate_json_keys_fail_closed(self):
        self.state_path.write_text(
            '{"version":1,"version":1,"events":[]}',
            encoding="utf-8",
        )
        with self.assertRaises(SafetyBrakeError):
            self.brake.reserve("revoke", now=5000)

    def test_future_timestamp_fails_closed(self):
        self.state_path.write_text(
            json.dumps({
                "version": 1,
                "events": [
                    {"action": "revoke", "ts": 6006}
                ],
            }),
            encoding="utf-8",
        )
        with self.assertRaises(SafetyBrakeError):
            self.brake.reserve("revoke", now=6000)

    def test_float_version_fails_closed(self):
        self.state_path.write_text(
            json.dumps({
                "version": 1.0,
                "events": [],
            }),
            encoding="utf-8",
        )

        with self.assertRaises(SafetyBrakeError):
            self.brake.reserve("revoke", now=8000)

    def test_sixty_second_window_expiry(self):
        self.assertTrue(self.brake.reserve("revoke", now=7000))
        self.assertTrue(self.brake.reserve("quarantine", now=7001))

        self.assertFalse(self.brake.is_allowed("revoke", now=7059))

        self.assertTrue(self.brake.is_allowed("revoke", now=7060))
        self.assertTrue(self.brake.reserve("revoke", now=7060))


if __name__ == "__main__":
    unittest.main(verbosity=2)
