import json
import shutil
import tempfile
import unittest
import importlib.util

from pathlib import Path


PROJECT = Path(__file__).resolve().parent.parent
SOURCE = PROJECT / "logger.py"


def isolated_logger():
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)

    copied = root / "logger_under_test.py"
    shutil.copy2(SOURCE, copied)

    spec = importlib.util.spec_from_file_location(
        "logger_under_test",
        copied,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return temp, module


class HashChainTests(unittest.TestCase):

    def setUp(self):
        self.temp, self.logger = isolated_logger()

    def tearDown(self):
        self.temp.cleanup()

    def create_three_events(self):
        for i in range(1, 4):
            self.logger.log_event(
                "SYSTEM",
                "INFO",
                f"Test event {i}",
            )

        return [
            json.loads(line)
            for line in self.logger.LOG_FILE.read_text(
                encoding="utf-8"
            ).splitlines()
        ]

    def write_events(self, events):
        self.logger.LOG_FILE.write_text(
            "\n".join(
                json.dumps(event, ensure_ascii=False)
                for event in events
            ) + "\n",
            encoding="utf-8",
        )

    def test_genesis_and_chain_links(self):
        events = self.create_three_events()

        self.assertEqual(len(events), 3)
        self.assertEqual(
            events[0]["previous_hash"],
            "0" * 64,
        )
        self.assertEqual(
            events[1]["previous_hash"],
            events[0]["hash"],
        )
        self.assertEqual(
            events[2]["previous_hash"],
            events[1]["hash"],
        )
        self.assertTrue(self.logger.verify_log())

    def test_tampering_detection(self):
        events = self.create_three_events()
        events[1]["description"] = "Tampered event"
        self.write_events(events)

        self.assertFalse(self.logger.verify_log())

    def test_deleted_event_detection(self):
        events = self.create_three_events()
        self.write_events([events[0], events[2]])

        self.assertFalse(self.logger.verify_log())

    def test_reordering_detection(self):
        events = self.create_three_events()
        self.write_events([
            events[0],
            events[2],
            events[1],
        ])

        self.assertFalse(self.logger.verify_log())

    def test_append_rejected_after_tampering(self):
        events = self.create_three_events()
        events[1]["description"] = "Tampered event"
        self.write_events(events)

        with self.assertRaises(RuntimeError):
            self.logger.log_event(
                "SECURITY",
                "HIGH",
                "Must not be appended",
            )

    def test_import_does_not_create_log(self):
        self.assertFalse(self.logger.LOG_FILE.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
