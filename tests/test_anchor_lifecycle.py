#!/usr/bin/env python3

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
LOG_REL = Path("logs/security_events_chain.jsonl")
ANCHOR_REL = Path("anchors/chain_anchor.json")


class AnchorLifecycleTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        for name in (
            "logger.py",
            "advance_anchor.py",
            "verify_integrity.py",
        ):
            shutil.copy2(PROJECT / name, self.root / name)

        (self.root / "logs").mkdir()
        (self.root / "anchors").mkdir()

        shutil.copy2(
            PROJECT / LOG_REL,
            self.root / LOG_REL,
        )
        shutil.copy2(
            PROJECT / ANCHOR_REL,
            self.root / ANCHOR_REL,
        )

        os.chmod(self.root / "anchors", 0o700)
        os.chmod(self.root / ANCHOR_REL, 0o600)

        self.addCleanup(self.temp.cleanup)
        self.initial_count = len((self.root / LOG_REL).read_text(encoding='utf-8').splitlines())

    def run_script(self, script):
        return subprocess.run(
            [sys.executable, script],
            cwd=self.root,
            capture_output=True,
            text=True,
        )

    def verify(self):
        return self.run_script("verify_integrity.py")

    def advance(self):
        return self.run_script("advance_anchor.py")

    def reject(self, result):
        self.assertNotEqual(
            result.returncode,
            0,
            msg=result.stdout + result.stderr,
        )

    def append_event(self):
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import logger; "
                    "logger.log_event("
                    "'ANCHOR_TEST', 'INFO', "
                    "'Isolated lifecycle test event')"
                ),
            ],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            result.returncode,
            0,
            msg=result.stdout + result.stderr,
        )

    def test_valid_chain_and_anchor(self):
        result = self.verify()
        self.assertEqual(
            result.returncode,
            0,
            msg=result.stdout + result.stderr,
        )
        self.assertIn("RESULT: PASS", result.stdout)

    def test_legitimate_append_and_advance(self):
        self.append_event()

        result = self.advance()
        self.assertEqual(
            result.returncode,
            0,
            msg=result.stdout + result.stderr,
        )
        self.assertIn("ANCHOR STATUS: ADVANCED", result.stdout)

        result = self.verify()
        self.assertEqual(
            result.returncode,
            0,
            msg=result.stdout + result.stderr,
        )

        anchor = json.loads((self.root / ANCHOR_REL).read_text())
        self.assertEqual(anchor["event_count"], self.initial_count + 1)

    def test_idempotent_advance(self):
        result = self.advance()
        self.assertEqual(
            result.returncode,
            0,
            msg=result.stdout + result.stderr,
        )
        self.assertIn("ALREADY CURRENT", result.stdout)

    def test_deleted_event_rollback_rejected(self):
        log = self.root / LOG_REL
        lines = log.read_bytes().splitlines(keepends=True)
        log.write_bytes(b"".join(lines[:-1]))

        result = self.advance()
        self.reject(result)
        self.assertIn("Rollback detected", result.stdout + result.stderr)

    def test_rewritten_historical_event_rejected(self):
        log = self.root / LOG_REL
        events = [
            json.loads(line)
            for line in log.read_text().splitlines()
        ]

        previous = "0" * 64

        for index, event in enumerate(events):
            event.pop("hash", None)
            event["previous_hash"] = previous

            if index == 0:
                event["description"] = "Rewritten historical event"

            canonical = json.dumps(
                event,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")

            digest = hashlib.sha256(canonical).hexdigest()
            event["hash"] = digest
            previous = digest

        log.write_text(
            "".join(
                json.dumps(
                    event,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ) + "\n"
                for event in events
            )
        )

        result = self.advance()
        self.reject(result)
        self.assertIn(
            "Previously anchored history changed",
            result.stdout + result.stderr,
        )

    def test_modified_anchor_count_rejected(self):
        path = self.root / ANCHOR_REL
        anchor = json.loads(path.read_text())
        anchor["event_count"] = 3
        path.write_text(json.dumps(anchor))
        os.chmod(path, 0o600)

        self.reject(self.verify())

    def test_modified_anchor_hash_rejected(self):
        path = self.root / ANCHOR_REL
        anchor = json.loads(path.read_text())
        anchor["last_hash"] = "0" * 64
        path.write_text(json.dumps(anchor))
        os.chmod(path, 0o600)

        self.reject(self.verify())

    def test_anchor_file_symlink_rejected(self):
        anchor = self.root / ANCHOR_REL
        outside = self.root / "outside_anchor.json"

        outside.write_bytes(anchor.read_bytes())
        anchor.unlink()
        anchor.symlink_to(outside)

        self.reject(self.verify())

    def test_anchor_directory_symlink_rejected(self):
        directory = self.root / "anchors"
        replacement = self.root / "anchors_real"

        directory.rename(replacement)
        directory.symlink_to(replacement, target_is_directory=True)

        self.reject(self.verify())

        advance_result = self.advance()
        self.reject(advance_result)
        self.assertIn(
            "Anchor directory is not a real directory",
            advance_result.stdout + advance_result.stderr,
        )

    def test_broad_anchor_file_permissions_rejected(self):
        os.chmod(self.root / ANCHOR_REL, 0o644)
        self.reject(self.verify())

    def test_duplicate_anchor_json_key_rejected(self):
        path = self.root / ANCHOR_REL
        path.write_text(
            '{"version":1,"version":1,'
            '"log_file":"logs/security_events_chain.jsonl",'
            '"event_count":2,"last_hash":"' + "0" * 64 + '"}'
        )

        self.reject(self.verify())

    def test_nonstandard_json_constant_rejected(self):
        path = self.root / ANCHOR_REL
        path.write_text(
            '{"version":NaN,'
            '"log_file":"logs/security_events_chain.jsonl",'
            '"event_count":2,"last_hash":"' + "0" * 64 + '"}'
        )

        self.reject(self.verify())


    def test_advance_rejects_anchor_file_symlink(self):
        anchor = self.root / ANCHOR_REL
        outside = self.root / "outside_anchor.json"

        outside.write_bytes(anchor.read_bytes())
        anchor.unlink()
        anchor.symlink_to(outside)

        result = self.advance()
        self.reject(result)
        self.assertIn(
            "Anchor is not a regular file",
            result.stdout + result.stderr,
        )

    def test_advance_rejects_broad_anchor_permissions(self):
        os.chmod(self.root / ANCHOR_REL, 0o644)

        result = self.advance()
        self.reject(result)
        self.assertIn(
            "Anchor permissions are too broad",
            result.stdout + result.stderr,
        )



    def run_with_injected_fault(self, fault, occurrence=1):
        hook = self.root / "sitecustomize.py"

        hook.write_text("""import os

kind = os.environ.get("AOUN_TEST_FAULT")
target = int(os.environ.get("AOUN_TEST_FAIL_AT", "1"))

if kind == "fsync":
    original = os.fsync
    calls = 0

    def patched(fd):
        global calls
        calls += 1
        if calls == target:
            raise OSError("INJECTED fsync failure")
        return original(fd)

    os.fsync = patched

elif kind == "replace":
    def patched(src, dst):
        raise OSError("INJECTED os.replace failure")

    os.replace = patched
""")

        env = os.environ.copy()
        env["PYTHONPATH"] = (
            str(self.root) + os.pathsep + env.get("PYTHONPATH", "")
        )
        env["AOUN_TEST_FAULT"] = fault
        env["AOUN_TEST_FAIL_AT"] = str(occurrence)

        try:
            return subprocess.run(
                [sys.executable, "advance_anchor.py"],
                cwd=self.root,
                capture_output=True,
                text=True,
                env=env,
            )
        finally:
            if hook.exists():
                hook.unlink()

    def test_atomic_write_fsync_failure_preserves_old_anchor(self):
        anchor = self.root / ANCHOR_REL
        old_raw = anchor.read_bytes()

        self.append_event()

        result = self.run_with_injected_fault("fsync", 1)

        self.reject(result)
        self.assertIn("INJECTED fsync failure",
                      result.stdout + result.stderr)
        self.assertEqual(anchor.read_bytes(), old_raw)
        self.assertEqual(
            list(anchor.parent.glob(".chain_anchor_*.tmp")),
            [],
        )

    def test_atomic_write_replace_failure_preserves_old_anchor(self):
        anchor = self.root / ANCHOR_REL
        old_raw = anchor.read_bytes()

        self.append_event()

        result = self.run_with_injected_fault("replace")

        self.reject(result)
        self.assertIn("INJECTED os.replace failure",
                      result.stdout + result.stderr)
        self.assertEqual(anchor.read_bytes(), old_raw)
        self.assertEqual(
            list(anchor.parent.glob(".chain_anchor_*.tmp")),
            [],
        )

    def test_atomic_write_directory_fsync_failure_keeps_new_anchor(self):
        anchor = self.root / ANCHOR_REL
        old_raw = anchor.read_bytes()

        self.append_event()

        # First fsync: temporary file.
        # Second fsync: anchor directory after replacement.
        result = self.run_with_injected_fault("fsync", 2)

        self.assertEqual(
            result.returncode,
            2,
            msg=result.stdout + result.stderr,
        )
        self.assertIn(
            "ANCHOR UPDATE: REPLACED, DURABILITY UNCONFIRMED",
            result.stdout + result.stderr,
        )
        self.assertIn(
            "INJECTED fsync failure",
            result.stdout + result.stderr,
        )

        new_raw = anchor.read_bytes()
        self.assertNotEqual(new_raw, old_raw)

        new_anchor = json.loads(new_raw.decode("utf-8"))
        self.assertEqual(new_anchor["event_count"], self.initial_count + 1)

        verification = self.verify()
        self.assertEqual(
            verification.returncode,
            0,
            msg=verification.stdout + verification.stderr,
        )

if __name__ == "__main__":
    unittest.main(verbosity=2)
