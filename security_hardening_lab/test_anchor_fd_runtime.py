import json
import os
import tempfile
from pathlib import Path

import logger
import advance_anchor
import verify_integrity

print("===== ANCHOR FD RUNTIME TEST =====")

original_dir = advance_anchor.ANCHOR_DIR
original_file = advance_anchor.ANCHOR_FILE

try:
    with tempfile.TemporaryDirectory(prefix="aoun_anchor_test_") as tmp:
        test_dir = Path(tmp) / "anchors"
        test_dir.mkdir(mode=0o700)

        test_file = test_dir / original_file.name

        anchor_data = {
            "version": 1,
            "log_file": advance_anchor.EXPECTED_LOG,
            "event_count": 1,
            "last_hash": "a" * 64,
        }

        raw = (
            json.dumps(
                anchor_data,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )

        fd = os.open(
            test_file,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)

        advance_anchor.ANCHOR_DIR = test_dir
        advance_anchor.ANCHOR_FILE = test_file

        result, returned_raw = advance_anchor.read_anchor()

        if result != anchor_data:
            raise AssertionError("Anchor data mismatch")

        if returned_raw != raw:
            raise AssertionError("Raw anchor bytes mismatch")

        print("PASS: FD reader reads valid isolated anchor")

        wrapped = verify_integrity.read_anchor()

        if wrapped != anchor_data:
            raise AssertionError("verify_integrity wrapper mismatch")

        print("PASS: verify_integrity shared reader wrapper")

        print("RUNTIME READ TEST: PASS")

finally:
    advance_anchor.ANCHOR_DIR = original_dir
    advance_anchor.ANCHOR_FILE = original_file
