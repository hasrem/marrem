import os as _os, shutil as _sh, subprocess as _sp, sys as _sys, tempfile as _tf
from pathlib import Path as _P
if not _os.environ.get("AOUN_ISOLATED"):
    _src = _P(__file__).resolve().parent
    with _tf.TemporaryDirectory() as _td:
        for _f in _src.glob("*.py"):
            _sh.copy2(_f, _P(_td) / _f.name)
        _r = _sp.run([_sys.executable, str(_P(_td) / _P(__file__).name)],
                     cwd=_td, env={**_os.environ, "AOUN_ISOLATED": "1"})
        raise SystemExit(_r.returncode)
import json
import os
import stat
from pathlib import Path

import logger
import advance_anchor
import verify_integrity


def main():
    print("===== AOUN ANCHOR E2E TEST =====")

    log_path = Path(logger.LOG_FILE)
    anchor_path = Path(advance_anchor.ANCHOR_FILE)

    if log_path.exists() or anchor_path.exists():
        raise RuntimeError(
            "STOP: Existing log or anchor found; refusing to overwrite"
        )

    # Step 1: Create the first event.
    logger.log_event(
        "SYSTEM", "INFO", "E2E test baseline event"
    )

    events = [
        json.loads(line)
        for line in log_path.read_text().splitlines()
        if line.strip()
    ]

    if len(events) != 1:
        raise AssertionError("Expected exactly one baseline event")

    first_hash = events[0]["hash"]

    print("PASS: First event created")
    print("BASELINE HASH:", first_hash)

    # Step 2: Seed an isolated test anchor.
    anchor = {
        "version": 1,
        "log_file": advance_anchor.EXPECTED_LOG,
        "event_count": 1,
        "last_hash": first_hash,
    }

    anchor_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    raw = (
        json.dumps(anchor, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode()

    fd = os.open(
        anchor_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)

    os.chmod(anchor_path, 0o600)

    print("PASS: Isolated baseline anchor created")

    # Step 3: Append a second event.
    logger.log_event(
        "SYSTEM", "INFO", "E2E test second event"
    )

    events = [
        json.loads(line)
        for line in log_path.read_text().splitlines()
        if line.strip()
    ]

    if len(events) != 2:
        raise AssertionError("Expected exactly two events")

    print("PASS: Second event appended")

    # Step 4: Advance the anchor.
    advance_result = advance_anchor.advance_anchor()
    print("ADVANCE RESULT:", repr(advance_result))

    current_anchor = json.loads(anchor_path.read_text())

    if current_anchor["event_count"] != 2:
        raise AssertionError("Anchor event_count was not advanced")

    if current_anchor["last_hash"] != events[-1]["hash"]:
        raise AssertionError("Anchor last_hash mismatch")

    if stat.S_IMODE(anchor_path.stat().st_mode) != 0o600:
        raise AssertionError("Anchor permissions are not 0600")

    print("PASS: Anchor advanced and matches the log")

    # Step 5: Verify the complete chain.
    verify_result = verify_integrity.verify_chain()
    print("VERIFY RESULT:", repr(verify_result))

    if verify_result is False:
        raise AssertionError("verify_chain returned False")

    print("PASS: verify_chain completed without False")

    # Step 6: Repeat advancement; should be already current.
    previous_raw = anchor_path.read_bytes()

    second_advance_result = advance_anchor.advance_anchor()
    print("SECOND ADVANCE RESULT:", repr(second_advance_result))

    if anchor_path.read_bytes() != previous_raw:
        raise AssertionError("Anchor changed during ALREADY CURRENT")

    print("PASS: ALREADY CURRENT preserved anchor")

    print("===== E2E SUMMARY =====")
    print("E2E CORE TEST: PASS")


if __name__ == "__main__":
    main()
