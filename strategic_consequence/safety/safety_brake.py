"""Persistent, fail-closed safety brake for AOUN SCE 0.2."""

import fcntl
import json
import math
import os
import tempfile
import time
from pathlib import Path

from ..validators import (
    STRONG_ACTIONS,
    validate_action,
    validate_positive_integer,
)


class SafetyBrakeError(RuntimeError):
    """Raised when the safety brake cannot safely authorize an action."""


class SafetyBrake:
    WINDOW_SECONDS = 60
    MAX_FUTURE_SKEW_SECONDS = 5

    def __init__(self, state_path, max_strong_actions_per_minute=5):
        self.state_path = Path(state_path).resolve()
        self.lock_path = self.state_path.with_suffix(
            self.state_path.suffix + ".lock"
        )

        self.limit = validate_positive_integer(
            max_strong_actions_per_minute,
            "max_strong_actions_per_minute",
        )

        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path.touch(exist_ok=True)

        with self._locked():
            if not self.state_path.exists():
                self._write_state({"version": 1, "events": []})

    def _locked(self):
        class LockContext:
            def __init__(inner, path):
                inner.path = path
                inner.handle = None

            def __enter__(inner):
                inner.handle = open(inner.path, "a+b")
                try:
                    fcntl.flock(
                        inner.handle.fileno(),
                        fcntl.LOCK_EX,
                    )
                except Exception:
                    inner.handle.close()
                    raise
                return inner.handle

            def __exit__(inner, exc_type, exc, tb):
                try:
                    fcntl.flock(
                        inner.handle.fileno(),
                        fcntl.LOCK_UN,
                    )
                finally:
                    inner.handle.close()

        return LockContext(self.lock_path)

    @staticmethod
    def _validate_time(value, field):
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
        ):
            raise SafetyBrakeError(f"{field} must be a numeric timestamp")

        if not math.isfinite(value) or value < 0:
            raise SafetyBrakeError(f"{field} is invalid")

        return float(value)

    @staticmethod
    def _reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def _read_state(self):
        try:
            with self.state_path.open("r", encoding="utf-8") as handle:
                state = json.load(
                    handle,
                    object_pairs_hook=self._reject_duplicate_keys,
                )
        except FileNotFoundError as exc:
            raise SafetyBrakeError(
                "Safety brake state file is missing"
            ) from exc
        except (OSError, ValueError, TypeError) as exc:
            raise SafetyBrakeError(
                "Safety brake state is corrupt; strong actions blocked"
            ) from exc

        if not isinstance(state, dict):
            raise SafetyBrakeError("Invalid safety brake state")

        if set(state) != {"version", "events"}:
            raise SafetyBrakeError("Invalid safety brake state fields")

        version = state["version"]
        if not isinstance(version, int) or isinstance(version, bool) or version != 1:
            raise SafetyBrakeError("Unsupported safety brake state version")

        events = state["events"]
        if not isinstance(events, list):
            raise SafetyBrakeError("Invalid safety brake events")

        return {"version": 1, "events": events}

    def _write_state(self, state):
        payload = json.dumps(
            state,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )

        fd, temporary_name = tempfile.mkstemp(
            dir=str(self.state_path.parent),
            prefix=".safety_brake_",
            suffix=".tmp",
        )

        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())

            os.replace(temporary_name, self.state_path)

            directory_fd = os.open(
                str(self.state_path.parent),
                os.O_RDONLY,
            )
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        except Exception as exc:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass

            raise SafetyBrakeError(
                "Could not safely persist safety brake state"
            ) from exc

    def _prune_events(self, events, now):
        cutoff = now - self.WINDOW_SECONDS
        recent = []

        for event in events:
            if not isinstance(event, dict):
                raise SafetyBrakeError("Corrupt safety brake event")

            if set(event) != {"action", "ts"}:
                raise SafetyBrakeError("Invalid safety brake event fields")

            try:
                action = validate_action(event["action"])
            except (TypeError, ValueError) as exc:
                raise SafetyBrakeError(
                    "Invalid action in safety brake state"
                ) from exc

            if action not in STRONG_ACTIONS:
                raise SafetyBrakeError(
                    "Unexpected action in safety brake state"
                )

            timestamp = self._validate_time(
                event["ts"],
                "event timestamp",
            )

            if timestamp > now + self.MAX_FUTURE_SKEW_SECONDS:
                raise SafetyBrakeError(
                    "Future timestamp detected; strong actions blocked"
                )

            if timestamp > cutoff:
                recent.append({"action": action, "ts": timestamp})

        return recent

    def is_allowed(self, action, now=None):
        """Check quota without consuming it."""
        validate_action(action)

        if action not in STRONG_ACTIONS:
            return True

        current_time = self._validate_time(
            time.time() if now is None else now,
            "current time",
        )

        with self._locked():
            state = self._read_state()
            recent = self._prune_events(
                state["events"],
                current_time,
            )
            return len(recent) < self.limit

    def reserve(self, action, now=None):
        """Atomically consume quota for an approved strong action."""
        validate_action(action)

        if action not in STRONG_ACTIONS:
            return True

        current_time = self._validate_time(
            time.time() if now is None else now,
            "current time",
        )

        with self._locked():
            state = self._read_state()
            recent = self._prune_events(
                state["events"],
                current_time,
            )

            if len(recent) >= self.limit:
                raise SafetyBrakeError(
                    "Strong action rate limit exceeded; action blocked"
                )

            recent.append({
                "action": action,
                "ts": current_time,
            })

            self._write_state({
                "version": 1,
                "events": recent,
            })

            return True
