import multiprocessing
import tempfile
from pathlib import Path

from strategic_consequence.safety.safety_brake import (
    SafetyBrake,
    SafetyBrakeError,
)


def worker(state_path, start_event, results):
    brake = SafetyBrake(state_path, max_strong_actions_per_minute=5)
    start_event.wait()

    try:
        brake.reserve("revoke", now=16000)
        results.put("ACCEPTED")
    except SafetyBrakeError:
        results.put("BLOCKED")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        state_path = str(Path(temp) / "brake.json")
        SafetyBrake(state_path, max_strong_actions_per_minute=5)

        start_event = multiprocessing.Event()
        results = multiprocessing.Queue()

        processes = [
            multiprocessing.Process(
                target=worker,
                args=(state_path, start_event, results),
            )
            for _ in range(8)
        ]

        for process in processes:
            process.start()

        start_event.set()

        for process in processes:
            process.join()

        if any(process.exitcode != 0 for process in processes):
            print("FAIL: worker process crashed")
            raise SystemExit(1)

        outcomes = [results.get(timeout=5) for _ in processes]
        accepted = outcomes.count("ACCEPTED")
        blocked = outcomes.count("BLOCKED")

        print(f"Accepted: {accepted}")
        print(f"Blocked: {blocked}")

        if accepted == 5 and blocked == 3:
            print("PASS: independent processes respected quota")
            print("RESULT: 1 PASS / 0 FAIL")
        else:
            print("FAIL: unexpected process concurrency result")
            raise SystemExit(1)
