import json
import hashlib
from pathlib import Path

LOG_FILE = Path("integrity_test/security_events.jsonl")


def calculate_hash(event, previous_hash):
    data = json.dumps(
        event,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":")
    )

    content = previous_hash + data

    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()


def build_chain(path=None):
    path = Path(path) if path else LOG_FILE
    if not path.exists():
        raise FileNotFoundError("Test log not found")

    previous_hash = "0" * 64
    results = []

    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, 1):
            if not line.strip():
                raise ValueError(
                    f"Empty line: {line_number}"
                )

            event = json.loads(line)

            if not isinstance(event, dict):
                raise ValueError(
                    f"Invalid event: {line_number}"
                )

            current_hash = calculate_hash(
                event,
                previous_hash
            )

            results.append({
                "line": line_number,
                "previous_hash": previous_hash,
                "hash": current_hash
            })

            previous_hash = current_hash

    return results


def verify_chain(expected_final_hash, path=None):
    chain = build_chain(path)
    if not chain:
        return False
    return chain[-1]["hash"] == expected_final_hash

if __name__ == "__main__":
    chain = build_chain()

    print("Hash Chain generated successfully.")
    print("Events:", len(chain))
    print("Final hash:", chain[-1]["hash"] if chain else "EMPTY")
