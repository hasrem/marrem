import json, os, tempfile
os.environ["REQUEST_LOG"] = tempfile.mktemp(suffix=".jsonl")
from replay import log_request, replay
log_request("1.2.3.4", "GET", "/?id=1' OR 1=1", "", {"blocked": True, "reason": "SQLi"})
log_request("1.2.3.4", "GET", "/about", "", {"blocked": False, "reason": "clean"})
total, new_blocks, missed = replay(os.environ["REQUEST_LOG"])
assert (total, new_blocks, missed) == (2, 0, 0), (total, new_blocks, missed)
print("shadow/replay OK")
