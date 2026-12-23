import hashlib, json

VERSION = "merkle-v2-enterprise"

def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def leaf_hash(event_json: str) -> str:
    # LEAF = ورقة، NODE = فرع، الفصل ده بيمنع تزوير الإثبات
    return _h(b"LEAF:" + event_json.encode())

def node_hash(left: str, right: str) -> str:
    return _h(b"NODE:" + (left + right).encode())

def merkle_root(hashes: list[str]) -> str:
    if not hashes: return _h(b"empty")
    level = hashes[:]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i+1] if i+1 < len(level) else left
            nxt.append(node_hash(left, right))
        level = nxt
    return level[0]

def merkle_proof(hashes: list[str], index: int) -> list[dict]:
    proof, level, idx = [], hashes[:], index
    while len(level) > 1:
        sibling = idx ^ 1
        if sibling < len(level):
            proof.append({"pos": "left" if sibling < idx else "right", "hash": level[sibling]})
        else:
            proof.append({"pos": "right", "hash": level[idx]})
        nxt = []
        for i in range(0, len(level), 2):
            l = level[i]; r = level[i+1] if i+1 < len(level) else l
            nxt.append(node_hash(l, r))
        level, idx = nxt, idx // 2
    return proof

def verify_proof(leaf_hash_value: str, proof: list[dict], root: str) -> bool:
    cur = leaf_hash_value
    for p in proof:
        cur = node_hash(p["hash"], cur) if p["pos"] == "left" else node_hash(cur, p["hash"])
    return cur == root

def build_audit(hashes: list[str]) -> dict:
    return {"version": VERSION, "count": len(hashes), "root": merkle_root(hashes)}
