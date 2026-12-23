import sys, json
from key_protection import wrap_private_key, unwrap_private_key
from hybrid_pq import get_pq_status
from merkle import leaf_hash, merkle_root, build_audit

def cmd_protect():
    # python enterprise_cli.py protect aoun.priv 1234
    src, password = sys.argv[2], sys.argv[3]
    raw = open(src, "rb").read()
    out = src + ".protected"
    open(out, "w").write(wrap_private_key(raw, password, profile="mobile"))
    print(f"PROTECTED -> {out}")

def cmd_unprotect():
    # python enterprise_cli.py unprotect aoun.priv.protected 1234
    src, password = sys.argv[2], sys.argv[3]
    raw = unwrap_private_key(open(src).read(), password)
    open("aoun.restored.priv", "wb").write(raw)
    print("UNPROTECTED -> aoun.restored.priv OK")

def cmd_pq():
    print(json.dumps(get_pq_status(), indent=2))

def cmd_merkle():
    # بيقرا السلسلة الحقيقية ويطلع الـ Root بتاعها
    hashes = []
    for line in open("logs/security_events_chain.jsonl"):
        hashes.append(leaf_hash(line.strip()))
    print(json.dumps(build_audit(hashes), indent=2))

if __name__ == "__main__":
    cmds = {"protect": cmd_protect, "unprotect": cmd_unprotect, "pq": cmd_pq, "merkle": cmd_merkle}
    cmds[sys.argv[1]]()
