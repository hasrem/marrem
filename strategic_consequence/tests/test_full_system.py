from strategic_consequence import ConsequenceEngine
from strategic_consequence.consequence_engine import ConsequenceEvent
from strategic_consequence.evidence import EvidenceChain
from strategic_consequence.crypto import EvidenceCrypto
from strategic_consequence.rbac import RBAC
from strategic_consequence.secure_store import SecureStore
import os

def test_evidence_tamper():
    c = EvidenceChain()
    c.add("u1", "f1", "brute_force", 0.95, "quarantine")
    assert c.verify() is True
    c.chain[0]["risk"] = 0.1
    assert c.verify() is False

def test_crypto_roundtrip():
    c = EvidenceCrypto("TEST-KEY")
    enc = c.encrypt("hello")
    assert c.decrypt(enc) == "hello"
    assert enc != "hello"

def test_rbac_separation():
    r = RBAC()
    r.assign("hassan", "admin")
    assert r.can("hassan", "approve_quarantine") is False

def test_engine_rbac_deny():
    r = RBAC()
    r.assign("mona", "auditor")
    e = ConsequenceEngine(enabled=True, dry_run=True, rbac=r)
    d = e.handle(ConsequenceEvent("brute_force", "u1", "f1", 0.95, actor_id="mona"))
    assert d.denied_by_rbac is True
    assert d.action == "none"

def test_secure_store():
    p = "test_evidence.enc"
    if os.path.exists(p):
        os.remove(p)
    s = SecureStore(path=p, password="TEST")
    s.add("u1", "f1", "brute_force", 0.95, "quarantine")
    assert s.verify() is True
    s2 = SecureStore(path=p, password="TEST")
    assert len(s2.chain.chain) == 1
    assert s2.verify() is True
    os.remove(p)
    print("ALL FULL SYSTEM TESTS PASSED")
