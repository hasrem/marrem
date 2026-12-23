#!/usr/bin/env python3
"""AOUN CLI: keygen / encrypt / decrypt / verify"""
import argparse, sys
from pathlib import Path
import file_crypto as fc
import logger

def cmd_keygen(a):
    fc.generate_keypair(a.priv, a.pub)
    logger.log_event("CLI", "INFO", f"keypair generated: {a.pub}")
    print(f"PRIVATE: {a.priv}")
    print(f"PUBLIC: {a.pub}")

def cmd_encrypt(a):
    fc.encrypt_file(a.input, a.pub, a.output)
    logger.log_event("CLI", "INFO", f"encrypted: {a.input} -> {a.output}")
    print(f"ENCRYPTED: {a.output}")

def cmd_decrypt(a):
    fc.decrypt_file(a.input, a.priv, a.output)
    logger.log_event("CLI", "INFO", f"decrypted: {a.input} -> {a.output}")
    print(f"DECRYPTED: {a.output}")

def cmd_verify(a):
    ok = logger.verify_log()
    print("CHAIN VERIFY:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)

p = argparse.ArgumentParser(prog="aoun")
s = p.add_subparsers(dest="cmd", required=True)
x = s.add_parser("keygen"); x.add_argument("--priv", default="aoun.priv"); x.add_argument("--pub", default="aoun.pub"); x.set_defaults(fn=cmd_keygen)
x = s.add_parser("encrypt"); x.add_argument("--input", required=True); x.add_argument("--pub", required=True); x.add_argument("--output", required=True); x.set_defaults(fn=cmd_encrypt)
x = s.add_parser("decrypt"); x.add_argument("--input", required=True); x.add_argument("--priv", required=True); x.add_argument("--output", required=True); x.set_defaults(fn=cmd_decrypt)
x = s.add_parser("verify"); x.set_defaults(fn=cmd_verify)
a = p.parse_args()
a.fn(a)
