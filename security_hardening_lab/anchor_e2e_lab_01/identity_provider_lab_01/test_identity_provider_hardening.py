import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from identity_provider import (
    SimulatedIdentityProvider,
    canonical_json,
)

print("===== IDENTITY PROVIDER HARDENING TEST =====")

provider = SimulatedIdentityProvider()

anchor_1 = b"ANCHOR-GENERATION-1"
anchor_2 = b"ANCHOR-GENERATION-2"

provider.commit_reference(anchor_1, 1)
ref_2 = provider.commit_reference(anchor_2, 2)

passed = 0
failed = 0


def check(name, function):
    global passed, failed

    try:
        result = function()

        if result is True:
            passed += 1
            print("PASS:", name)
        else:
            failed += 1
            print("FAIL:", name, "- unexpected result")

    except Exception as error:
        failed += 1
        print("FAIL:", name, "-", type(error).__name__, error)


def rejected(name, function):
    global passed, failed

    try:
        function()
        failed += 1
        print("FAIL:", name, "- invalid reference accepted")
    except (ValueError, TypeError, json.JSONDecodeError):
        passed += 1
        print("PASS:", name)


def make_signed_reference(payload, private_key=None):
    key = private_key or provider._private_key
    signature = key.sign(canonical_json(payload))

    envelope = {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }

    return canonical_json(envelope)


# 1. Exact current generation is accepted.
check(
    "Current generation accepted",
    lambda: provider.verify_anchor(anchor_2, ref_2),
)

# 2. Boolean version must be rejected.
payload_bool_version = {
    "version": True,
    "generation": 2,
    "anchor_sha256": hashlib.sha256(anchor_2).hexdigest(),
}

ref_bool_version = make_signed_reference(payload_bool_version)

rejected(
    "Boolean version rejected",
    lambda: provider.verify_anchor(anchor_2, ref_bool_version),
)

# 3. Boolean generation must be rejected.
payload_bool_generation = {
    "version": 1,
    "generation": True,
    "anchor_sha256": hashlib.sha256(anchor_2).hexdigest(),
}

ref_bool_generation = make_signed_reference(payload_bool_generation)

rejected(
    "Boolean generation rejected",
    lambda: provider.verify_anchor(anchor_2, ref_bool_generation),
)

# 4. A correctly signed future generation must be rejected.
payload_future = {
    "version": 1,
    "generation": 3,
    "anchor_sha256": hashlib.sha256(anchor_2).hexdigest(),
}

ref_future = make_signed_reference(payload_future)

rejected(
    "Future generation rejected",
    lambda: provider.verify_anchor(anchor_2, ref_future),
)

# 5. Duplicate top-level JSON keys.
duplicate_reference = (
    b'{"payload":{},"payload":{},"signature":"AA=="}'
)

rejected(
    "Duplicate JSON keys rejected",
    lambda: provider.verify_anchor(anchor_2, duplicate_reference),
)

# 6. Missing envelope field.
missing_field = b'{"payload":{}}'

rejected(
    "Missing envelope field rejected",
    lambda: provider.verify_anchor(anchor_2, missing_field),
)

# 7. Extra envelope field.
extra_field = json.dumps({
    "payload": {},
    "signature": "AA==",
    "unexpected": 1,
}).encode()

rejected(
    "Extra envelope field rejected",
    lambda: provider.verify_anchor(anchor_2, extra_field),
)

# 8. Correctly structured reference signed by another key.
other_key = Ed25519PrivateKey.generate()

payload_other_key = {
    "version": 1,
    "generation": 2,
    "anchor_sha256": hashlib.sha256(anchor_2).hexdigest(),
}

ref_other_key = make_signed_reference(
    payload_other_key,
    other_key,
)

rejected(
    "Foreign signing key rejected",
    lambda: provider.verify_anchor(anchor_2, ref_other_key),
)

print()
print("SUMMARY PASS:", passed)
print("SUMMARY FAIL:", failed)

if failed:
    raise SystemExit(1)

print("IDENTITY PROVIDER HARDENING TEST: PASS")
