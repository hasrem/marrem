import base64

import identity_provider
from identity_provider import SimulatedIdentityProvider

print("===== IDENTITY PROVIDER FAILURE TEST =====")

provider = SimulatedIdentityProvider()

anchor_1 = b"ANCHOR-BASELINE"
anchor_2 = b"ANCHOR-UPDATE"

old_reference = provider.commit_reference(anchor_1, 1)
old_generation = provider._latest_generation

passed = 0
failed = 0


def check(name, condition):
    global passed, failed

    if condition:
        passed += 1
        print("PASS:", name)
    else:
        failed += 1
        print("FAIL:", name)


def snapshot_unchanged():
    return (
        provider._latest_generation == old_generation
        and provider._reference == old_reference
    )


class FailingSigner:
    def sign(self, data):
        raise RuntimeError("Injected signing failure")


# Test 1: Signing failure.
original_key = provider._private_key
provider._private_key = FailingSigner()

try:
    provider.commit_reference(anchor_2, 2)
    signing_failed = False
except RuntimeError:
    signing_failed = True
finally:
    provider._private_key = original_key

check("Signing failure injected", signing_failed)
check("Old state preserved after signing failure", snapshot_unchanged())


# Test 2: Encoding failure.
original_encode = identity_provider.base64.b64encode

def failing_encode(data):
    raise RuntimeError("Injected encoding failure")

identity_provider.base64.b64encode = failing_encode

try:
    provider.commit_reference(anchor_2, 2)
    encoding_failed = False
except RuntimeError:
    encoding_failed = True
finally:
    identity_provider.base64.b64encode = original_encode

check("Encoding failure injected", encoding_failed)
check("Old state preserved after encoding failure", snapshot_unchanged())


# Test 3: Old reference remains usable.
check(
    "Old reference still verifies",
    provider.verify_anchor(anchor_1, old_reference) is True,
)


print()
print("SUMMARY PASS:", passed)
print("SUMMARY FAIL:", failed)

if failed:
    raise SystemExit(1)

print("IDENTITY PROVIDER FAILURE TEST: PASS")
print("NOTE: In-memory failure injection only.")
