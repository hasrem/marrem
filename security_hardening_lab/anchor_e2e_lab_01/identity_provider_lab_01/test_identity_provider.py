import hashlib

from identity_provider import SimulatedIdentityProvider

print("===== IDENTITY PROVIDER TEST =====")

provider = SimulatedIdentityProvider()

anchor_1 = b'{"version":1,"event_count":1,"last_hash":"aaa"}'
anchor_2 = b'{"version":1,"event_count":2,"last_hash":"bbb"}'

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


def rejected(name, function):
    try:
        function()
        check(name, False)
    except (ValueError, TypeError):
        check(name, True)


# 1. Create and verify initial reference.
ref_1 = provider.commit_reference(anchor_1, 1)

check(
    "Initial anchor accepted",
    provider.verify_anchor(anchor_1, ref_1) is True,
)

# 2. Replacement file with different content.
rejected(
    "Replacement anchor rejected",
    lambda: provider.verify_anchor(anchor_2, ref_1),
)

# 3. Signature tampering.
tampered = ref_1.replace(b'"signature":"', b'"signature":"A', 1)

rejected(
    "Modified signature rejected",
    lambda: provider.verify_anchor(anchor_1, tampered),
)

# 4. Advance trusted generation.
ref_2 = provider.commit_reference(anchor_2, 2)

check(
    "New generation accepted",
    provider.verify_anchor(anchor_2, ref_2) is True,
)

# 5. Old signed reference after generation advance.
rejected(
    "Old generation rollback rejected",
    lambda: provider.verify_anchor(anchor_1, ref_1),
)

# 6. Attempt to commit an old generation.
rejected(
    "Stale generation update rejected",
    lambda: provider.commit_reference(anchor_1, 1),
)

# 7. Current reference is retrievable.
check(
    "Current reference retrieval",
    provider.load_reference() == ref_2,
)

print()
print("PASS:", passed)
print("FAIL:", failed)

if failed:
    raise SystemExit(1)

print("IDENTITY PROVIDER TEST: PASS")
print("NOTE: In-memory simulation only; not production security.")
