from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from identity_roles import (
    AnchorReferenceSigner,
    AnchorReferenceVerifier,
)

print("===== SIGNER / VERIFIER SEPARATION TEST =====")

signer = AnchorReferenceSigner()
verifier = AnchorReferenceVerifier(signer.public_key())

anchor_1 = b"AOUN-ANCHOR-GENERATION-1"
anchor_2 = b"AOUN-ANCHOR-GENERATION-2"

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


# 1. Signer issues a reference.
reference_1 = signer.issue_reference(anchor_1, 1)

check(
    "Valid signed reference accepted",
    verifier.verify(anchor_1, reference_1, 1) is True,
)

# 2. Verifier has no private key attribute.
check(
    "Verifier has no private key",
    not hasattr(verifier, "_private_key"),
)

# 3. Different anchor content.
rejected(
    "Different anchor rejected",
    lambda: verifier.verify(anchor_2, reference_1, 1),
)

# 4. Wrong expected generation.
rejected(
    "Wrong expected generation rejected",
    lambda: verifier.verify(anchor_1, reference_1, 2),
)

# 5. Modified signature.
tampered = reference_1.replace(
    b'"signature":"',
    b'"signature":"A',
    1,
)

rejected(
    "Modified signature rejected",
    lambda: verifier.verify(anchor_1, tampered, 1),
)

# 6. A different public key cannot verify the reference.
foreign_key = Ed25519PrivateKey.generate()
foreign_verifier = AnchorReferenceVerifier(foreign_key.public_key())

rejected(
    "Foreign public key rejected",
    lambda: foreign_verifier.verify(anchor_1, reference_1, 1),
)

# 7. Signer advances to generation 2.
reference_2 = signer.issue_reference(anchor_2, 2)

check(
    "New generation accepted",
    verifier.verify(anchor_2, reference_2, 2) is True,
)

# 8. Signer rejects stale generation.
rejected(
    "Stale generation issuance rejected",
    lambda: signer.issue_reference(anchor_1, 1),
)

print()
print("SUMMARY PASS:", passed)
print("SUMMARY FAIL:", failed)

if failed:
    raise SystemExit(1)

print("SIGNER / VERIFIER SEPARATION TEST: PASS")
print("NOTE: Expected generation is supplied externally.")
print("NOTE: No persistent key or rollback-resistant counter.")
