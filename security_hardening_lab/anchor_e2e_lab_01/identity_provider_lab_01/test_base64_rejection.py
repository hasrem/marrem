import base64
import binascii
import json

from identity_roles import (
    AnchorReferenceSigner,
    AnchorReferenceVerifier,
)

print("===== BASE64 REJECTION DIAGNOSTIC =====")

signer = AnchorReferenceSigner()
verifier = AnchorReferenceVerifier(signer.public_key())

anchor = b"AOUN-BASE64-DIAGNOSTIC"
reference = signer.issue_reference(anchor, 1)

original = json.loads(reference.decode("utf-8"))

cases = {
    "invalid characters": "!!!!",
    "invalid padding": "AAAA=",
    "missing padding": "YQ",
    "empty signature": "",
    "non-base64 unicode": "اختبار",
}

expected_messages = {
    "invalid characters": "Invalid signature encoding",
    "invalid padding": "Invalid signature encoding",
    "missing padding": "Invalid signature encoding",
    "empty signature": "Invalid reference signature",
    "non-base64 unicode": "Invalid signature encoding",
}

passed = 0
failed = 0

for name, bad_signature in cases.items():
    envelope = dict(original)
    envelope["signature"] = bad_signature

    malformed = json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    try:
        verifier.verify(anchor, malformed, 1)
        print("FAIL:", name, "- accepted")
        failed += 1

    except Exception as error:
        expected_message = expected_messages[name]

        if (
            type(error) is ValueError
            and str(error) == expected_message
        ):
            print(
                "PASS:",
                name,
                "- exact rejection confirmed:",
                expected_message,
            )
            passed += 1
        else:
            print(
                "FAIL:",
                name,
                "- expected:",
                "ValueError",
                repr(expected_message),
                "got:",
                type(error).__name__,
                repr(str(error)),
            )
            failed += 1

print()
print("SUMMARY PASS:", passed)
print("SUMMARY FAIL:", failed)

if failed:
    print("DIAGNOSTIC: REVIEW REQUIRED")
else:
    print("DIAGNOSTIC: ALL CASES CONTROLLED")
