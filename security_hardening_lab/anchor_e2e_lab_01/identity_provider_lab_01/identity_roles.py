import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)


def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value

    return result


class AnchorReferenceSigner:
    """Issues signed references. Holds the private key."""

    def __init__(self, private_key=None):
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._latest_generation = 0

    def public_key(self):
        return self._private_key.public_key()

    def issue_reference(self, anchor_bytes, generation):
        if (
            isinstance(generation, bool)
            or not isinstance(generation, int)
            or generation < 1
        ):
            raise ValueError("Invalid generation")

        if generation <= self._latest_generation:
            raise ValueError("Stale generation rejected")

        payload = {
            "version": 1,
            "generation": generation,
            "anchor_sha256": hashlib.sha256(
                anchor_bytes
            ).hexdigest(),
        }

        signature = self._private_key.sign(
            canonical_json(payload)
        )

        envelope = {
            "payload": payload,
            "signature": base64.b64encode(
                signature
            ).decode("ascii"),
        }

        reference = canonical_json(envelope)

        # Commit in-memory state only after successful signing and encoding.
        self._latest_generation = generation

        return reference


class AnchorReferenceVerifier:
    """Verifies references. Holds only the public key."""

    def __init__(self, public_key):
        self._public_key = public_key

    def verify(self, anchor_bytes, reference, expected_generation):
        if (
            isinstance(expected_generation, bool)
            or not isinstance(expected_generation, int)
            or expected_generation < 1
        ):
            raise ValueError("Invalid expected generation")

        envelope = json.loads(
            reference.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )

        if not isinstance(envelope, dict):
            raise ValueError("Invalid envelope")

        if set(envelope) != {"payload", "signature"}:
            raise ValueError("Invalid envelope fields")

        payload = envelope["payload"]

        if not isinstance(payload, dict):
            raise ValueError("Invalid payload")

        if set(payload) != {
            "version",
            "generation",
            "anchor_sha256",
        }:
            raise ValueError("Invalid payload fields")

        version = payload["version"]

        if (
            isinstance(version, bool)
            or not isinstance(version, int)
            or version != 1
        ):
            raise ValueError("Unsupported version")

        generation = payload["generation"]

        if (
            isinstance(generation, bool)
            or not isinstance(generation, int)
            or generation != expected_generation
        ):
            raise ValueError("Unexpected generation")

        digest = payload["anchor_sha256"]

        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError("Invalid digest")

        if any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("Invalid digest encoding")

        actual_digest = hashlib.sha256(anchor_bytes).hexdigest()

        if digest != actual_digest:
            raise ValueError("Anchor content mismatch")

        signature_text = envelope["signature"]

        if not isinstance(signature_text, str):
            raise ValueError("Invalid signature encoding")

        try:
            signature = base64.b64decode(
                signature_text,
                validate=True,
            )
        except ValueError as error:
            raise ValueError("Invalid signature encoding") from error

        try:
            self._public_key.verify(
                signature,
                canonical_json(payload),
            )
        except InvalidSignature as error:
            raise ValueError("Invalid reference signature") from error

        return True
