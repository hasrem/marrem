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


class SimulatedIdentityProvider:
    """
    Experimental in-memory trust provider.

    NOT production security.
    Private key and monotonic state exist in process memory only.
    """

    def __init__(self):
        self._private_key = Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self._latest_generation = 0
        self._reference = None

    def load_reference(self):
        if self._reference is None:
            raise ValueError("No trusted reference available")

        return self._reference

    def commit_reference(self, anchor_bytes, generation):
        if (
            isinstance(generation, bool)
            or not isinstance(generation, int)
            or generation < 1
        ):
            raise ValueError("Invalid generation")

        if generation <= self._latest_generation:
            raise ValueError("Rollback or stale generation rejected")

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

        self._latest_generation = generation
        self._reference = reference

        return reference

    def verify_anchor(self, anchor_bytes, reference=None):
        if reference is None:
            reference = self.load_reference()

        envelope = json.loads(
            reference.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )

        if not isinstance(envelope, dict):
            raise ValueError("Invalid reference envelope")

        if set(envelope) != {"payload", "signature"}:
            raise ValueError("Invalid reference fields")

        payload = envelope["payload"]

        if not isinstance(payload, dict):
            raise ValueError("Invalid reference payload")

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
            raise ValueError("Unsupported reference version")

        generation = payload["generation"]

        if (
            isinstance(generation, bool)
            or not isinstance(generation, int)
            or generation != self._latest_generation
            or generation < 1
        ):
            raise ValueError("Reference rollback rejected")

        expected_hash = hashlib.sha256(
            anchor_bytes
        ).hexdigest()

        if payload["anchor_sha256"] != expected_hash:
            raise ValueError("Anchor identity mismatch")

        signature = base64.b64decode(
            envelope["signature"],
            validate=True,
        )

        try:
            self._public_key.verify(
                signature,
                canonical_json(payload),
            )
        except InvalidSignature as error:
            raise ValueError(
                "Reference signature invalid"
            ) from error

        return True
