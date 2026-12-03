"""Package serialization and models for Online (.enc), Offline (.secure), and Unified Multi-Recipient (.secure) formats."""

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple

from shared.utils.serialization import canonical_json_bytes, b64encode_str, b64decode_str
from shared.crypto.primitives import (
    encrypt_bytes_aes_gcm,
    decrypt_bytes_aes_gcm,
    sha256_hash,
)
from shared.crypto.key_exchange import (
    wrap_dek_for_recipient,
    unwrap_dek_for_recipient,
    x25519_public_from_bytes,
)
from shared.crypto.signatures import (
    sign_data_ed25519,
    verify_signature_ed25519,
    ed25519_public_from_bytes,
)
from shared.crypto.exceptions import (
    DecryptionError,
    IntegrityError,
    KeyEnvelopeError,
    SignatureVerificationError,
    AuthorizationError,
)
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519


@dataclass
class OnlineRecipientPackage:
    """Recipient-specific encrypted document package (.enc)."""
    magic: str = "SECURE_DOC_RECIPIENT_V1"
    document_id: str = ""
    original_filename: str = ""
    watermark_id: str = ""
    distribution_id: str = ""
    recipient_id: str = ""
    envelope: Dict[str, str] = field(default_factory=dict)
    nonce: str = ""  # Base64 AES-GCM nonce for ciphertext
    ciphertext: str = ""  # Base64 AES-GCM ciphertext + tag
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def serialize(self) -> bytes:
        """Serialize package to UTF-8 JSON bytes."""
        return canonical_json_bytes(asdict(self))

    @classmethod
    def deserialize(cls, data: bytes | str) -> "OnlineRecipientPackage":
        """Deserialize package from UTF-8 JSON bytes or string."""
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        try:
            payload = json.loads(data)
        except Exception as e:
            raise ValueError(f"Invalid package format: malformed JSON ({e})") from e
        if not isinstance(payload, dict):
            raise ValueError("Invalid package format: root must be a JSON object")
        magic = payload.get("magic")
        if magic != "SECURE_DOC_RECIPIENT_V1":
            raise ValueError(f"Unsupported package version: {magic}")
        return cls(**payload)

    def decrypt(self, recipient_private_key: x25519.X25519PrivateKey) -> bytes:
        """Decrypt the recipient's package using their X25519 private key."""
        if self.magic != "SECURE_DOC_RECIPIENT_V1":
            raise ValueError(f"Unsupported package version: {self.magic}")
        if not self.document_id or not self.watermark_id or not self.recipient_id:
            raise IntegrityError("Corrupted package: missing document_id, watermark_id, or recipient_id.")
        if not isinstance(self.envelope, dict) or not self.nonce or not self.ciphertext:
            raise IntegrityError("Corrupted package: missing envelope, nonce, or ciphertext.")
        if self.envelope.get("recipient_id") != self.recipient_id:
            raise AuthorizationError(
                "Recipient not authorized: envelope recipient_id does not match package recipient_id."
            )

        dek = unwrap_dek_for_recipient(
            envelope=self.envelope,
            recipient_private_key=recipient_private_key,
            document_id=self.document_id,
        )

        try:
            nonce_bytes = b64decode_str(self.nonce)
            ciphertext_bytes = b64decode_str(self.ciphertext)
        except Exception as e:
            raise IntegrityError(f"Corrupted package: invalid base64 payload ({e})") from e

        aad = f"{self.document_id}:{self.watermark_id}".encode("utf-8")

        return decrypt_bytes_aes_gcm(
            ciphertext=ciphertext_bytes,
            key=dek,
            nonce=nonce_bytes,
            associated_data=aad,
        )


@dataclass
class UnifiedMultiRecipientPackage:
    """One single encrypted distribution container (.secure) for ALL authorized recipients.
    
    Contains:
    - Package metadata signed with Document Owner's Ed25519 Administrative Key.
    - An array of recipient slots, each containing:
      * recipient_id: Unique recipient identifier
      * watermark_id: Unique forensic watermark identifier
      * envelope: Recipient-specific key envelope wrapping their DEK (X25519 + HKDF-SHA256 + AES-256-GCM)
      * nonce & ciphertext: Recipient's watermarked document encrypted with their DEK.
    
    Any recipient can open the exact same file. The application detects the recipient's private key,
    unlocks their specific envelope, and decrypts their watermarked document copy.
    """
    magic: str = "UNIFIED_SECURE_DOC_V1"
    package_id: str = ""
    document_id: str = ""
    original_filename: str = ""
    original_sha256: str = ""
    owner_id: str = ""
    owner_public_sign_key: str = ""  # Base64 Ed25519 pubkey of owner
    owner_signature: str = ""        # Base64 Ed25519 signature
    recipient_slots: List[Dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def get_signable_content(self) -> bytes:
        """Compute canonical signable payload for owner signature."""
        data_to_sign = {
            "magic": self.magic,
            "package_id": self.package_id,
            "document_id": self.document_id,
            "original_filename": self.original_filename,
            "original_sha256": self.original_sha256,
            "owner_id": self.owner_id,
            "recipient_slots": [
                {
                    "recipient_id": s.get("recipient_id"),
                    "watermark_id": s.get("watermark_id"),
                    "envelope": s.get("envelope"),
                    "nonce": s.get("nonce"),
                }
                for s in self.recipient_slots
            ],
            "created_at": self.created_at,
        }
        return canonical_json_bytes(data_to_sign)

    def sign_package(self, owner_private_key: ed25519.Ed25519PrivateKey) -> None:
        """Sign package metadata and recipient slots with owner's Ed25519 private key."""
        signable_bytes = self.get_signable_content()
        sig = sign_data_ed25519(signable_bytes, owner_private_key)
        self.owner_signature = b64encode_str(sig)

    def verify_package_signature(self, trusted_owner_public_key: Optional[ed25519.Ed25519PublicKey] = None) -> bool:
        """Verify the owner's digital signature on this unified package against a trusted owner key."""
        if not self.owner_signature:
            return False
        if trusted_owner_public_key is None:
            return False

        if self.owner_public_sign_key:
            try:
                pkg_key_bytes = b64decode_str(self.owner_public_sign_key)
                from shared.crypto.signatures import ed25519_public_to_bytes
                trusted_key_bytes = ed25519_public_to_bytes(trusted_owner_public_key)
                if pkg_key_bytes != trusted_key_bytes:
                    return False
            except Exception:
                return False

        try:
            sig_bytes = b64decode_str(self.owner_signature)
            return verify_signature_ed25519(self.get_signable_content(), sig_bytes, trusted_owner_public_key)
        except Exception:
            return False

    def serialize(self) -> bytes:
        """Serialize unified package to UTF-8 JSON bytes."""
        return canonical_json_bytes(asdict(self))

    @classmethod
    def deserialize(cls, data: bytes | str) -> "UnifiedMultiRecipientPackage":
        """Deserialize package from UTF-8 JSON bytes or string."""
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        try:
            payload = json.loads(data)
        except Exception as e:
            raise ValueError(f"Invalid package format: malformed JSON ({e})") from e
        if not isinstance(payload, dict):
            raise ValueError("Invalid package format: root must be a JSON object")
        magic = payload.get("magic")
        if magic != "UNIFIED_SECURE_DOC_V1":
            raise ValueError(f"Unsupported package version: {magic}")
        return cls(**payload)

    def decrypt_for_recipient(
        self,
        recipient_private_key: x25519.X25519PrivateKey,
        recipient_id: Optional[str] = None,
        trusted_owner_public_key: Optional[ed25519.Ed25519PublicKey] = None,
        verify_owner_sig: bool = True,
    ) -> Tuple[bytes, str]:
        """Decrypt the unified package using the recipient's private key.
        
        If recipient_id is provided, checks that specific slot.
        If recipient_id is None, automatically iterates through authorized slots to find
        the slot that can be unwrapped by the provided private key.
        
        Returns:
            (decrypted_document_bytes, watermark_id)
            
        Raises:
            SignatureVerificationError: If owner signature verification fails.
            AuthorizationError: If the recipient is not authorized in this package.
            DecryptionError: If AES-GCM authentication fails on the matched slot.
        """
        if verify_owner_sig and trusted_owner_public_key is not None:
            if not self.verify_package_signature(trusted_owner_public_key):
                raise SignatureVerificationError("Untrusted owner signature: package metadata failed owner signature verification against trusted key.")

        if not self.recipient_slots:
            raise AuthorizationError("Missing recipient slot: package contains no authorized recipient slots.")

        # Find matching slot
        candidate_slots = self.recipient_slots
        if recipient_id:
            candidate_slots = [s for s in self.recipient_slots if s.get("recipient_id") == recipient_id]
            if not candidate_slots:
                raise AuthorizationError(f"Missing recipient slot: recipient '{recipient_id}' is not authorized in this package.")

        for slot in candidate_slots:
            wm_id = slot.get("watermark_id")
            envelope = slot.get("envelope", {})
            if not wm_id or not isinstance(envelope, dict) or not slot.get("nonce") or not slot.get("ciphertext"):
                continue

            try:
                dek = unwrap_dek_for_recipient(
                    envelope=envelope,
                    recipient_private_key=recipient_private_key,
                    document_id=self.document_id,
                )
            except KeyEnvelopeError:
                # Private key does not match this slot; try next slot
                continue

            # Unwrap succeeded! Any failure from here on is corruption or AES-GCM tampering, not wrong slot.
            try:
                nonce_bytes = b64decode_str(slot["nonce"])
                ciphertext_bytes = b64decode_str(slot["ciphertext"])
            except Exception as e:
                raise IntegrityError(f"Corrupted package: invalid base64 payload in recipient slot ({e})") from e

            aad = f"{self.document_id}:{wm_id}".encode("utf-8")
            plaintext = decrypt_bytes_aes_gcm(
                ciphertext=ciphertext_bytes,
                key=dek,
                nonce=nonce_bytes,
                associated_data=aad,
            )
            return plaintext, wm_id

        raise AuthorizationError("Recipient not authorized: your private key does not match any authorized recipient slot in this package.")


@dataclass
class OfflineMultiDevicePackage:
    """Offline standalone package container (.secure) authorized for multiple devices."""
    magic: str = "SECURE_DOC_OFFLINE_V1"
    package_id: str = ""
    document_id: str = ""
    original_filename: str = ""
    original_sha256: str = ""
    owner_id: str = ""
    owner_public_sign_key: str = ""
    owner_signature: str = ""
    nonce: str = ""
    key_envelopes: List[Dict[str, str]] = field(default_factory=list)
    ciphertext: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def get_signable_content(self) -> bytes:
        data_to_sign = {
            "magic": self.magic,
            "package_id": self.package_id,
            "document_id": self.document_id,
            "original_filename": self.original_filename,
            "original_sha256": self.original_sha256,
            "owner_id": self.owner_id,
            "nonce": self.nonce,
            "key_envelopes": self.key_envelopes,
            "created_at": self.created_at,
        }
        return canonical_json_bytes(data_to_sign)

    def sign_package(self, owner_private_key: ed25519.Ed25519PrivateKey) -> None:
        signable_bytes = self.get_signable_content()
        sig = sign_data_ed25519(signable_bytes, owner_private_key)
        self.owner_signature = b64encode_str(sig)

    def verify_package_signature(self, trusted_owner_public_key: Optional[ed25519.Ed25519PublicKey] = None) -> bool:
        """Verify package signature against an independently trusted owner public key.
        
        CRITICAL SECURITY REQUIREMENT:
        Never blindly trust the public key found inside the package itself.
        If no trusted owner public key is supplied, verification explicitly fails.
        """
        if not self.owner_signature:
            return False
        if trusted_owner_public_key is None:
            return False

        # Key substitution check: package cannot claim a key different from trusted key
        if self.owner_public_sign_key:
            try:
                pkg_key_bytes = b64decode_str(self.owner_public_sign_key)
                from shared.crypto.signatures import ed25519_public_to_bytes
                trusted_key_bytes = ed25519_public_to_bytes(trusted_owner_public_key)
                if pkg_key_bytes != trusted_key_bytes:
                    return False
            except Exception:
                return False

        try:
            sig_bytes = b64decode_str(self.owner_signature)
            return verify_signature_ed25519(self.get_signable_content(), sig_bytes, trusted_owner_public_key)
        except Exception:
            return False

    def serialize(self) -> bytes:
        return canonical_json_bytes(asdict(self))

    @classmethod
    def deserialize(cls, data: bytes | str) -> "OfflineMultiDevicePackage":
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        payload = json.loads(data)
        if payload.get("magic") != "SECURE_DOC_OFFLINE_V1":
            raise ValueError(f"Invalid magic identifier: {payload.get('magic')}")
        return cls(**payload)

    def decrypt_for_device(
        self,
        device_id: str,
        device_private_enc_key: x25519.X25519PrivateKey,
        trusted_owner_public_key: Optional[ed25519.Ed25519PublicKey] = None,
        verify_owner_sig: bool = True,
    ) -> bytes:
        if verify_owner_sig:
            if trusted_owner_public_key is None:
                raise SignatureVerificationError(
                    "Package verification failed: An independently trusted owner public key is required."
                )
            if not self.verify_package_signature(trusted_owner_public_key):
                raise SignatureVerificationError("Package metadata failed owner signature verification against trusted key!")

        target_envelope = None
        for env in self.key_envelopes:
            if env.get("recipient_id") == device_id:
                target_envelope = env
                break

        if not target_envelope:
            raise AuthorizationError(f"Device {device_id} is not authorized to decrypt this package.")

        dek = unwrap_dek_for_recipient(
            envelope=target_envelope,
            recipient_private_key=device_private_enc_key,
            document_id=self.document_id,
        )

        nonce_bytes = b64decode_str(self.nonce)
        ciphertext_bytes = b64decode_str(self.ciphertext)
        aad = f"{self.document_id}:{self.original_sha256}".encode("utf-8")

        plaintext = decrypt_bytes_aes_gcm(
            ciphertext=ciphertext_bytes,
            key=dek,
            nonce=nonce_bytes,
            associated_data=aad,
        )

        actual_sha256 = sha256_hash(plaintext)
        if actual_sha256 != self.original_sha256:
            raise IntegrityError(
                f"Integrity check failed: expected {self.original_sha256}, got {actual_sha256}"
            )

        return plaintext
