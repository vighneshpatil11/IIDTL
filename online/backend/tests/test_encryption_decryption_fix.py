"""Automated round-trip, key-isolation, enrollment, and regression tests for DocFortress Online."""

import io
import json
import os
import secrets
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from starlette.datastructures import UploadFile

os.environ["ENVIRONMENT"] = "testing"
os.environ["ALLOW_OWNER_REGISTRATION"] = "true"

from online.backend.app.api.auth import (
    RegisterRequest,
    UpdatePublicKeyRequest,
    get_my_cryptographic_keys,
    login_for_access_token,
    register_or_update_my_public_key,
    register_user,
)
from online.backend.app.api.distribution import (
    CreateDistributionRequest,
    DecryptPackageRequest,
    create_distribution,
    create_unified_distribution,
    decrypt_package_api,
    download_recipient_package,
    download_unified_package,
    get_trusted_owner_signing_key,
)
from online.backend.app.api.documents import upload_document
from online.backend.app.api.recipients import (
    CreateRecipientRequest,
    create_recipient,
    list_recipients,
)
from online.backend.app.config import settings
from online.backend.app.database.connection import SessionLocal, init_db
from online.backend.app.database.models import Recipient, User
from shared.crypto.exceptions import AuthorizationError, DecryptionError, SignatureVerificationError
from shared.crypto.key_exchange import (
    generate_x25519_keypair,
    x25519_private_to_bytes,
    x25519_public_to_bytes,
)
from shared.crypto.signatures import ed25519_public_to_bytes, generate_ed25519_keypair
from shared.models.package import OnlineRecipientPackage, UnifiedMultiRecipientPackage
from shared.utils.serialization import b64decode_str, b64encode_str
from shared.watermark.engine import WatermarkEngine


def _make_pdf_bytes(title: str = "Confidential Test PDF") -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.drawString(72, 720, title)
    c.drawString(72, 700, "Strictly confidential payload for cryptographic verification.")
    c.showPage()
    c.save()
    return buf.getvalue()


def _gen_x25519_b64():
    priv, pub = generate_x25519_keypair()
    return (
        priv,
        pub,
        b64encode_str(x25519_private_to_bytes(priv)),
        b64encode_str(x25519_public_to_bytes(pub)),
    )


@pytest.fixture(scope="module")
def db():
    init_db()
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture(scope="module")
def owner(db):
    suffix = secrets.token_hex(4)
    return register_user(
        RegisterRequest(
            email=f"owner_fix_{suffix}@docfortress.test",
            full_name="Fix Test Owner",
            password="OwnerStrongPass!2026",
            role="OWNER",
        ),
        db=db,
    )


# ---------------------------------------------------------------------------
# 1. Individual .enc package round-trip test
# ---------------------------------------------------------------------------

def test_individual_enc_package_round_trip(db, owner):
    suffix = secrets.token_hex(4)
    priv_a, _, priv_a_b64, pub_a_b64 = _gen_x25519_b64()
    priv_b, _, priv_b_b64, _ = _gen_x25519_b64()

    rec_a = create_recipient(
        CreateRecipientRequest(
            name="Recipient A",
            email=f"rec_a_{suffix}@partner.test",
            public_key=pub_a_b64,
        ),
        db=db,
        current_user=owner,
    )

    pdf_bytes = _make_pdf_bytes("Individual .enc Round-Trip")
    doc_resp = upload_document(
        file=UploadFile(filename="roundtrip_enc.pdf", file=io.BytesIO(pdf_bytes)),
        db=db,
        current_user=owner,
    )

    dist_resp = create_distribution(
        CreateDistributionRequest(document_id=doc_resp["id"], recipient_ids=[rec_a["id"]]),
        db=db,
        current_user=owner,
    )
    assert dist_resp["distributed_count"] == 1
    dist_info = dist_resp["distributions"][0]

    dl_resp = download_recipient_package(
        distribution_id=dist_info["distribution_id"],
        db=db,
        current_user=owner,
    )
    if hasattr(dl_resp, "path"):
        pkg_bytes = Path(dl_resp.path).read_bytes()
    else:
        pkg_bytes = dl_resp.body

    pkg = OnlineRecipientPackage.deserialize(pkg_bytes)
    recovered = pkg.decrypt(priv_a)
    assert recovered[:5] == b"%PDF-"
    extracted_wm, _, _ = WatermarkEngine.extract_watermark_from_pdf(recovered)
    assert extracted_wm == dist_info["watermark_id"]

    # Recipient B cannot decrypt Recipient A's .enc package
    with pytest.raises(Exception):
        pkg.decrypt(priv_b)

    # API decrypt check also confirms B is rejected with diagnostic error
    with pytest.raises(HTTPException) as exc_info:
        decrypt_package_api(
            DecryptPackageRequest(package_content=pkg_bytes.decode("utf-8"), private_key=priv_b_b64),
            db=db,
        )
    assert exc_info.value.status_code == 403
    assert "not authorized" in exc_info.value.detail.lower()


# ---------------------------------------------------------------------------
# 2. Unified .secure package 3-recipient round-trip & trusted signature test
# ---------------------------------------------------------------------------

def test_unified_secure_package_three_recipients_and_trusted_sig(db, owner):
    suffix = secrets.token_hex(4)
    recs = []
    privs = []
    for idx in range(3):
        priv, _, priv_b64, pub_b64 = _gen_x25519_b64()
        rec = create_recipient(
            CreateRecipientRequest(
                name=f"Unified Rec {idx}",
                email=f"uni_rec_{idx}_{suffix}@partner.test",
                public_key=pub_b64,
            ),
            db=db,
            current_user=owner,
        )
        recs.append(rec)
        privs.append((priv, priv_b64))

    pdf_bytes = _make_pdf_bytes("Unified .secure Three Recipients")
    doc_resp = upload_document(
        file=UploadFile(filename="unified_3rec.pdf", file=io.BytesIO(pdf_bytes)),
        db=db,
        current_user=owner,
    )

    uni_resp = create_unified_distribution(
        CreateDistributionRequest(
            document_id=doc_resp["id"],
            recipient_ids=[r["id"] for r in recs],
        ),
        db=db,
        current_user=owner,
    )
    assert uni_resp["authorized_recipients_count"] == 3

    dl_resp = download_unified_package(
        filename=uni_resp["filename"],
        db=db,
        current_user=owner,
    )
    if hasattr(dl_resp, "path"):
        pkg_bytes = Path(dl_resp.path).read_bytes()
    else:
        pkg_bytes = dl_resp.body

    pkg = UnifiedMultiRecipientPackage.deserialize(pkg_bytes)
    owner_key_resp = get_trusted_owner_signing_key(current_user=owner)
    _, trusted_owner_pub = settings.get_owner_signing_keypair()
    assert owner_key_resp["owner_public_sign_key"] == b64encode_str(ed25519_public_to_bytes(trusted_owner_pub))

    # Each of the 3 recipients decrypts their own uniquely watermarked copy
    seen_wms = set()
    for idx, (priv, _) in enumerate(privs):
        decrypted, wm_id = pkg.decrypt_for_recipient(
            priv,
            recipient_id=recs[idx]["id"],
            trusted_owner_public_key=trusted_owner_pub,
            verify_owner_sig=True,
        )
        assert decrypted[:5] == b"%PDF-"
        extracted_wm, _, _ = WatermarkEngine.extract_watermark_from_pdf(decrypted)
        assert extracted_wm == wm_id
        assert wm_id == uni_resp["authorized_recipients"][idx]["watermark_id"]
        seen_wms.add(wm_id)
    assert len(seen_wms) == 3

    # Unauthorized private key fails
    unauth_priv, _, unauth_priv_b64, _ = _gen_x25519_b64()
    with pytest.raises(AuthorizationError):
        pkg.decrypt_for_recipient(
            unauth_priv,
            trusted_owner_public_key=trusted_owner_pub,
            verify_owner_sig=True,
        )

    # Forged package signed by an attacker key embedded in owner_public_sign_key MUST be rejected
    attacker_sign_priv, attacker_sign_pub = generate_ed25519_keypair()
    forged = UnifiedMultiRecipientPackage.deserialize(pkg_bytes)
    forged.owner_public_sign_key = b64encode_str(ed25519_public_to_bytes(attacker_sign_pub))
    forged.sign_package(attacker_sign_priv)
    with pytest.raises(HTTPException) as exc_info:
        decrypt_package_api(
            DecryptPackageRequest(
                package_content=forged.serialize().decode("utf-8"),
                private_key=privs[0][1],
            ),
            db=db,
        )
    assert exc_info.value.status_code == 403
    assert "untrusted owner signature" in exc_info.value.detail.lower()


# ---------------------------------------------------------------------------
# 3. Recipient enrollment safety & synchronization tests
# ---------------------------------------------------------------------------

def test_recipient_enrollment_dedup_and_mismatch_protection(db, owner):
    suffix = secrets.token_hex(4)
    _, _, _, pub_a_b64 = _gen_x25519_b64()
    _, _, _, pub_wrong_b64 = _gen_x25519_b64()
    email = f"enrolled_rec_{suffix}@partner.test"

    # Register user account with pub_a_b64
    rec_user = register_user(
        RegisterRequest(
            email=email,
            full_name="Enrolled User",
            password="UserPass!2026",
            role="RECIPIENT",
            public_key=pub_a_b64,
        ),
        db=db,
    )
    assert get_my_cryptographic_keys(current_user=rec_user)["public_key"] == pub_a_b64

    # Owner cannot enroll this email with a different mismatched public key
    with pytest.raises(HTTPException) as exc_info:
        create_recipient(
            CreateRecipientRequest(name="Enrolled User", email=email, public_key=pub_wrong_b64),
            db=db,
            current_user=owner,
        )
    assert exc_info.value.status_code == 409

    # Enrolling with the matching key twice does not create duplicate Recipient rows for same owner+email
    r1 = create_recipient(
        CreateRecipientRequest(name="Enrolled User", email=email, public_key=pub_a_b64),
        db=db,
        current_user=owner,
    )
    r2 = create_recipient(
        CreateRecipientRequest(name="Enrolled User Updated", email=email, public_key=pub_a_b64),
        db=db,
        current_user=owner,
    )
    assert r1["id"] == r2["id"]
    rows = db.query(Recipient).filter(Recipient.owner_id == owner.id, Recipient.email == email).all()
    assert len(rows) == 1

    # Updating user's public key keeps owner's recipient list synchronized
    _, _, _, pub_rotated_b64 = _gen_x25519_b64()
    register_or_update_my_public_key(
        UpdatePublicKeyRequest(public_key=pub_rotated_b64),
        current_user=rec_user,
        db=db,
    )
    owner_recs = list_recipients(db=db, current_user=owner)
    synced = [r for r in owner_recs if r["email"] == email]
    assert len(synced) == 1
    assert synced[0]["public_key"] == pub_rotated_b64


# ---------------------------------------------------------------------------
# 4. Regression tests: key rotation preserves old package decryption, modified ciphertext fails
# ---------------------------------------------------------------------------

def test_regression_key_rotation_and_modified_ciphertext(db, owner):
    suffix = secrets.token_hex(4)
    old_priv, _, old_priv_b64, old_pub_b64 = _gen_x25519_b64()
    new_priv, _, new_priv_b64, new_pub_b64 = _gen_x25519_b64()
    email = f"rotate_rec_{suffix}@partner.test"

    rec_user = register_user(
        RegisterRequest(
            email=email,
            full_name="Rotate User",
            password="RotatePass!2026",
            role="RECIPIENT",
            public_key=old_pub_b64,
        ),
        db=db,
    )
    rec = create_recipient(
        CreateRecipientRequest(name="Rotate User", email=email, public_key=old_pub_b64),
        db=db,
        current_user=owner,
    )

    pdf_bytes = _make_pdf_bytes("Before Key Rotation")
    doc_resp = upload_document(
        file=UploadFile(filename="pre_rotate.pdf", file=io.BytesIO(pdf_bytes)),
        db=db,
        current_user=owner,
    )
    dist_resp = create_distribution(
        CreateDistributionRequest(document_id=doc_resp["id"], recipient_ids=[rec["id"]]),
        db=db,
        current_user=owner,
    )
    dl_resp = download_recipient_package(
        distribution_id=dist_resp["distributions"][0]["distribution_id"],
        db=db,
        current_user=owner,
    )
    pkg_bytes = Path(dl_resp.path).read_bytes() if hasattr(dl_resp, "path") else dl_resp.body

    # User rotates key on server
    register_or_update_my_public_key(
        UpdatePublicKeyRequest(public_key=new_pub_b64),
        current_user=rec_user,
        db=db,
    )

    # Old package MUST remain decryptable with old_priv
    pkg = OnlineRecipientPackage.deserialize(pkg_bytes)
    recovered = pkg.decrypt(old_priv)
    assert recovered[:5] == b"%PDF-"

    # Modified ciphertext MUST fail AES-GCM authentication
    tampered_dict = json.loads(pkg_bytes.decode("utf-8"))
    ct_raw = bytearray(b64decode_str(tampered_dict["ciphertext"]))
    ct_raw[0] ^= 0xFF
    tampered_dict["ciphertext"] = b64encode_str(bytes(ct_raw))
    tampered_pkg = OnlineRecipientPackage.deserialize(json.dumps(tampered_dict))
    with pytest.raises(DecryptionError):
        tampered_pkg.decrypt(old_priv)


# ---------------------------------------------------------------------------
# 5. Frontend account-isolation & client-side decryption verification
# ---------------------------------------------------------------------------

def test_frontend_account_isolation_and_client_side_decryption():
    html = Path("online/frontend/public/index.html").read_text(encoding="utf-8")

    # 1. No global df_recipient_privkey storage key
    assert "localStorage.getItem('df_recipient_privkey')" not in html
    assert "localStorage.setItem('df_recipient_privkey'" not in html
    assert "`df_recipient_privkey_${userId}`" in html

    # 2. executeDecryption must NOT send private_key to /decrypt-package
    exec_start = html.index("async executeDecryption(")
    exec_end = html.index("async loadAuditLogs()", exec_start)
    exec_body = html[exec_start:exec_end]
    assert "/api/v1/distributions/decrypt-package" not in exec_body
    assert "decryptPackageClientSide(" in exec_body

    # 3. Client-side crypto uses Web Crypto HKDF, AES-GCM, and Ed25519
    assert "name: 'HKDF'" in html
    assert "name: 'AES-GCM'" in html
    assert "'Ed25519'" in html
    assert "/api/v1/distributions/owner-signing-key" in html

    # 4. Login validates keys via /auth/my-keys and does not silently replace missing key when server has one
    assert "/api/v1/auth/my-keys" in html
    assert "deriveX25519PublicKeyFromPrivateClient" in html
    assert "MISSING_LOCAL_KEY" in html

    # 5. Owner enrollment form does not generate random keys on the recipient's behalf
    assert "generateRandomX25519KeyForForm" not in html
