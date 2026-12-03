"""Verification tests for access_logs table, migration, insertion, retrieval, and owner isolation."""

import io
import os
import secrets
from pathlib import Path

import pytest
from fastapi import HTTPException
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from sqlalchemy import inspect
from starlette.datastructures import UploadFile

os.environ["ENVIRONMENT"] = "testing"
os.environ["ALLOW_OWNER_REGISTRATION"] = "true"

from online.backend.app.api.audit import list_access_events
from online.backend.app.api.auth import RegisterRequest, register_user
from online.backend.app.api.distribution import (
    AccessLogRequest,
    CreateDistributionRequest,
    create_distribution,
    log_recipient_access,
)
from online.backend.app.api.documents import upload_document
from online.backend.app.api.recipients import CreateRecipientRequest, create_recipient
from online.backend.app.database.connection import SessionLocal, engine, init_db
from online.backend.app.database.models import AccessLog
from online.backend.app.security.tokens import require_owner
from shared.crypto.key_exchange import generate_x25519_keypair, x25519_public_to_bytes
from shared.utils.serialization import b64encode_str


def _make_pdf() -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.drawString(72, 720, "Access Log Isolation Test PDF")
    c.showPage()
    c.save()
    return buf.getvalue()


@pytest.fixture(scope="module")
def db():
    init_db()
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def test_access_logs_table_and_migration_exist(db):
    insp = inspect(engine)
    assert "access_logs" in insp.get_table_names()

    cols = {c["name"] for c in insp.get_columns("access_logs")}
    assert {
        "id",
        "owner_id",
        "document_id",
        "recipient_id",
        "event_type",
        "ip_address",
        "user_agent",
        "result",
        "timestamp",
    }.issubset(cols)

    migration = Path("supabase/migrations/20261203_0001_create_access_logs.sql")
    assert migration.is_file()
    sql_text = migration.read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS public.access_logs" in sql_text
    assert "ENABLE ROW LEVEL SECURITY" in sql_text
    assert "ix_access_logs_owner_id" in sql_text


def test_access_log_insertion_retrieval_and_owner_isolation(db):
    suffix = secrets.token_hex(4)

    owner_1 = register_user(
        RegisterRequest(
            email=f"log_owner1_{suffix}@docfortress.test",
            full_name="Log Owner One",
            password="OwnerPass1!2026",
            role="OWNER",
        ),
        db=db,
    )
    owner_2 = register_user(
        RegisterRequest(
            email=f"log_owner2_{suffix}@docfortress.test",
            full_name="Log Owner Two",
            password="OwnerPass2!2026",
            role="OWNER",
        ),
        db=db,
    )

    _, pub = generate_x25519_keypair()
    pub_b64 = b64encode_str(x25519_public_to_bytes(pub))

    rec_1 = create_recipient(
        CreateRecipientRequest(name="Rec One", email=f"log_rec1_{suffix}@partner.test", public_key=pub_b64),
        db=db,
        current_user=owner_1,
    )
    doc_1 = upload_document(
        file=UploadFile(filename="owner1_secret.pdf", file=io.BytesIO(_make_pdf())),
        db=db,
        current_user=owner_1,
    )
    dist_1 = create_distribution(
        CreateDistributionRequest(document_id=doc_1["id"], recipient_ids=[rec_1["id"]]),
        db=db,
        current_user=owner_1,
    )["distributions"][0]

    # Insert access log (with secret-like text that must be scrubbed)
    log_resp = log_recipient_access(
        AccessLogRequest(
            distribution_id=dist_1["distribution_id"],
            event_type="DECRYPT_SUCCESS",
            result="SUCCESS",
            details="client decrypt private_key=SUPERSECRET dek=12345",
        ),
        db=db,
    )
    assert log_resp["status"] == "logged"
    assert log_resp["event_id"]

    stored = db.query(AccessLog).filter(AccessLog.id == log_resp["event_id"]).first()
    assert stored is not None
    assert stored.owner_id == owner_1.id
    assert "SUPERSECRET" not in (stored.user_agent or "")
    assert "[REDACTED]" in (stored.user_agent or "")

    # Owner 1 can retrieve their own logs
    owner1_events = list_access_events(document_id=doc_1["id"], db=db, current_user=owner_1)
    assert any(e["event_id"] == log_resp["event_id"] for e in owner1_events)

    # Owner 2 CANNOT retrieve Owner 1's document logs (403)
    with pytest.raises(HTTPException) as exc_info:
        list_access_events(document_id=doc_1["id"], db=db, current_user=owner_2)
    assert exc_info.value.status_code == 403

    # Owner 2 listing all events does NOT see Owner 1's log
    owner2_all = list_access_events(document_id=None, db=db, current_user=owner_2)
    assert all(e["event_id"] != log_resp["event_id"] for e in owner2_all)

    # Recipient role is rejected by require_owner
    rec_user = register_user(
        RegisterRequest(
            email=f"log_rec_user_{suffix}@partner.test",
            full_name="Rec User",
            password="RecUserPass!2026",
            role="RECIPIENT",
            public_key=pub_b64,
        ),
        db=db,
    )
    with pytest.raises(HTTPException) as rec_exc:
        require_owner(current_user=rec_user)
    assert rec_exc.value.status_code == 403


def test_admin_reset_endpoint_clears_data_and_blocks_non_owner(db):
    from online.backend.app.main import admin_reset_app
    from online.backend.app.database.models import Document, Recipient

    suffix = secrets.token_hex(4)
    owner = register_user(
        RegisterRequest(
            email=f"reset_owner_{suffix}@docfortress.test",
            full_name="Reset Owner",
            password="ResetOwnerPass!2026",
            role="OWNER",
        ),
        db=db,
    )
    _, pub = generate_x25519_keypair()
    pub_b64 = b64encode_str(x25519_public_to_bytes(pub))
    rec_user = register_user(
        RegisterRequest(
            email=f"reset_rec_{suffix}@partner.test",
            full_name="Reset Rec",
            password="ResetRecPass!2026",
            role="RECIPIENT",
            public_key=pub_b64,
        ),
        db=db,
    )
    create_recipient(
        CreateRecipientRequest(name="Reset Rec", email=f"reset_rec_{suffix}@partner.test", public_key=pub_b64),
        db=db,
        current_user=owner,
    )
    upload_document(
        file=UploadFile(filename="to_reset.pdf", file=io.BytesIO(_make_pdf())),
        db=db,
        current_user=owner,
    )

    # Non-owner cannot call require_owner
    with pytest.raises(HTTPException) as exc:
        require_owner(current_user=rec_user)
    assert exc.value.status_code == 403

    # Owner calls reset
    res = admin_reset_app(db=db, current_user=owner)
    assert res["status"] == "reset_complete"
    assert db.query(Document).count() == 0
    assert db.query(Recipient).count() == 0
    assert db.query(AccessLog).count() == 0
