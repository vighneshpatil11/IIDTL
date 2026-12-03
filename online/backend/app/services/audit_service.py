"""Audit logging service for document access events."""

import logging
import re
from typing import List, Optional
from sqlalchemy import or_
from sqlalchemy.orm import Session
from shared.utils.identifiers import generate_event_id
from online.backend.app.database.models import AccessLog, Document, Recipient

logger = logging.getLogger(__name__)

_SECRET_PATTERN = re.compile(
    r"((?:private_key|wrapped_dek|dek|secret_key|password|token)\s*[:=]\s*\S+|bearer\s+\S+|eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+(?:\.[A-Za-z0-9\-_]+)?)",
    re.IGNORECASE,
)


def _sanitize_log_text(val: Optional[str], max_len: int = 255) -> Optional[str]:
    """Scrub secret-like material before persisting metadata to access_logs."""
    if not val:
        return None
    cleaned = _SECRET_PATTERN.sub("[REDACTED]", str(val))
    return cleaned[:max_len]


class AuditService:
    @staticmethod
    def log_event(
        db: Session,
        document_id: Optional[str],
        recipient_id: Optional[str],
        event_type: str,
        result: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        owner_id: Optional[str] = None,
    ) -> Optional[AccessLog]:
        """Record an access or decryption event safely without crashing the caller."""
        try:
            resolved_owner_id = owner_id
            if not resolved_owner_id and document_id:
                doc = db.query(Document).filter(Document.id == document_id).first()
                if doc:
                    resolved_owner_id = doc.owner_id
            if not resolved_owner_id and recipient_id:
                rec = db.query(Recipient).filter(Recipient.id == recipient_id).first()
                if rec:
                    resolved_owner_id = rec.owner_id

            log = AccessLog(
                id=generate_event_id(),
                owner_id=str(resolved_owner_id)[:64] if resolved_owner_id else None,
                document_id=str(document_id)[:64] if document_id else None,
                recipient_id=str(recipient_id)[:64] if recipient_id else None,
                event_type=str(event_type)[:64],
                result=str(result)[:32],
                ip_address=str(ip_address)[:64] if ip_address else None,
                user_agent=_sanitize_log_text(user_agent, 255),
            )
            db.add(log)
            db.commit()
            db.refresh(log)
            return log
        except Exception as e:
            try:
                db.rollback()
            except Exception:
                pass
            logger.warning(f"Failed to record access log: {e}")
            return None

    @staticmethod
    def get_document_logs(
        db: Session,
        document_id: Optional[str] = None,
        owner_id: Optional[str] = None,
    ) -> List[AccessLog]:
        """Query access logs, strictly scoped to owner_id when provided."""
        query = db.query(AccessLog)
        if owner_id:
            owner_doc_ids = [d.id for d in db.query(Document.id).filter(Document.owner_id == owner_id).all()]
            owner_rec_ids = [r.id for r in db.query(Recipient.id).filter(Recipient.owner_id == owner_id).all()]
            filters = [AccessLog.owner_id == owner_id]
            if owner_doc_ids:
                filters.append(AccessLog.document_id.in_(owner_doc_ids))
            if owner_rec_ids:
                filters.append(AccessLog.recipient_id.in_(owner_rec_ids))
            query = query.filter(or_(*filters))
        if document_id:
            query = query.filter(AccessLog.document_id == document_id)
        return query.order_by(AccessLog.timestamp.desc()).all()
