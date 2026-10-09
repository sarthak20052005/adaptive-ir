"""
POST /api/evidence/analyze - upload a raw log/CSV/JSON evidence file and run it
through the full engine pipeline (model prediction + static & adaptative
playbook), returning the canonical investigation object.
"""

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.core.dependencies import get_db
from app.core.rbac import require_analyst
from app.models.user import User
from app.schemas.dashboard import InvestigationResponse
from app.services import evidence_log_service

router = APIRouter()

MAX_EVIDENCE_BYTES = 5 * 1024 * 1024


@router.post(
    "/analyze",
    response_model=InvestigationResponse,
    summary="Analyze an uploaded log/evidence file and generate the playbook",
)
async def analyze_evidence(
    file: UploadFile = File(
        ..., description="Log file (csv, tsv, json, jsonl, ndjson, txt, log)"
    ),
    incident_id: Optional[str] = Form(
        default=None, description="Optional id to store the resulting incident as"
    ),
    title: Optional[str] = Form(
        default=None, description="Optional display title for the incident"
    ),
    asset_id: Optional[str] = Form(
        default=None,
        description="Asset to scope the incident to; else matched/created by host",
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> InvestigationResponse:
    raw = await file.read(MAX_EVIDENCE_BYTES + 1)
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Evidence file exceeds the 5 MB upload limit",
        )

    text = raw.decode("utf-8", errors="replace")
    filename = file.filename or "evidence.log"

    try:
        return evidence_log_service.run_evidence_analysis(
            db=db,
            filename=filename,
            content=text,
            incident_id=incident_id,
            title=title,
            asset_id=asset_id,
            user_id=current_user.id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc