import json
from typing import List, Optional
from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session
from app.config import API_AUTH_TOKEN
from app.database.models import DetectionResult, ProtectionEvent, ScanHistory
from app.database.session import get_db
from app.schemas.analysis import AnalyzeRequest, AnalyzeResponse, HealthResponse, HistoryItemResponse
from app.services.ml_service import ml_service, redact_sensitive

router = APIRouter(prefix="/api", tags=["ShieldGuard"])


def verify_optional_token(authorization: Optional[str] = Header(default=None)):
    if API_AUTH_TOKEN:
        expected = f"Bearer {API_AUTH_TOKEN}"
        if authorization != expected:
            raise HTTPException(status_code=401, detail="Invalid or missing Bearer token")


def _persist_scan(db: Session, source: str, raw_content: str, res: dict) -> AnalyzeResponse:
    scan = ScanHistory(
        module=res["module"],
        source_label=source[:200],
        redacted_preview=redact_sensitive(raw_content),
    )
    db.add(scan)
    db.flush()

    det = DetectionResult(
        scan_id=scan.id,
        prediction_label=res["prediction"],
        risk_category=res["risk_category"],
        calibrated_score=res["calibrated_score"],
        model_version=res["model_version"],
        indicators_json=json.dumps(res["indicators"]),
    )
    db.add(det)

    evt = ProtectionEvent(
        scan_id=scan.id,
        action_taken="WARNED" if res["risk_category"] != "LOWER RISK" else "ALLOWED",
        auto_blocked=res["risk_category"] == "CONFIRMED THREAT",
    )
    db.add(evt)
    db.commit()
    db.refresh(scan)

    return AnalyzeResponse(scan_id=scan.id, **res)


@router.get("/health", response_model=HealthResponse)
def health():
    return HealthResponse(status="ok", models_loaded=len(ml_service.models), database="connected")


@router.post("/sms/analyze", response_model=AnalyzeResponse, dependencies=[Depends(verify_optional_token)])
def analyze_sms(payload: AnalyzeRequest, db: Session = Depends(get_db)):
    res = ml_service.predict_sms(payload.content)
    return _persist_scan(db, payload.source, payload.content, res)


@router.post("/url/analyze", response_model=AnalyzeResponse, dependencies=[Depends(verify_optional_token)])
def analyze_url(payload: AnalyzeRequest, db: Session = Depends(get_db)):
    res = ml_service.predict_url(payload.content)
    return _persist_scan(db, payload.source, payload.content, res)


@router.post("/email/analyze", response_model=AnalyzeResponse, dependencies=[Depends(verify_optional_token)])
def analyze_email(payload: AnalyzeRequest, db: Session = Depends(get_db)):
    res = ml_service.predict_email(payload.subject or "", payload.content)
    return _persist_scan(db, payload.source, f"{payload.subject or ''} {payload.content}", res)


@router.post("/call/analyze", response_model=AnalyzeResponse, dependencies=[Depends(verify_optional_token)])
def analyze_call(payload: AnalyzeRequest, db: Session = Depends(get_db)):
    res = ml_service.predict_call_transcript(payload.content)
    return _persist_scan(db, payload.source, payload.content, res)


@router.get("/history", response_model=List[HistoryItemResponse], dependencies=[Depends(verify_optional_token)])
def get_history(limit: int = 50, db: Session = Depends(get_db)):
    rows = db.query(ScanHistory).order_by(ScanHistory.created_at.desc()).limit(limit).all()
    items = []
    for s in rows:
        if not s.result:
            continue
        items.append(
            HistoryItemResponse(
                scan_id=s.id,
                module=s.module,
                source_label=s.source_label,
                redacted_preview=s.redacted_preview,
                prediction=s.result.prediction_label,
                risk_category=s.result.risk_category,
                calibrated_score=s.result.calibrated_score,
                model_version=s.result.model_version,
                created_at=s.created_at.isoformat(),
            )
        )
    return items


@router.delete("/history/{scan_id}", dependencies=[Depends(verify_optional_token)])
def delete_history(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanHistory).filter(ScanHistory.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found")
    db.delete(scan)
    db.commit()
    return {"deleted": scan_id}
