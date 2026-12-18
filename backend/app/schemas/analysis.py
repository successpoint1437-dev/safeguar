from typing import List, Optional
from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    source: str = Field(default="Android Client", max_length=200)
    content: str = Field(..., min_length=1, max_length=20000)
    subject: Optional[str] = Field(default=None, max_length=500)


class AnalyzeResponse(BaseModel):
    scan_id: int
    module: str
    prediction: str
    risk_category: str
    calibrated_score: float
    model_version: str
    indicators: List[str]
    recommendations: List[str]


class HistoryItemResponse(BaseModel):
    scan_id: int
    module: str
    source_label: str
    redacted_preview: str
    prediction: str
    risk_category: str
    calibrated_score: float
    model_version: str
    created_at: str


class HealthResponse(BaseModel):
    status: str
    models_loaded: int
    database: str
