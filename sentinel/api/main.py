"""FastAPI backend for SENTINEL NIDS (Phase 8).

Note on Hosting:
When launched inside Google Colab, this API runs inside a temporary, ephemeral
session runtime and is not permanently hosted.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import (
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.concurrency import run_in_threadpool

from sentinel import __version__
from sentinel.api.schemas import (
    AlertListResponse,
    DetectionAnalyticsResponse,
    HealthResponse,
    IncidentListResponse,
    IncidentUpdateRequest,
    PcapListResponse,
    ProcessPcapResponse,
    ResetResponse,
    SummaryResponse,
    TrafficStatsResponse,
)
from sentinel.core.config import SentinelConfig
from sentinel.core.pipeline import SentinelPipeline
from sentinel.core.schemas import Incident, StandardAlert
from sentinel.detection.suricata_runner import check_suricata_installed

_ALLOWED_PCAP_EXTENSIONS = {".pcap", ".pcapng"}
_MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB guardrail for Colab / local disk


class AlertWebSocketManager:
    """Manages active WebSocket clients subscribed to live alert broadcasts."""

    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self._connections.discard(websocket)

    async def broadcast_json(self, payload: Dict[str, Any]) -> None:
        stale: List[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self._connections.discard(ws)


def _resolve_existing_pcap(pcap_name: str, cfg: SentinelConfig) -> Path:
    """Safely resolve a server-side PCAP filename inside permitted directories."""
    sanitized = Path(pcap_name).name
    if not sanitized or sanitized != pcap_name:
        raise HTTPException(
            status_code=400,
            detail="pcap_name must be a plain filename without directory traversal.",
        )
    if Path(sanitized).suffix.lower() not in _ALLOWED_PCAP_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Only .pcap and .pcapng files are supported.",
        )

    for base_dir in (cfg.pcaps_dir, cfg.sample_data_dir):
        base_resolved = base_dir.resolve()
        candidate = (base_resolved / sanitized).resolve()
        if candidate.is_relative_to(base_resolved) and candidate.is_file():
            return candidate

    raise HTTPException(status_code=404, detail=f"PCAP file not found: {sanitized}")


def create_app(
    config: Optional[SentinelConfig] = None,
    pipeline: Optional[SentinelPipeline] = None,
) -> FastAPI:
    """Application factory creating a configured FastAPI instance."""
    cfg = config or SentinelConfig()
    cfg.ensure_directories()
    active_pipeline = pipeline or SentinelPipeline(config=cfg)
    ws_manager = AlertWebSocketManager()

    app = FastAPI(
        title="SENTINEL NIDS API",
        description=(
            "REST & WebSocket backend for SENTINEL: signature-based detection, "
            "behavioral analytics, alert correlation, and weighted risk scoring. "
            "Designed for ephemeral Colab/local sessions without a traditional database."
        ),
        version=__version__,
    )
    app.state.config = cfg
    app.state.pipeline = active_pipeline
    app.state.ws_manager = ws_manager

    @app.get("/api/health", response_model=HealthResponse, tags=["System"])
    async def get_health() -> HealthResponse:
        try:
            suricata_ver = check_suricata_installed()
            suricata_ok = True
        except Exception:
            suricata_ver = None
            suricata_ok = False

        summary = active_pipeline.store.get_summary()
        return HealthResponse(
            status="ok",
            version=__version__,
            suricata_available=suricata_ok,
            suricata_version=suricata_ver,
            runtime_note="Ephemeral in-memory session API (not permanently hosted when run in Colab).",
            events_in_memory=summary["events_in_memory"],
            alerts_in_memory=summary["total_alerts"],
            incidents_in_memory=summary["total_incidents"],
        )

    @app.get("/api/alerts", response_model=AlertListResponse, tags=["Alerts"])
    async def list_alerts(
        limit: int = Query(default=100, ge=1, le=2000),
        severity: Optional[str] = Query(default=None, pattern="^(low|medium|high|critical)$"),
        detection_method: Optional[str] = Query(default=None, pattern="^(signature|behavioral|ml)$"),
        src_ip: Optional[str] = Query(default=None),
    ) -> AlertListResponse:
        alerts = active_pipeline.store.get_alerts(
            limit=limit,
            severity=severity,
            detection_method=detection_method,
            src_ip=src_ip,
        )
        return AlertListResponse(count=len(alerts), alerts=alerts)

    @app.get("/api/alerts/{id}", response_model=StandardAlert, tags=["Alerts"])
    async def get_alert(id: str) -> StandardAlert:
        alert = active_pipeline.store.get_alert_by_id(id)
        if alert is None:
            raise HTTPException(status_code=404, detail=f"Alert '{id}' not found.")
        return alert

    @app.get("/api/incidents", response_model=IncidentListResponse, tags=["Incidents"])
    async def list_incidents(
        limit: int = Query(default=100, ge=1, le=1000),
        severity: Optional[str] = Query(default=None, pattern="^(low|medium|high|critical)$"),
        status: Optional[str] = Query(default=None, pattern="^(open|investigating|resolved|false_positive)$"),
    ) -> IncidentListResponse:
        incidents = active_pipeline.store.get_incidents(
            limit=limit,
            severity=severity,
            status=status,
        )
        return IncidentListResponse(count=len(incidents), incidents=incidents)

    @app.get("/api/incidents/{id}", response_model=Incident, tags=["Incidents"])
    async def get_incident(id: str) -> Incident:
        incident = active_pipeline.store.get_incident_by_id(id)
        if incident is None:
            raise HTTPException(status_code=404, detail=f"Incident '{id}' not found.")
        return incident

    @app.patch("/api/incidents/{id}", response_model=Incident, tags=["Incidents"])
    async def update_incident(id: str, payload: IncidentUpdateRequest) -> Incident:
        updated = active_pipeline.store.update_incident(
            incident_id=id,
            status=payload.status,
            note=payload.note,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Incident '{id}' not found.")
        return updated

    @app.get("/api/analytics/summary", response_model=SummaryResponse, tags=["Analytics"])
    async def get_analytics_summary() -> SummaryResponse:
        return SummaryResponse(**active_pipeline.store.get_summary())

    @app.get("/api/analytics/detections", response_model=DetectionAnalyticsResponse, tags=["Analytics"])
    async def get_detection_analytics() -> DetectionAnalyticsResponse:
        return DetectionAnalyticsResponse(**active_pipeline.store.get_detection_analytics())

    @app.get("/api/analytics/ml", tags=["Analytics"])
    async def get_ml_analytics() -> Dict[str, Any]:
        eval_path = cfg.reports_dir / "ml_evaluation.json"
        if not eval_path.is_file():
            raise HTTPException(
                status_code=404,
                detail="ML evaluation report not found. Run Notebook 06 to generate reports/ml_evaluation.json.",
            )
        try:
            return json.loads(eval_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=500, detail=f"Invalid ML report JSON: {exc}") from exc

    @app.get("/api/traffic/stats", response_model=TrafficStatsResponse, tags=["Traffic"])
    async def get_traffic_stats(
        top_n: int = Query(default=10, ge=1, le=50),
    ) -> TrafficStatsResponse:
        return TrafficStatsResponse(**active_pipeline.store.get_traffic_stats(top_n=top_n))

    @app.get("/api/pcaps", response_model=PcapListResponse, tags=["Processing"])
    async def list_available_pcaps() -> PcapListResponse:
        found: Set[str] = set()
        for base_dir in (cfg.pcaps_dir, cfg.sample_data_dir):
            if base_dir.is_dir():
                for path in base_dir.iterdir():
                    if path.is_file() and path.suffix.lower() in _ALLOWED_PCAP_EXTENSIONS:
                        found.add(path.name)
        return PcapListResponse(pcaps=sorted(found))

    @app.post("/api/process-pcap", response_model=ProcessPcapResponse, tags=["Processing"])
    async def process_pcap_endpoint(
        file: Optional[UploadFile] = File(default=None),
        pcap_name: Optional[str] = Form(default=None),
        include_behavioral: bool = Form(default=True),
    ) -> ProcessPcapResponse:
        target_pcap: Optional[Path] = None

        if file is not None and file.filename:
            safe_name = Path(file.filename).name
            if Path(safe_name).suffix.lower() not in _ALLOWED_PCAP_EXTENSIONS:
                raise HTTPException(
                    status_code=400,
                    detail="Unsupported file extension. Upload a .pcap or .pcapng file.",
                )
            cfg.pcaps_dir.mkdir(parents=True, exist_ok=True)
            dest_path = cfg.pcaps_dir / safe_name

            total_bytes = 0
            with dest_path.open("wb") as out_handle:
                while True:
                    chunk = await file.read(1024 * 1024)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > _MAX_UPLOAD_BYTES:
                        out_handle.close()
                        dest_path.unlink(missing_ok=True)
                        raise HTTPException(
                            status_code=413,
                            detail=f"PCAP exceeds {_MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.",
                        )
                    out_handle.write(chunk)

            if total_bytes == 0:
                dest_path.unlink(missing_ok=True)
                raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty (0 bytes).")
            target_pcap = dest_path
        elif pcap_name:
            target_pcap = _resolve_existing_pcap(pcap_name, cfg)
        else:
            raise HTTPException(
                status_code=400,
                detail="Provide either a multipart 'file' upload or an existing 'pcap_name'.",
            )

        try:
            result = await run_in_threadpool(
                active_pipeline.process_pcap,
                target_pcap,
                None,
                True,
                include_behavioral,
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=422, detail=f"Suricata processing error: {exc}") from exc

        new_alerts: List[StandardAlert] = result["new_alerts"]
        if new_alerts:
            await ws_manager.broadcast_json(
                {
                    "type": "new_alerts",
                    "source": result["source"],
                    "count": len(new_alerts),
                    "alerts": [a.model_dump(mode="json") for a in new_alerts[:50]],
                }
            )

        return ProcessPcapResponse(**result)

    @app.post("/api/reset", response_model=ResetResponse, tags=["System"])
    async def reset_store() -> ResetResponse:
        active_pipeline.reset()
        return ResetResponse(status="reset", message="In-memory events, alerts, and incidents cleared.")

    @app.websocket("/ws/alerts")
    async def websocket_alerts(websocket: WebSocket) -> None:
        await ws_manager.connect(websocket)
        try:
            recent = active_pipeline.store.get_alerts(limit=25)
            await websocket.send_json(
                {
                    "type": "snapshot",
                    "summary": active_pipeline.store.get_summary(),
                    "alerts": [a.model_dump(mode="json") for a in recent],
                }
            )
            while True:
                msg = await websocket.receive_text()
                if msg.strip().lower() == "ping":
                    await websocket.send_json({"type": "pong"})
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)
        except Exception:
            ws_manager.disconnect(websocket)

    return app


app = create_app()
