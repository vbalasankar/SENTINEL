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

_EXTS = {".pcap", ".pcapng"}
_MAX_MB = 50 * 1024 * 1024


class AlertWebSocketManager:
    def __init__(self) -> None:
        self._conns: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._conns.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._conns.discard(ws)

    async def broadcast_json(self, msg: Dict[str, Any]) -> None:
        dead: List[WebSocket] = []
        for ws in list(self._conns):
            try:
                await ws.send_json(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._conns.discard(ws)


def _find_pcap(name: str, cfg: SentinelConfig) -> Path:
    nm = Path(name).name
    if not nm or nm != name:
        raise HTTPException(status_code=400, detail="pcap_name must be a plain filename without directory traversal.")
    if Path(nm).suffix.lower() not in _EXTS:
        raise HTTPException(status_code=400, detail="Only .pcap and .pcapng files are supported.")

    for d in (cfg.pcaps_dir, cfg.sample_data_dir):
        base = d.resolve()
        p = (base / nm).resolve()
        if p.is_relative_to(base) and p.is_file():
            return p

    raise HTTPException(status_code=404, detail=f"PCAP file not found: {nm}")


def create_app(
    config: Optional[SentinelConfig] = None,
    pipeline: Optional[SentinelPipeline] = None,
) -> FastAPI:
    cfg = config or SentinelConfig()
    cfg.ensure_directories()
    pip = pipeline or SentinelPipeline(config=cfg)
    wsm = AlertWebSocketManager()

    app = FastAPI(title="SENTINEL NIDS API", version=__version__)
    app.state.config = cfg
    app.state.pipeline = pip
    app.state.ws_manager = wsm

    @app.get("/api/health", response_model=HealthResponse, tags=["System"])
    async def get_health() -> HealthResponse:
        try:
            ver = check_suricata_installed()
            ok = True
        except Exception:
            ver = None
            ok = False

        sm = pip.store.get_summary()
        return HealthResponse(
            status="ok",
            version=__version__,
            suricata_available=ok,
            suricata_version=ver,
            runtime_note="Ephemeral in-memory session API (not permanently hosted when run in Colab).",
            events_in_memory=sm["events_in_memory"],
            alerts_in_memory=sm["total_alerts"],
            incidents_in_memory=sm["total_incidents"],
        )

    @app.get("/api/alerts", response_model=AlertListResponse, tags=["Alerts"])
    async def list_alerts(
        limit: int = Query(default=100, ge=1, le=2000),
        severity: Optional[str] = Query(default=None, pattern="^(low|medium|high|critical)$"),
        detection_method: Optional[str] = Query(default=None, pattern="^(signature|behavioral|ml)$"),
        src_ip: Optional[str] = Query(default=None),
    ) -> AlertListResponse:
        als = pip.store.get_alerts(limit=limit, severity=severity, detection_method=detection_method, src_ip=src_ip)
        return AlertListResponse(count=len(als), alerts=als)

    @app.get("/api/alerts/{id}", response_model=StandardAlert, tags=["Alerts"])
    async def get_alert(id: str) -> StandardAlert:
        al = pip.store.get_alert_by_id(id)
        if al is None:
            raise HTTPException(status_code=404, detail=f"Alert '{id}' not found.")
        return al

    @app.get("/api/incidents", response_model=IncidentListResponse, tags=["Incidents"])
    async def list_incidents(
        limit: int = Query(default=100, ge=1, le=1000),
        severity: Optional[str] = Query(default=None, pattern="^(low|medium|high|critical)$"),
        status: Optional[str] = Query(default=None, pattern="^(open|investigating|resolved|false_positive)$"),
    ) -> IncidentListResponse:
        incs = pip.store.get_incidents(limit=limit, severity=severity, status=status)
        return IncidentListResponse(count=len(incs), incidents=incs)

    @app.get("/api/incidents/{id}", response_model=Incident, tags=["Incidents"])
    async def get_incident(id: str) -> Incident:
        inc = pip.store.get_incident_by_id(id)
        if inc is None:
            raise HTTPException(status_code=404, detail=f"Incident '{id}' not found.")
        return inc

    @app.patch("/api/incidents/{id}", response_model=Incident, tags=["Incidents"])
    async def update_incident(id: str, payload: IncidentUpdateRequest) -> Incident:
        upd = pip.store.update_incident(incident_id=id, status=payload.status, note=payload.note)
        if upd is None:
            raise HTTPException(status_code=404, detail=f"Incident '{id}' not found.")
        return upd

    @app.get("/api/analytics/summary", response_model=SummaryResponse, tags=["Analytics"])
    async def get_analytics_summary() -> SummaryResponse:
        return SummaryResponse(**pip.store.get_summary())

    @app.get("/api/analytics/detections", response_model=DetectionAnalyticsResponse, tags=["Analytics"])
    async def get_detection_analytics() -> DetectionAnalyticsResponse:
        return DetectionAnalyticsResponse(**pip.store.get_detection_analytics())

    @app.get("/api/analytics/ml", tags=["Analytics"])
    async def get_ml_analytics() -> Dict[str, Any]:
        p = cfg.reports_dir / "ml_evaluation.json"
        if not p.is_file():
            raise HTTPException(status_code=404, detail="ML evaluation report not found.")
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise HTTPException(status_code=500, detail=f"Invalid ML report JSON: {e}") from e

    @app.get("/api/traffic/stats", response_model=TrafficStatsResponse, tags=["Traffic"])
    async def get_traffic_stats(top_n: int = Query(default=10, ge=1, le=50)) -> TrafficStatsResponse:
        return TrafficStatsResponse(**pip.store.get_traffic_stats(top_n=top_n))

    @app.get("/api/pcaps", response_model=PcapListResponse, tags=["Processing"])
    async def list_available_pcaps() -> PcapListResponse:
        out: Set[str] = set()
        for d in (cfg.pcaps_dir, cfg.sample_data_dir):
            if d.is_dir():
                for p in d.iterdir():
                    if p.is_file() and p.suffix.lower() in _EXTS:
                        out.add(p.name)
        return PcapListResponse(pcaps=sorted(out))

    @app.post("/api/process-pcap", response_model=ProcessPcapResponse, tags=["Processing"])
    async def process_pcap_endpoint(
        file: Optional[UploadFile] = File(default=None),
        pcap_name: Optional[str] = Form(default=None),
        include_behavioral: bool = Form(default=True),
    ) -> ProcessPcapResponse:
        tgt: Optional[Path] = None

        if file is not None and file.filename:
            nm = Path(file.filename).name
            if Path(nm).suffix.lower() not in _EXTS:
                raise HTTPException(status_code=400, detail="Unsupported file extension. Upload a .pcap or .pcapng file.")
            cfg.pcaps_dir.mkdir(parents=True, exist_ok=True)
            dst = cfg.pcaps_dir / nm

            sz = 0
            with dst.open("wb") as f:
                while True:
                    chk = await file.read(1024 * 1024)
                    if not chk:
                        break
                    sz += len(chk)
                    if sz > _MAX_MB:
                        f.close()
                        dst.unlink(missing_ok=True)
                        raise HTTPException(status_code=413, detail="PCAP exceeds 50 MB limit.")
                    f.write(chk)

            if sz == 0:
                dst.unlink(missing_ok=True)
                raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty (0 bytes).")
            tgt = dst
        elif pcap_name:
            tgt = _find_pcap(pcap_name, cfg)
        else:
            raise HTTPException(status_code=400, detail="Provide either a multipart 'file' upload or an existing 'pcap_name'.")

        try:
            res = await run_in_threadpool(pip.process_pcap, tgt, None, True, include_behavioral)
        except FileNotFoundError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        except RuntimeError as e:
            raise HTTPException(status_code=422, detail=f"Suricata processing error: {e}") from e

        als: List[StandardAlert] = res["new_alerts"]
        if als:
            await wsm.broadcast_json({
                "type": "new_alerts",
                "source": res["source"],
                "count": len(als),
                "alerts": [a.model_dump(mode="json") for a in als[:50]],
            })

        return ProcessPcapResponse(**res)

    @app.post("/api/reset", response_model=ResetResponse, tags=["System"])
    async def reset_store() -> ResetResponse:
        pip.reset()
        return ResetResponse(status="reset", message="In-memory events, alerts, and incidents cleared.")

    @app.websocket("/ws/alerts")
    async def websocket_alerts(ws: WebSocket) -> None:
        await wsm.connect(ws)
        try:
            als = pip.store.get_alerts(limit=25)
            await ws.send_json({
                "type": "snapshot",
                "summary": pip.store.get_summary(),
                "alerts": [a.model_dump(mode="json") for a in als],
            })
            while True:
                msg = await ws.receive_text()
                if msg.strip().lower() == "ping":
                    await ws.send_json({"type": "pong"})
        except WebSocketDisconnect:
            wsm.disconnect(ws)
        except Exception:
            wsm.disconnect(ws)

    return app


app = create_app()
