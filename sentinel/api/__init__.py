"""FastAPI backend endpoints and WebSocket handlers (Phase 8)."""

from sentinel.api.main import AlertWebSocketManager, app, create_app

__all__ = ["AlertWebSocketManager", "app", "create_app"]
