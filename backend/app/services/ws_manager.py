"""WebSocket Broadcast Manager for Real-Time Monitoring and Anomaly Notifications."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, Set

from fastapi import WebSocket


class MonitoringWSManager:
    """Manages active WebSocket clients and thread-safe broadcasts."""

    def __init__(self):
        self.active_connections: Set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.add(websocket)
        self._loop = asyncio.get_running_loop()

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections.discard(websocket)

    async def broadcast(self, event_type: str, data: Dict[str, Any]) -> None:
        if not self.active_connections:
            return
        payload = {"type": event_type, "data": data}
        dead: list[WebSocket] = []
        for connection in list(self.active_connections):
            try:
                await connection.send_json(payload)
            except Exception:
                dead.append(connection)
        for conn in dead:
            self.disconnect(conn)

    def broadcast_sync(self, event_type: str, data: Dict[str, Any]) -> None:
        """Schedule a broadcast from synchronous background worker threads."""
        if self._loop and self._loop.is_running() and self.active_connections:
            asyncio.run_coroutine_threadsafe(self.broadcast(event_type, data), self._loop)


ws_manager = MonitoringWSManager()
