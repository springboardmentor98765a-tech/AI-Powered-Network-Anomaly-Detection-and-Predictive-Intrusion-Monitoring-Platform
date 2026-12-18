import atexit
import logging
import threading
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import delete, update

from app.database import SessionLocal
from app.monitoring.batch_writer import BatchWriter
from app.monitoring.capture_service import capture_service
from app.monitoring.db_models import CaptureSession
from app.monitoring.packet_parser import PacketParser
from app.monitoring.tshark import CaptureError, get_interface

logger = logging.getLogger("netshield.manager")


class MonitoringManager:
    """Connects capture, parsing and saving into one monitoring session."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._session_id: Optional[int] = None
        self._writer: Optional[BatchWriter] = None
        self._parser: Optional[PacketParser] = None

    # ---------------- public API ----------------

    def start(self, interface_id: str, user_id: Optional[int] = None) -> dict:
        with self._lock:
            self._reap_if_dead()
            if self._session_id is not None:
                raise CaptureError(
                    "already_running", "Monitoring is already running. Stop it before starting again."
                )

            info = get_interface(interface_id)
            if info is None:
                raise CaptureError("invalid_interface", "That interface is not available or not authorized.")
            if info["is_up"] is False:
                raise CaptureError("interface_down", "That interface is not connected (down).")

            parser = PacketParser(info)
            session_id = self._create_session_row(info, user_id, parser.stats()["local_addresses"])
            writer = BatchWriter(session_id)
            writer.start()

            try:
                capture_service.start(
                    info["id"],
                    handler=self._make_handler(parser, writer),
                    started_by=f"user:{user_id}" if user_id else None,
                )
            except CaptureError:
                writer.stop()
                self._delete_session_row(session_id)   # a failed start leaves nothing behind
                raise
            except Exception as exc:
                writer.stop()
                self._delete_session_row(session_id)
                raise CaptureError("capture_failed", f"Capture failed: {exc}") from exc

            self._session_id = session_id
            self._writer = writer
            self._parser = parser
            logger.info("Monitoring session %s started on %s", session_id, info["name"])
            return self.status()

    def stop(self) -> dict:
        with self._lock:
            if self._session_id is None:
                raise CaptureError("not_running", "Monitoring is not running.")

            before = capture_service.status()
            final_status = "stopped"
            reason = None
            if before["state"] == "error":
                final_status = "error"
                reason = (before.get("last_error") or {}).get("message")

            try:
                cap = capture_service.stop()
            except CaptureError:
                cap = capture_service.status()   # it had already stopped
            return self._finalize(final_status, cap, reason)

    def status(self) -> dict:
        with self._lock:
            self._reap_if_dead()
            out = capture_service.status()
            out["session_id"] = self._session_id
            out["storage"] = self._writer.status() if self._writer else None
            out["malformed"] = self._parser.malformed if self._parser else 0
            return out

    def shutdown(self) -> None:
        """Called when the server stops: close the session and end TShark."""
        with self._lock:
            if self._session_id is not None:
                try:
                    self.stop()
                except Exception:
                    logger.exception("Could not close the monitoring session cleanly")
            capture_service.shutdown()

    def mark_interrupted_sessions(self) -> int:
        """At server start: sessions still 'running' belong to a crash or restart."""
        db = SessionLocal()
        try:
            result = db.execute(
                update(CaptureSession)
                .where(CaptureSession.status == "running")
                .values(
                    status="interrupted",
                    stopped_at=datetime.now(timezone.utc),
                    stop_reason="Server stopped while monitoring",
                )
            )
            db.commit()
            return result.rowcount or 0
        finally:
            db.close()

    # ---------------- internals ----------------

    @staticmethod
    def _make_handler(parser: PacketParser, writer: BatchWriter):
        def handle(line: str) -> None:
            record = parser.parse(line)
            if record is not None:
                writer.add(record)

        return handle

    def _reap_if_dead(self) -> None:
        """If the capture died by itself, close its session instead of leaving it 'running'."""
        if self._session_id is None:
            return
        cap = capture_service.status()
        if cap["state"] not in ("error", "stopped"):
            return
        status = "error" if cap["state"] == "error" else "stopped"
        reason = (cap.get("last_error") or {}).get("message")
        try:
            capture_service.stop()          # releases the process and the threads
        except CaptureError:
            pass
        self._finalize(status, capture_service.status(), reason)

    def _finalize(self, status: str, cap: dict, reason: Optional[str]) -> dict:
        writer, parser, session_id = self._writer, self._parser, self._session_id
        writer.stop()                        # saves the packets still waiting

        db = SessionLocal()
        try:
            db.execute(
                update(CaptureSession)
                .where(CaptureSession.id == session_id)
                .values(
                    status=status,
                    stopped_at=datetime.now(timezone.utc),
                    packets_captured=cap["packets_captured"],
                    queue_dropped=cap["queue_dropped"],
                    db_dropped=writer.dropped,
                    malformed=parser.malformed,
                    stop_reason=reason[:255] if reason else None,
                )
            )
            db.commit()
        except Exception:
            db.rollback()
            logger.exception("Could not update session %s", session_id)
        finally:
            db.close()

        summary = {
            "session_id": session_id,
            "status": status,
            "packets_captured": cap["packets_captured"],
            "packets_stored": writer.stored,
            "bytes_total": writer.bytes_stored,
            "queue_dropped": cap["queue_dropped"],
            "db_dropped": writer.dropped,
            "malformed": parser.malformed,
            "db_errors": writer.errors,
            "stop_reason": reason,
        }
        self._session_id = None
        self._writer = None
        self._parser = None
        logger.info("Monitoring session %s ended (%s)", session_id, status)
        return summary

    @staticmethod
    def _create_session_row(info: dict, user_id: Optional[int], local_addresses: list) -> int:
        db = SessionLocal()
        try:
            row = CaptureSession(
                interface_id=info["id"],
                interface_name=info["name"],
                started_by=user_id,
                status="running",
                local_addresses=local_addresses,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            return row.id
        finally:
            db.close()

    @staticmethod
    def _delete_session_row(session_id: int) -> None:
        db = SessionLocal()
        try:
            db.execute(delete(CaptureSession).where(CaptureSession.id == session_id))
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()


# One shared manager for the whole application
monitoring_manager = MonitoringManager()

# Safety net: if Python exits normally, end the capture so no TShark process is left behind
atexit.register(monitoring_manager.shutdown)