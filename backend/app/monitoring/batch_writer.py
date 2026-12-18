import logging
import threading
import time
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import insert, update

from app.database import SessionLocal
from app.monitoring.db_models import CapturedPacket, CaptureSession
from app.monitoring.packet_parser import PacketRecord

logger = logging.getLogger("netshield.writer")

BATCH_SIZE = 500          # save as soon as this many packets are waiting
FLUSH_INTERVAL = 2.0      # ...or after this many seconds, even if fewer are waiting
MAX_PENDING = 20_000      # memory limit. More than this waiting means the database is too slow
RETRIES = 1               # one more attempt if a batch fails


class BatchWriter:
    """Saves PacketRecords for ONE capture session, in batches."""

    def __init__(self, session_id: int) -> None:
        self.session_id = session_id
        self._cond = threading.Condition()
        self._pending: list[dict] = []
        self._running = False
        self._thread: Optional[threading.Thread] = None

        self.stored = 0
        self.bytes_stored = 0
        self.batches = 0
        self.dropped = 0       # packets that could not be saved
        self.errors = 0        # failed save attempts
        self.last_error: Optional[str] = None
        self.last_flush_at: Optional[float] = None

    # ---------------- control ----------------

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(target=self._run, name="netshield-db-writer", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Save everything that is still waiting, then end the thread."""
        with self._cond:
            self._running = False
            self._cond.notify_all()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=15)
            if thread.is_alive():
                logger.warning("Database writer did not finish in time")
        self._thread = None

    # ---------------- adding packets ----------------

    def add(self, record: PacketRecord) -> None:
        try:
            captured_at = datetime.fromtimestamp(record.timestamp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            self.dropped += 1
            return

        row = {
            "session_id": self.session_id,
            "captured_at": captured_at,
            "src_ip": record.src_ip,
            "dst_ip": record.dst_ip,
            "src_port": record.src_port,
            "dst_port": record.dst_port,
            "transport": record.transport,
            "protocol": record.protocol[:40],
            "basis": record.basis,
            "encrypted": record.encrypted,
            "length": record.length,
            "direction": record.direction,
            "tcp_flags": record.tcp_flags,
            "stack": record.stack,
        }
        with self._cond:
            if len(self._pending) >= MAX_PENDING:
                self.dropped += 1          # counted, never hidden
                return
            self._pending.append(row)
            if len(self._pending) >= BATCH_SIZE:
                self._cond.notify()

    # ---------------- the saving thread ----------------

    def _run(self) -> None:
        while True:
            with self._cond:
                if self._running and len(self._pending) < BATCH_SIZE:
                    self._cond.wait(timeout=FLUSH_INTERVAL)   # time-based flush
                batch = self._pending
                self._pending = []
                finished = not self._running
            if batch:
                self._write(batch)
            if finished:
                with self._cond:
                    if not self._pending:
                        break

    def _write(self, rows: list[dict]) -> None:
        total_bytes = sum(r["length"] for r in rows)
        for attempt in range(1 + RETRIES):
            db = SessionLocal()
            try:
                db.execute(insert(CapturedPacket), rows)            # one bulk insert
                # Session totals change in the SAME transaction as the packets,
                # so the totals always match the rows, even after a crash.
                db.execute(
                    update(CaptureSession)
                    .where(CaptureSession.id == self.session_id)
                    .values(
                        packets_stored=CaptureSession.packets_stored + len(rows),
                        bytes_total=CaptureSession.bytes_total + total_bytes,
                    )
                )
                db.commit()
                self.stored += len(rows)
                self.bytes_stored += total_bytes
                self.batches += 1
                self.last_flush_at = time.time()
                return
            except Exception as exc:
                db.rollback()
                self.errors += 1
                self.last_error = f"{type(exc).__name__}: {str(exc)[:200]}"
                logger.error("Saving a batch of %d packets failed: %s", len(rows), self.last_error)
                if attempt < RETRIES:
                    time.sleep(0.5)
            finally:
                db.close()
        self.dropped += len(rows)   # still failing after the retry: count them as lost

    def status(self) -> dict:
        with self._cond:
            pending = len(self._pending)
        return {
            "stored": self.stored,
            "pending": pending,
            "batches": self.batches,
            "dropped": self.dropped,
            "errors": self.errors,
            "last_error": self.last_error,
            "last_flush_at": self.last_flush_at,
        }