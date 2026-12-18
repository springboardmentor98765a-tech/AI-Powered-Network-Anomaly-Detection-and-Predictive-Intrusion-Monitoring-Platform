import logging
import queue
import subprocess
import threading
import time
from collections import deque
from typing import Callable, Optional

import psutil

from app.monitoring.tshark import (
    CREATE_NO_WINDOW,
    CaptureError,
    classify_error,
    get_interface,
    require_tshark,
    tshark_version,
)

logger = logging.getLogger("netshield.capture")

QUEUE_SIZE = 10_000      # lines waiting for the processing thread
STARTUP_TIMEOUT = 5.0    # seconds to wait for TShark to begin capturing
STOP_TIMEOUT = 5.0       # seconds to wait for threads to finish on stop

# The ONLY fields TShark prints. Each packet becomes one tab-separated line.
# There is no payload, no URL, no host name and no DNS query name.
CAPTURE_FIELDS = (
    "frame.time_epoch",   # 0  capture time (seconds since 1970)
    "ip.src",             # 1  IPv4 source
    "ip.dst",             # 2  IPv4 destination
    "ipv6.src",           # 3  IPv6 source
    "ipv6.dst",           # 4  IPv6 destination
    "tcp.srcport",        # 5
    "tcp.dstport",        # 6
    "udp.srcport",        # 7
    "udp.dstport",        # 8
    "frame.protocols",    # 9  protocol stack, for example eth:ethertype:ip:tcp:tls
    "frame.len",          # 10 packet size in bytes (same as Wireshark's Frame length)
    "tcp.flags",          # 11 TCP flags (used later for connection tracking)
)


def build_command(tshark_path: str, interface_id: str) -> list[str]:
    command = [
        tshark_path,
        "-i", interface_id,
        "-n",                      # never look up host names (it would create extra DNS traffic)
        "-p",                      # no promiscuous mode: only this computer's own traffic
        "-l",                      # flush after every packet, so the output is live
        "-T", "fields",
        "-E", "separator=/t",      # tab between fields
        "-E", "occurrence=f",      # use the first (outermost) header if a field repeats
    ]
    for field in CAPTURE_FIELDS:
        command += ["-e", field]
    return command


def _kill_tree(proc: subprocess.Popen) -> None:
    """End TShark and the capture helper process (dumpcap) that it starts."""
    try:
        parent = psutil.Process(proc.pid)
        processes = parent.children(recursive=True) + [parent]
    except psutil.NoSuchProcess:
        return
    for p in processes:
        try:
            p.terminate()
        except psutil.Error:
            pass
    _, alive = psutil.wait_procs(processes, timeout=3)
    for p in alive:
        try:
            p.kill()
        except psutil.Error:
            pass


class CaptureService:
    """
    Runs ONE TShark capture at a time.

    TShark process -> stdout reader thread -> bounded queue -> processing thread -> handler
    The reader thread only counts and queues lines, so slow processing can never make
    us miss packets. If the queue overflows, lines are counted as dropped, not hidden.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._state = "stopped"  # stopped | starting | running | stopping | error
        self._interface: Optional[dict] = None
        self._started_by: Optional[str] = None
        self._started_at: Optional[float] = None
        self._stopped_at: Optional[float] = None
        self._last_error: Optional[dict] = None
        self._runtime_error: Optional[dict] = None

        self._proc: Optional[subprocess.Popen] = None
        self._reader: Optional[threading.Thread] = None
        self._err_reader: Optional[threading.Thread] = None
        self._worker: Optional[threading.Thread] = None
        self._handler: Optional[Callable] = None
        self._queue: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)
        self._stop_event = threading.Event()
        self._ready = threading.Event()
        self._stopping = False
        self._stderr_tail: deque = deque(maxlen=20)

        self._captured = 0
        self._processed = 0
        self._queue_dropped = 0
        self._handler_errors = 0

    # ---------------- public API ----------------

    def start(
        self,
        interface_id: str,
        handler: Optional[Callable[[str], None]] = None,
        started_by: Optional[str] = None,
    ) -> dict:
        with self._lock:
            # A capture that died by itself must be cleaned up before a new start
            if self._state == "running" and self._runtime_error:
                self._stop_locked()

            if self._state in ("starting", "running", "stopping"):
                raise CaptureError(
                    "already_running",
                    f"Monitoring is already {self._state}. Stop it before starting again.",
                )

            info = get_interface(interface_id)
            if info is None:
                raise CaptureError(
                    "invalid_interface", "That interface is not available or not authorized."
                )
            if info["is_up"] is False:
                raise CaptureError("interface_down", "That interface is not connected (down).")

            self._state = "starting"
            self._last_error = None
            self._runtime_error = None
            try:
                self._begin(info, handler, started_by)
            except CaptureError as err:
                self._fail(err)
                raise
            except Exception as exc:
                err = CaptureError("capture_failed", f"Capture failed: {exc}")
                self._fail(err)
                raise err from exc

            return self.status()

    def stop(self) -> dict:
        with self._lock:
            if self._proc is None and self._worker is None:
                raise CaptureError("not_running", "Monitoring is not running.")
            self._stop_locked()
            return self.status()

    def shutdown(self) -> None:
        """Called when the server stops, so no TShark process is left behind."""
        with self._lock:
            if self._proc is not None or self._worker is not None:
                self._stop_locked()

    def status(self) -> dict:
        state = self._state
        if state == "running" and self._runtime_error:
            state = "error"

        started = self._started_at
        if started is None:
            uptime = 0.0
        else:
            end = time.time() if self._state in ("starting", "running") else (self._stopped_at or time.time())
            uptime = round(end - started, 1)

        return {
            "state": state,
            "engine": "tshark",
            "interface_id": self._interface["id"] if self._interface else None,
            "interface": self._interface["name"] if self._interface else None,
            "started_by": self._started_by,
            "started_at": started,
            "uptime_seconds": uptime,
            "packets_captured": self._captured,
            "packets_processed": self._processed,
            "queue_dropped": self._queue_dropped,
            "queue_size": self._queue.qsize(),
            "handler_errors": self._handler_errors,
            "promiscuous": False,
            "last_error": self._runtime_error or self._last_error,
        }

    # ---------------- internals ----------------

    def _begin(self, info: dict, handler: Optional[Callable], started_by: Optional[str]) -> None:
        tshark = require_tshark()
        command = build_command(tshark, info["id"])

        self._captured = 0
        self._processed = 0
        self._queue_dropped = 0
        self._handler_errors = 0
        self._drain_queue()
        self._stop_event.clear()
        self._ready.clear()
        self._stderr_tail.clear()
        self._stopping = False
        self._handler = handler

        try:
            proc = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
        except OSError as exc:
            raise CaptureError("tshark_failed", f"TShark could not be started: {exc}") from exc

        self._proc = proc
        self._reader = threading.Thread(
            target=self._read_stdout, args=(proc,), name="netshield-stdout", daemon=True
        )
        self._err_reader = threading.Thread(
            target=self._read_stderr, args=(proc,), name="netshield-stderr", daemon=True
        )
        self._reader.start()
        self._err_reader.start()

        # Wait until TShark says it is capturing, or exits with an error
        deadline = time.time() + STARTUP_TIMEOUT
        while time.time() < deadline:
            if self._ready.is_set() or proc.poll() is not None:
                break
            time.sleep(0.05)

        if proc.poll() is not None:
            time.sleep(0.3)  # let the error text arrive
            error = classify_error(" ".join(self._stderr_tail))
            self._release()
            raise error

        if not self._ready.is_set():
            logger.warning("TShark did not confirm the capture start, but it is still running")

        self._worker = threading.Thread(
            target=self._work, name="netshield-processor", daemon=True
        )
        self._worker.start()

        self._interface = info
        self._started_by = started_by
        self._started_at = time.time()
        self._stopped_at = None
        self._state = "running"
        logger.info("Capture started on %s (%s)", info["name"], tshark_version())

    def _read_stdout(self, proc: subprocess.Popen) -> None:
        """Reads one line per packet. Must stay tiny: count and queue only."""
        try:
            for raw in iter(proc.stdout.readline, b""):
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if not line:
                    continue
                self._captured += 1
                try:
                    self._queue.put_nowait(line)
                except queue.Full:
                    self._queue_dropped += 1
        except (OSError, ValueError):
            pass
        finally:
            # End of output while we were not stopping it: TShark died by itself
            if not self._stopping and self._state == "running":
                tail = " ".join(self._stderr_tail)
                message = "Capture stopped unexpectedly. The interface may have gone down."
                if tail:
                    message += f" TShark said: {tail[:200]}"
                self._runtime_error = {"code": "capture_stopped", "message": message, "at": time.time()}
                logger.error("TShark ended unexpectedly")

    def _read_stderr(self, proc: subprocess.Popen) -> None:
        try:
            for raw in iter(proc.stderr.readline, b""):
                text = raw.decode("utf-8", "replace").strip()
                if not text:
                    continue
                self._stderr_tail.append(text)
                if "capturing on" in text.lower():
                    self._ready.set()
        except (OSError, ValueError):
            pass

    def _work(self) -> None:
        """Processing thread: takes lines from the queue and passes them on."""
        handler = self._handler
        while True:
            try:
                line = self._queue.get(timeout=0.5)
            except queue.Empty:
                if self._stop_event.is_set():
                    break  # stopped and the queue is fully drained
                continue

            if handler is not None:
                try:
                    handler(line)
                except Exception:
                    self._handler_errors += 1
                    if self._handler_errors <= 5:
                        logger.exception("Packet handler error")
            self._processed += 1

    def _release(self) -> None:
        """End TShark and its helper, and finish the reader threads."""
        self._stopping = True
        proc = self._proc
        if proc is not None:
            _kill_tree(proc)
        for thread in (self._reader, self._err_reader):
            if thread is not None:
                thread.join(timeout=STOP_TIMEOUT)
        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                try:
                    stream.close()
                except Exception:
                    pass
            try:
                proc.wait(timeout=1)
            except Exception:
                pass
        self._proc = None
        self._reader = None
        self._err_reader = None

    def _stop_locked(self) -> None:
        self._state = "stopping"

        # 1. Stop TShark first, so no new packets arrive
        self._release()

        # 2. Let the processing thread finish what is already queued
        self._stop_event.set()
        worker = self._worker
        if worker is not None:
            worker.join(timeout=STOP_TIMEOUT)
            if worker.is_alive():
                logger.warning("Processing thread did not finish in time")

        # 3. Release everything
        self._drain_queue()
        self._worker = None
        self._handler = None
        self._runtime_error = None
        self._stopped_at = time.time()
        self._state = "stopped"
        logger.info("Capture stopped")

    def _fail(self, err: CaptureError) -> None:
        self._last_error = {"code": err.code, "message": err.message, "at": time.time()}
        self._state = "error"
        logger.warning("Capture start failed: [%s] %s", err.code, err.message)

    def _drain_queue(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break


# One shared service for the whole application, so two captures can never run at once
capture_service = CaptureService()