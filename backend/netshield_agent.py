
import os
import sys
import time
import socket
import logging
import threading
import subprocess

import requests

from app.monitoring.tshark import (
    CREATE_NO_WINDOW,
    list_interfaces,
    resolve_interface,
    require_tshark,
)
from app.monitoring.capture_service import build_command
from app.monitoring.packet_parser import PacketParser


# --------------------------------------------------
# Configuration
# --------------------------------------------------

API_URL = os.getenv(
    "NETSHIELD_API_URL",
    "https://ai-powered-network-anomaly-detection-and.onrender.com",
).rstrip("/")

DEVICE_TOKEN = os.getenv("NETSHIELD_DEVICE_TOKEN", "")

DEVICE_NAME = os.getenv(
    "NETSHIELD_DEVICE_NAME",
    socket.gethostname(),
)

INTERFACE_NAME = os.getenv("NETSHIELD_INTERFACE", "")

AGENT_VERSION = "1.0.0"

HEARTBEAT_INTERVAL = 10
COMMAND_INTERVAL = 3
BATCH_SIZE = 100
BATCH_INTERVAL = 2

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [NetShield Agent] %(levelname)s: %(message)s",
)

logger = logging.getLogger("netshield.agent")


# --------------------------------------------------
# Agent
# --------------------------------------------------

class NetShieldAgent:

    def __init__(self):
        self.http = requests.Session()

        self.http.headers.update({
            "Authorization": f"Bearer {DEVICE_TOKEN}",
            "Content-Type": "application/json",
        })

        self.capture_process = None
        self.capture_thread = None
        self.capture_stop = threading.Event()
        self.capture_lock = threading.RLock()

        self.session_id = None
        self.interface = None

        self.running = True

    def api_post(self, endpoint, data=None):
        response = self.http.post(
            f"{API_URL}{endpoint}",
            json=data,
            timeout=30,
        )
        response.raise_for_status()
        return response.json()

    def api_get(self, endpoint):
        response = self.http.get(
            f"{API_URL}{endpoint}",
            timeout=20,
        )
        response.raise_for_status()
        return response.json()

    # --------------------------------------------------
    # Heartbeat
    # --------------------------------------------------

    def heartbeat(self):
        self.api_post("/monitoring/agent/heartbeat")
        logger.info("Heartbeat successful")

    # --------------------------------------------------
    # Interface detection
    # --------------------------------------------------

    def select_interface(self):
        if INTERFACE_NAME:
            interface = resolve_interface(INTERFACE_NAME)

            if interface is None:
                raise RuntimeError(
                    f"Network interface not found: {INTERFACE_NAME}"
                )

            return interface

        interfaces = list_interfaces(force=True)

        for interface in interfaces:
            if interface["is_up"] is True and not interface["is_loopback"]:
                return interface

        raise RuntimeError(
            "No connected network interface was found."
        )

    # --------------------------------------------------
    # Start local packet capture
    # --------------------------------------------------

    def start_capture(self):

        with self.capture_lock:

            if self.capture_process is not None:
                raise RuntimeError("Capture is already running.")

            self.interface = self.select_interface()

            logger.info(
                "Selected interface: %s",
                self.interface["name"],
            )

            tshark = require_tshark()

            result = self.api_post(
                "/monitoring/agent/sessions",
                {
                    "device_name": DEVICE_NAME,
                    "interface_name": self.interface["name"],
                    "local_addresses": {
                        "ipv4": self.interface["ipv4"],
                        "ipv6": self.interface["ipv6"],
                    },
                },
            )

            self.session_id = result["session_id"]

            command = build_command(
                tshark,
                self.interface["id"],
            )

            self.capture_stop.clear()

            try:
                self.capture_process = subprocess.Popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                    bufsize=0,
                )

                time.sleep(1)

                if self.capture_process.poll() is not None:
                    raise RuntimeError(
                        "TShark stopped during startup. "
                        "Check Wireshark, Npcap and capture permissions."
                    )

                self.capture_thread = threading.Thread(
                    target=self.capture_loop,
                    name="netshield-capture",
                    daemon=True,
                )

                self.capture_thread.start()

                logger.info(
                    "Monitoring started. Session ID: %s",
                    self.session_id,
                )

            except Exception:
                self.stop_process()
                raise

    # --------------------------------------------------
    # Packet collection and upload
    # --------------------------------------------------

    def capture_loop(self):

        parser = PacketParser(self.interface)

        batch = []
        last_upload = time.monotonic()

        process = self.capture_process

        try:
            for raw in iter(process.stdout.readline, b""):

                if self.capture_stop.is_set():
                    break

                line = raw.decode(
                    "utf-8",
                    errors="replace",
                ).rstrip("\r\n")

                if not line:
                    continue

                packet = parser.parse(line)

                if packet is None:
                    continue

                batch.append(packet.to_dict())

                elapsed = time.monotonic() - last_upload

                if (
                    len(batch) >= BATCH_SIZE
                    or elapsed >= BATCH_INTERVAL
                ):
                    self.upload_batch(batch)
                    batch = []
                    last_upload = time.monotonic()

        except Exception:
            logger.exception("Packet capture processing failed")

        finally:
            if batch:
                self.upload_batch(batch)

            if not self.capture_stop.is_set():
                logger.warning("TShark capture ended unexpectedly")

    def upload_batch(self, packets):

        if not packets or self.session_id is None:
            return

        try:
            result = self.api_post(
                f"/monitoring/agent/sessions/{self.session_id}/packets",
                {"packets": packets},
            )

            logger.info(
                "Uploaded %s packets",
                result["stored"],
            )

        except requests.RequestException:
            logger.exception(
                "Packet batch upload failed. %s packets were not confirmed.",
                len(packets),
            )

    # --------------------------------------------------
    # Stop local capture
    # --------------------------------------------------

    def stop_process(self):

        self.capture_stop.set()

        process = self.capture_process

        if process is not None:

            try:
                process.terminate()
                process.wait(timeout=5)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)

            except OSError:
                pass

        thread = self.capture_thread

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=10)

        self.capture_process = None
        self.capture_thread = None

    def stop_capture(self):

        with self.capture_lock:

            if self.capture_process is None and self.session_id is None:
                return

            session_id = self.session_id

            self.stop_process()

            self.session_id = None

            if session_id is not None:
                self.api_post(
                    f"/monitoring/agent/sessions/{session_id}/stop"
                )

            logger.info("Monitoring stopped")

    # --------------------------------------------------
    # Dashboard command handling
    # --------------------------------------------------

    def process_command(self, command_data):

        command_id = command_data["id"]
        command = command_data["command"]

        try:

            if command == "start":
                self.start_capture()

            elif command == "stop":
                self.stop_capture()

            else:
                raise RuntimeError("Unsupported command")

            status = "completed"
            result = "Command executed successfully"

        except Exception as exc:

            logger.exception("Command execution failed")

            status = "failed"
            result = str(exc)[:1000]

        self.api_post(
            f"/monitoring/agent/commands/{command_id}/result",
            {
                "status": status,
                "result": result,
            },
        )

    # --------------------------------------------------
    # Main agent loop
    # --------------------------------------------------

    def run(self):

        if not DEVICE_TOKEN:
            raise RuntimeError(
                "NETSHIELD_DEVICE_TOKEN environment variable is missing."
            )

        logger.info("Connecting to NetShield: %s", API_URL)

        last_heartbeat = 0
        last_command_check = 0

        while self.running:

            now = time.monotonic()

            if now - last_heartbeat >= HEARTBEAT_INTERVAL:

                try:
                    self.heartbeat()
                except requests.RequestException:
                    logger.exception("Heartbeat failed")

                last_heartbeat = now

            if now - last_command_check >= COMMAND_INTERVAL:

                try:
                    result = self.api_get(
                        "/monitoring/agent/commands/next"
                    )

                    command = result.get("command")

                    if command:
                        logger.info(
                            "Received command: %s",
                            command["command"],
                        )
                        self.process_command(command)

                except requests.RequestException:
                    logger.exception("Command polling failed")

                last_command_check = now

            time.sleep(0.5)

    def shutdown(self):

        self.running = False

        try:
            self.stop_capture()
        except Exception:
            logger.exception("Could not stop capture cleanly")

        self.http.close()


# --------------------------------------------------
# Entry point
# --------------------------------------------------

if __name__ == "__main__":

    agent = NetShieldAgent()

    try:
        agent.run()

    except KeyboardInterrupt:
        logger.info("Agent shutdown requested")

    except Exception:
        logger.exception("NetShield agent stopped")

    finally:
        agent.shutdown()
