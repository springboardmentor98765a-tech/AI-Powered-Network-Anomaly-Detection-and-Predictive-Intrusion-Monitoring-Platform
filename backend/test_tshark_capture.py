import threading
import time

import psutil

from app.monitoring.capture_service import CAPTURE_FIELDS, capture_service
from app.monitoring.tshark import CaptureError, list_interfaces, resolve_interface, tshark_version


def result(ok: bool, text: str) -> bool:
    print(("PASS  " if ok else "FAIL  ") + text)
    return ok


def leftover_processes() -> list[str]:
    """TShark or dumpcap processes started by this script that are still alive."""
    names = []
    for child in psutil.Process().children(recursive=True):
        try:
            if child.name().lower().startswith(("tshark", "dumpcap")):
                names.append(child.name())
        except psutil.Error:
            pass
    return names


def main():
    try:
        print("\nTShark:", tshark_version())
        interfaces = list_interfaces(force=True)
    except CaptureError as err:
        print(f"FAIL  [{err.code}] {err.message}")
        return

    print("\nInterfaces available for capture:")
    for i in interfaces:
        state = {True: "UP", False: "down", None: "?"}[i["is_up"]]
        flags = []
        if i["is_loopback"]:
            flags.append("loopback")
        if i["looks_virtual"]:
            flags.append("virtual/VPN?")
        print(f"  {i['index']:>2}. {i['name']:<34} {state:<5} {', '.join(i['ipv4']) or '-':<16} {' '.join(flags)}")

    choice = input("\nType the interface NAME or NUMBER to test (for example Wi-Fi): ").strip()
    iface = resolve_interface(choice)
    if iface is None:
        print("That interface is not in the list above. Copy the name exactly.")
        return
    print(f"Using: {iface['name']}")
    if iface["looks_virtual"]:
        print("Note: this looks like a virtual or VPN adapter. Real Wi-Fi is usually the one named exactly 'Wi-Fi'.")

    all_ok = True

    # 1. An invalid interface must be refused
    try:
        capture_service.start("not-a-real-interface")
        all_ok &= result(False, "invalid interface was accepted")
        capture_service.stop()
    except CaptureError as err:
        all_ok &= result(err.code == "invalid_interface", f"invalid interface refused ({err.code})")

    # 2. Stopping while idle must be refused
    try:
        capture_service.stop()
        all_ok &= result(False, "stop worked while nothing was running")
    except CaptureError as err:
        all_ok &= result(err.code == "not_running", f"stop while idle refused ({err.code})")

    # 3. Start a real capture. The handler only keeps the first few lines to show.
    samples: list[str] = []
    seen = {"lines": 0}

    def handler(line: str):
        seen["lines"] += 1
        if len(samples) < 5:
            samples.append(line)

    try:
        capture_service.start(iface["id"], handler=handler, started_by="test-script")
    except CaptureError as err:
        print(f"FAIL  start: [{err.code}] {err.message}")
        return
    all_ok &= result(capture_service.status()["state"] == "running", "capture started")

    # 4. A second capture must be refused
    try:
        capture_service.start(iface["id"])
        all_ok &= result(False, "second capture was started")
    except CaptureError as err:
        all_ok &= result(err.code == "already_running", f"second start refused ({err.code})")

    # 5. Live counts from real traffic
    print("\nCapturing for 15 seconds. Open a website or run  ping google.com  now...\n")
    for second in range(1, 16):
        time.sleep(1)
        s = capture_service.status()
        print(
            f"  t={second:>2}s  captured={s['packets_captured']:<6} processed={s['packets_processed']:<6} "
            f"dropped={s['queue_dropped']:<4} queue={s['queue_size']:<4}"
        )

    # 6. Stop and check the totals
    final = capture_service.stop()
    print()
    all_ok &= result(final["state"] == "stopped", "capture stopped")
    all_ok &= result(final["packets_captured"] > 0, f"real packets were captured ({final['packets_captured']})")
    all_ok &= result(
        final["packets_captured"] == final["packets_processed"] + final["queue_dropped"],
        "captured = processed + dropped (nothing lost silently)",
    )
    all_ok &= result(seen["lines"] == final["packets_processed"], "handler saw every processed line")

    # 7. The lines must look like our fields: time first, packet size in column 11
    print("\nFirst captured lines (tabs shown as ' | '):")
    for line in samples:
        print("  ", line.replace("\t", " | "))
    format_ok = bool(samples)
    for line in samples:
        parts = line.split("\t")
        try:
            float(parts[0])
            int(parts[10])
        except (ValueError, IndexError):
            format_ok = False
    print()
    all_ok &= result(format_ok, f"lines have the expected {len(CAPTURE_FIELDS)}-field metadata format")

    # 8. Nothing may be left running
    time.sleep(0.5)
    threads = [t.name for t in threading.enumerate() if t.is_alive() and t.name.startswith("netshield-")]
    all_ok &= result(not threads, f"no capture threads left {threads or ''}")
    procs = leftover_processes()
    all_ok &= result(not procs, f"no tshark or dumpcap process left {procs or ''}")

    # 9. Starting again after a stop must work
    try:
        capture_service.start(iface["id"], started_by="test-script")
        time.sleep(3)
        capture_service.stop()
        all_ok &= result(True, "restart after stop works")
    except CaptureError as err:
        all_ok &= result(False, f"restart failed: [{err.code}] {err.message}")

    print("\nALL CHECKS PASSED" if all_ok else "\nSOME CHECKS FAILED, see the FAIL lines above")


if __name__ == "__main__":
    try:
        main()
    finally:
        capture_service.shutdown()