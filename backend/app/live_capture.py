"""Bounded, administrator-only local capture. No packet payload retention."""
import threading
import time
from collections import Counter, OrderedDict, deque


class FlowMeter:
    def __init__(self, limit=5000):
        self.limit = limit
        self.flows = OrderedDict()
        self.packets = self.bytes = self.evicted = 0
        self.protocols = Counter()
        self.buckets = deque(maxlen=120)

    def add(self, src, dst, protocol, size, now):
        key = (protocol, *sorted((src, dst)))
        if key not in self.flows:
            if len(self.flows) >= self.limit:
                self.flows.popitem(last=False)
                self.evicted += 1
            self.flows[key] = [0, 0, now, now]
        row = self.flows[key]
        row[0] += 1
        row[1] += size
        row[3] = now
        self.flows.move_to_end(key)
        self.packets += 1
        self.bytes += size
        self.protocols[protocol] += 1
        second = int(now)
        if not self.buckets or self.buckets[-1][0] != second:
            self.buckets.append([second, 0, 0])
        self.buckets[-1][1] += 1
        self.buckets[-1][2] += size

    def snapshot(self):
        return dict(packets=self.packets, bytes=self.bytes, tracked_flows=len(self.flows), evicted_flows=self.evicted, protocols=dict(self.protocols), timeline=[list(x) for x in self.buckets])


class Capture:
    def __init__(self):
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.thread = None
        self.state = 'STOPPED'
        self.error = None
        self.meter = FlowMeter()
        self.detector = None

    def interfaces(self):
        from scapy.all import conf
        return [{'id': i.network_name, 'name': i.description or i.name} for i in conf.ifaces.values() if i.network_name]

    def start(self, interface, alerts=False):
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise ValueError('Capture already active or stopping')
            if interface not in {i['id'] for i in self.interfaces()}:
                raise ValueError('Unknown capture interface')
            self.meter = FlowMeter()
            self.error = None
            self.detector = None
            self.stop_event.clear()
            self.state = 'STARTING'
            self.thread = threading.Thread(target=self.worker, args=(interface, alerts), daemon=True)
            self.thread.start()

    def worker(self, interface, alerts):
        try:
            from scapy.all import conf, sniff, IP, IPv6, TCP, UDP
            from .live_detection import Detector
            self.detector = Detector(alerts)
            def consume(packet):
                ip = packet.getlayer(IP) or packet.getlayer(IPv6)
                if ip is None:
                    return
                transport = packet.getlayer(TCP) or packet.getlayer(UDP)
                proto = 'TCP' if isinstance(transport, TCP) else 'UDP' if isinstance(transport, UDP) else 'OTHER'
                src = (str(ip.src), int(transport.sport) if transport else 0)
                dst = (str(ip.dst), int(transport.dport) if transport else 0)
                with self.lock:
                    self.meter.add(src, dst, proto, len(packet), time.time())
                    if isinstance(ip, IP) and isinstance(ip.payload, TCP) and not ip.frag and not (int(ip.flags) & 1):
                        self.detector.tracker.add(src, dst, len(ip.payload.payload), int(ip.payload.flags), time.monotonic())
            with conf.L2listen(iface=interface, promisc=False) as sock:
                with self.lock:
                    if not self.stop_event.is_set():
                        self.state = 'RUNNING'
                deadline = time.monotonic() + 900
                while not self.stop_event.is_set() and time.monotonic() < deadline:
                    sniff(opened_socket=sock, store=False, prn=consume, timeout=1)
                    with self.lock:
                        self.detector.tracker.expire(time.monotonic())
            with self.lock:
                self.state = 'STOPPING'
            self.detector.close()
            with self.lock:
                self.state = 'STOPPED'
        except Exception as exc:
            if self.detector and not self.detector.done.is_set():
                self.detector.close()
            with self.lock:
                self.state = 'ERROR'
                self.error = type(exc).__name__ + ': capture unavailable; check driver and permissions'

    def stop(self):
        with self.lock:
            self.stop_event.set()
            if self.state in ('RUNNING','STARTING'):
                self.state = 'STOPPING'
            thread = self.thread
        if thread:
            thread.join(timeout=3)
        return self.status()

    def status(self):
        with self.lock:
            return dict(state=self.state, error=self.error, detection=self.detector.snapshot() if self.detector else None, **self.meter.snapshot())


capture = Capture()


def build_live_router(admin):
    from fastapi import APIRouter, Depends, HTTPException
    from pydantic import BaseModel
    router = APIRouter(prefix='/live', dependencies=[Depends(admin)])
    class Start(BaseModel):
        interface: str
        authorized: bool = False
        alerts: bool = False
    @router.get('/interfaces')
    def interfaces():
        try:
            return capture.interfaces()
        except Exception:
            raise HTTPException(503, 'Capture driver unavailable')
    @router.get('/status')
    def status():
        return capture.status()
    @router.post('/start')
    def start(body: Start):
        if not body.authorized:
            raise HTTPException(400, 'Authorization confirmation required')
        try:
            capture.start(body.interface, body.alerts)
        except ValueError as exc:
            raise HTTPException(409, str(exc))
        except Exception:
            raise HTTPException(503, 'Capture unavailable')
        return capture.status()
    @router.post('/stop')
    def stop():
        return capture.stop()
    return router
