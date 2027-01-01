"""Experimental CIC-style TCP flow features; no payload retention."""
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from queue import Queue, Full, Empty
from threading import Thread, Lock, Event
from uuid import uuid4
import math

@dataclass
class Stats:
    n: int = 0
    total: float = 0
    mean: float = 0
    m2: float = 0
    maximum: float = 0
    minimum: float = math.inf
    def add(self, x):
        self.n += 1
        self.total += x
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)
        self.maximum = max(self.maximum, x)
        self.minimum = min(self.minimum, x)
    @property
    def std(self):
        return math.sqrt(max(0, self.m2 / (self.n - 1))) if self.n > 1 else 0

@dataclass
class Flow:
    src: tuple
    dst: tuple
    first: float
    last: float
    forward: Stats = field(default_factory=Stats)
    backward: Stats = field(default_factory=Stats)
    iat: Stats = field(default_factory=Stats)
    flags: Counter = field(default_factory=Counter)
    fins: set = field(default_factory=set)
    def add(self, src, size, flags, now):
        now = max(now, self.last)
        if self.forward.n + self.backward.n:
            self.iat.add((now - self.last) * 1e6)
        self.last = now
        (self.forward if src == self.src else self.backward).add(size)
        for bit in (2,4,16):
            self.flags[bit] += bool(flags & bit)
        if flags & 1:
            self.fins.add(src)
    def features(self):
        f,b,i = self.forward,self.backward,self.iat
        return dict(zip(['Dst Port','Protocol','Flow Duration','Tot Fwd Pkts','Tot Bwd Pkts','TotLen Fwd Pkts','TotLen Bwd Pkts','Fwd Pkt Len Max','Bwd Pkt Len Max','SYN Flag Cnt','RST Flag Cnt','ACK Flag Cnt','Fwd Pkt Len Mean','Bwd Pkt Len Mean','Fwd Pkt Len Std','Bwd Pkt Len Std','Flow IAT Mean','Flow IAT Std','Flow IAT Max','Flow IAT Min'], [self.dst[1],6,(self.last-self.first)*1e6,f.n,b.n,f.total,b.total,f.maximum,b.maximum,self.flags[2],self.flags[4],self.flags[16],f.mean,b.mean,f.std,b.std,i.mean,i.std,i.maximum,i.minimum if i.n else 0]))

class Tracker:
    def __init__(self, emit, limit=2000):
        self.flows = OrderedDict()
        self.emit = emit
        self.limit = limit
        self.skipped = 0
    def finish(self,key):
        f = self.flows.pop(key)
        if f.forward.n and f.backward.n and f.iat.n and f.last > f.first:
            self.emit(f)
        else:
            self.skipped += 1
    def add(self,src,dst,size,flags,now):
        key = tuple(sorted((src,dst)))
        if key not in self.flows:
            if flags & 18 != 2: # require observed initial SYN
                return
            if len(self.flows) >= self.limit:
                self.flows.popitem(last=False)
                self.skipped += 1
            self.flows[key] = Flow(src,dst,now,now)
        f = self.flows[key]
        # Do not merge a new connection into an expired five-tuple.
        if now-f.last >= 15 or now-f.first >= 120:
            self.finish(key)
            if flags & 18 != 2:
                return
            f = self.flows[key] = Flow(src,dst,now,now)
        f.add(src,size,flags,now)
        self.flows.move_to_end(key)
        if flags & 4 or len(f.fins)==2:
            self.finish(key)
    def expire(self,now):
        for key,f in list(self.flows.items()):
            if now-f.last >= 15 or now-f.first >= 120:
                self.finish(key)
    def discard(self):
        self.skipped += len(self.flows)
        self.flows.clear()


def eligible(pred, port):
    rf=pred['random_forest']
    return (rf['predicted_class'],port) in {('SSH-Bruteforce',22),('FTP-BruteForce',21)} and rf['confidence'] >= .95 and pred['isolation_forest']['is_anomaly']

class Detector:
    def __init__(self, alerts=False):
        self.alerts=alerts
        self.queue=Queue(maxsize=128)
        self.lock=Lock()
        self.done=Event()
        self.counts=Counter()
        self.recent=deque(maxlen=20)
        self.tracker=Tracker(self.enqueue)
        self.thread=Thread(target=self.run,daemon=True)
        self.thread.start()
    def enqueue(self,f):
        try:
            self.queue.put_nowait(f)
        except Full:
            with self.lock: self.counts['queue_dropped']+=1
    def run(self):
        while not self.done.is_set() or not self.queue.empty():
            try: f=self.queue.get(timeout=.2)
            except Empty: continue
            try:
                from .ml.prediction_engine import predict_network_flow
                from .ml_alert_policy import evaluate_ml_alert
                p=predict_network_flow(f.features())
                risk=evaluate_ml_alert(p)
                row=dict(classification=p['random_forest']['predicted_class'], confidence=p['random_forest']['confidence'], anomaly=p['isolation_forest']['is_anomaly'], risk=risk['risk_score'], port=f.dst[1], alert_id=None)
                with self.lock:
                    self.counts['analyzed']+=1
                    self.counts['anomalies']+=int(row['anomaly'])
                    allowed=self.counts['alert_attempts']<10
                if self.alerts and allowed and eligible(p,f.dst[1]):
                    with self.lock: self.counts['alert_attempts']+=1
                    from .database import SessionLocal
                    from .models import AlertSource
                    from .ml_alert_service import create_ml_alert
                    with SessionLocal() as db:
                        a=create_ml_alert(db,p,'LIVE-EXPERIMENTAL:'+uuid4().hex,AlertSource.LIVE,source_ip=f.src[0],destination_ip=f.dst[0],destination_port=f.dst[1],protocol='6',flow_duration=f.features()['Flow Duration'])
                        db.commit()
                        row['alert_id']=a.get('alert_id')
                    with self.lock: self.counts['alert_events']+=int(row['alert_id'] is not None)
                with self.lock: self.recent.appendleft(row)
            except Exception:
                with self.lock: self.counts['errors']+=1
    def close(self):
        self.tracker.discard()
        self.done.set()
        self.thread.join() # capture stays stopping until queued inference completes
    def snapshot(self):
        with self.lock:
            return dict(**{k:self.counts[k] for k in ('analyzed','anomalies','queue_dropped','errors','alert_attempts','alert_events')}, skipped=self.tracker.skipped, pending=self.queue.qsize(), recent=list(self.recent), alerts=self.alerts)
