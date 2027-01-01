"""Chronological historical replay forecast, not a live attack probability."""
from datetime import datetime, timezone
from collections import defaultdict
import numpy as np
import pandas as pd


def generate_intrusion_forecast(records):
    buckets = defaultdict(list)
    for row in records:
        try:
            t = pd.to_datetime(row['timestamp'], format='mixed', dayfirst=True, errors='raise', utc=True)
            risk = float(row['risk_score'])
            if pd.isna(t) or t.year != 2018 or not np.isfinite(risk) or not 0 <= risk <= 100:
                continue
            label = row['actual_label']
            if pd.isna(label) or str(label).strip().lower() in ('', 'nan', 'none', 'unknown', '<na>'):
                continue
            buckets[t.floor('min')].append((risk, str(label).strip().lower() not in ('benign','normal')))
        except (ValueError, TypeError, KeyError, OverflowError):
            continue
    times = sorted(buckets)
    # Only contiguous observed minutes; absent observations are not zero traffic.
    run = []
    longest = []
    for t in times:
        if run and t-run[-1] != pd.Timedelta(minutes=1):
            if len(run) >= len(longest):
                longest = run
            run = []
        run.append(t)
    run = run if len(run) >= len(longest) else longest
    if len(run) < 10:
        return dict(status='INSUFFICIENT_DATA', message='Need at least 10 consecutive observed minutes in the selected historical slice. Increase limit or change offset.', forecast=[], observed_minutes=len(times))
    y = np.array([np.mean([r[0] for r in buckets[t]]) for t in run])
    a = np.array([np.mean([r[1] for r in buckets[t]]) for t in run])
    split = max(5, int(len(y)*.7))
    def predict(history):
        h = history[-5:]
        slope, intercept = np.polyfit(np.arange(len(h)), h, 1)
        return float(np.clip(intercept+slope*len(h),0,100))
    preds = np.array([predict(y[:i]) for i in range(split,len(y))])
    base = y[split-1:-1]
    mae = float(np.mean(abs(preds-y[split:])))
    baseline = float(np.mean(abs(base-y[split:])))
    # Select using training-only rolling errors, not held-out results.
    use_trend = np.mean([abs(predict(y[:i])-y[i]) for i in range(3,split)]) < np.mean(abs(y[2:split-1]-y[3:split]))
    probs = np.array([np.mean(a[max(0,i-5):i]) for i in range(split,len(a))])
    # Brier against individual observed labels, not classifier confidence.
    losses = [(float(p)-int(label))**2 for p,t in zip(probs,run[split:]) for _,label in buckets[t]]
    h = list(y); future=[]
    for i in range(1,6):
        score = predict(h) if use_trend else float(h[-1]); h.append(score)
        future.append(dict(future_window=i, timestamp=(run[-1]+pd.Timedelta(minutes=i)).isoformat(), predicted_risk_score=round(score,2), risk_level='CRITICAL' if score>=75 else 'HIGH' if score>=50 else 'MEDIUM' if score>=25 else 'LOW'))
    return dict(status='COMPLETED', mode='EXPERIMENTAL', method='Rolling linear trend' if use_trend else 'Persistence', generated_at=datetime.now(timezone.utc).isoformat(), trend='INCREASING' if h[-1]-y[-1]>.5 else 'DECREASING' if h[-1]-y[-1]<-.5 else 'STABLE', current_risk_score=round(float(y[-1]),2), historical_windows=[dict(window=i+1,timestamp=t.isoformat(),risk_score=round(float(v),2)) for i,(t,v) in enumerate(zip(run,y))], forecast=future, attack_fraction_estimate=round(float(np.mean(a[-5:])),4), validation=dict(train_minutes=split,test_minutes=len(y)-split,trend_mae=round(mae,4),persistence_mae=round(baseline,4),selected_mae=round(mae if use_trend else baseline,4),attack_brier=round(float(np.mean(losses)),4)), limitations=['Historical sampled flows only; no live probability or independent model validation.','One-minute rolling evaluation; five-minute risk extrapolation is not validated at that horizon.','Attack fraction estimates use preceding observed historical labels, unavailable for unlabeled live traffic.'])
