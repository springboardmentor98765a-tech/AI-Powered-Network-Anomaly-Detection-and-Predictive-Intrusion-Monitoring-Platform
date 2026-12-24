# NetShield AI — Live prediction engine
# Developed by Krish | SKK Projects
"""Loads the trained models once and answers: 'Is this flow normal or an attack?'"""
import threading

import numpy as np

from app.ml import train as trainer
from app.ml.features import flows_to_frame, transform


class Predictor:
    def __init__(self):
        self._bundle = None
        self._lock = threading.Lock()

    def load(self, auto_train: bool = True):
        with self._lock:
            if not trainer.BUNDLE_PATH.exists():
                if not auto_train:
                    raise FileNotFoundError("No trained model. Run: python -m app.ml.train")
                print("[predictor] no model found, training on synthetic data first...")
                trainer.train()
            bundle = trainer.joblib.load(trainer.BUNDLE_PATH)
            if "anomaly_model" not in bundle:
                raise RuntimeError("The saved model is from an older version. Run: python -m app.ml.train --datasets")
            for model in (bundle["anomaly_model"], bundle["classifier"]):
                # Small live batches run fastest on one core: starting worker threads
                # costs more time than the prediction itself.
                if "n_jobs" in getattr(model, "get_params", dict)():
                    model.set_params(n_jobs=1)
            self._bundle = bundle
            print(f"[predictor] loaded {self._bundle['classifier_name']} model")

    def reload(self):
        """Swap in newly trained models. The old ones keep answering until the new ones are ready."""
        self.load()

    @property
    def ready(self) -> bool:
        return self._bundle is not None

    def predict(self, flow: dict) -> dict:
        return self.predict_many([flow])[0]

    def predict_many(self, flows: list[dict]) -> list[dict]:
        """Judge many flows in one go. Much faster than one by one."""
        if not flows:
            return []
        if self._bundle is None:
            self.load()
        b = self._bundle
        x = b["scaler"].transform(transform(flows_to_frame(flows)))

        # 1) Anomaly score: how 'strange' is each flow compared with normal traffic?
        raw = -b["anomaly_model"].score_samples(x)
        threshold = b["anomaly_threshold"]
        # Both give 0..1 where 0.5 = exactly on the alarm line
        if b.get("anomaly_name") == "NearestNormal":  # distance, compared with the allowed distance
            anomaly = raw / (raw + threshold + 1e-12)
        else:
            anomaly = 1 / (1 + np.exp(-25 * (raw - threshold)))

        # 2) Attack classification: which attack does it look like, and how sure are we?
        probs = b["classifier"].predict_proba(x)
        classes = [str(c) for c in b["encoder"].classes_]
        benign = classes.index("BENIGN") if "BENIGN" in classes else None

        results = []
        for i, p in enumerate(probs):
            top = int(np.argmax(p))
            results.append({
                "is_anomaly": bool(raw[i] > threshold),
                "anomaly_score": round(float(anomaly[i]), 4),
                "predicted_attack": classes[top],
                "confidence": round(float(p[top]), 4),
                "attack_probability": round(float(1 - p[benign] if benign is not None else p[top]), 4),
                "class_probabilities": {c: round(float(v), 4) for c, v in zip(classes, p)},
            })
        return results


predictor = Predictor()
