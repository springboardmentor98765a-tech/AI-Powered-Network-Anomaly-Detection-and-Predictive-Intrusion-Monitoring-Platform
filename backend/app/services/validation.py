# NetShield AI — Validation on real flows the models never saw
# Developed by Krish | SKK Projects
"""
Training keeps some CICIDS2017 flows aside (models/validation_flows.csv). The model never
sees them, and their correct label is known, so they show how often the AI is right:
  - validate()       checks all of them ("Testing & performance" page)
  - labelled_flow()  gives one of them to the step-by-step tester ("AI detection" page)
Nothing here is saved in the database and nothing here creates alerts.
"""
import random

import pandas as pd

from app.ml import train as trainer
from app.ml.features import PROTOCOL_NAME
from app.ml.predictor import predictor
from app.ml.synthetic import generate_flow

WHOLE_NUMBERS = ("fwd_packets", "bwd_packets", "syn_count", "ack_count", "rst_count", "fin_count",
                 "dst_port", "protocol_num")
_table: dict = {"mtime": None, "rows": None}
_result: dict = {"key": None, "value": None}


def validation_table() -> pd.DataFrame | None:
    """The held-out flows, or None when the model was not trained on CICIDS2017."""
    if not trainer.VALIDATION_PATH.exists():
        return None
    mtime = trainer.VALIDATION_PATH.stat().st_mtime
    if _table["mtime"] != mtime:  # read again only when the file changes
        _table.update(rows=pd.read_csv(trainer.VALIDATION_PATH), mtime=mtime)
    return _table["rows"]


def labelled_flow(label: str) -> dict:
    """One flow of the given type with its correct answer in `true_label`.

    The public dataset files contain no IP addresses, so private lab addresses are filled in.
    """
    table = validation_table()
    rows = table[table["label"] == label] if table is not None else None
    if rows is not None and len(rows):
        flow = rows.iloc[random.randrange(len(rows))].to_dict()
    else:
        flow = generate_flow(label)
    for name in WHOLE_NUMBERS:
        flow[name] = int(flow[name])
    flow["true_label"] = flow.pop("label")
    flow.update(src_ip=f"192.168.10.{random.randint(2, 50)}", dst_ip="10.0.1.10",
                src_port=random.randint(1024, 65535), protocol=PROTOCOL_NAME.get(flow["protocol_num"], "OTHER"))
    return flow


def validate() -> dict:
    """Let the AI in use judge every held-out flow and compare with the correct answers."""
    table = validation_table()
    if table is None:
        return {"flows": 0, "accuracy": None, "detection_rate": None, "false_positive_rate": None, "per_class": {}}
    model_mtime = trainer.BUNDLE_PATH.stat().st_mtime if trainer.BUNDLE_PATH.exists() else None
    key = (_table["mtime"], model_mtime)
    if _result["key"] != key:  # the answer only changes after retraining
        guesses = pd.Series([r["predicted_attack"] for r in predictor.predict_many(table.to_dict(orient="records"))],
                            index=table.index)
        truth = table["label"]
        attack, flagged, correct = truth != "BENIGN", guesses != "BENIGN", guesses == truth
        _result.update(key=key, value={
            "flows": len(table),
            "accuracy": round(float(correct.mean()), 4),
            "detection_rate": round(float(flagged[attack].mean()), 4) if attack.any() else None,
            "false_positive_rate": round(float(flagged[~attack].mean()), 4) if (~attack).any() else None,
            "per_class": {str(name): {"flows": int(len(group)), "correct": int(group.sum())}
                          for name, group in correct.groupby(truth)},
        })
    return _result["value"]
