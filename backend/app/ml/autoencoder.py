# NetShield AI — OPTIONAL deep learning anomaly detector (TensorFlow autoencoder)
# Developed by Krish | SKK Projects
"""
Optional extra (the main system does not need it). Install first:  pip install tensorflow
Run AFTER app.ml.train:  python -m app.ml.autoencoder

Idea in one line: an autoencoder learns to 'copy' normal traffic. When it sees an attack,
it copies it badly, so a high copy-error (reconstruction error) means 'anomaly'.

It uses the same data and the same test rows as app/ml/train.py, so its score can be compared
fairly with the other detectors. The score is added to models/metrics.json.
"""
import argparse
import json

import numpy as np
from sklearn.preprocessing import StandardScaler

from app.config import settings
from app.ml import train as trainer
from app.ml.features import transform


def main(folder: str | None = None, rows: int = 60_000, epochs: int = 25):
    import tensorflow as tf  # imported here so the rest of the project never needs TensorFlow

    tf.keras.utils.set_random_seed(42)
    df, source = trainer.load_data(**trainer.find_datasets(folder), rows=rows)
    train_index, test_index = trainer.split_rows(df)
    X, is_attack = transform(df), (df["label"] != "BENIGN").to_numpy()

    normal = np.random.default_rng(42).permutation(train_index[~is_attack[train_index]])
    held_out = len(normal) // 5
    scaler = StandardScaler().fit(X[normal[held_out:]])
    fit_rows, line_rows = scaler.transform(X[normal[held_out:]]), scaler.transform(X[normal[:held_out]])

    n = X.shape[1]
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(n,)),
        tf.keras.layers.Dense(24, activation="relu"),
        tf.keras.layers.Dense(5, activation="relu"),   # the 'bottleneck'
        tf.keras.layers.Dense(24, activation="relu"),
        tf.keras.layers.Dense(n, activation="linear"),
    ])
    model.compile(optimizer=tf.keras.optimizers.Adam(2e-3), loss="mse")
    model.fit(fit_rows, fit_rows, epochs=epochs, batch_size=512, validation_split=0.1, verbose=2)

    def copy_error(x):
        return np.mean((model.predict(x, batch_size=4096, verbose=0) - x) ** 2, axis=1)

    threshold = float(np.percentile(copy_error(line_rows), 97.5))
    alarm = (copy_error(scaler.transform(X[test_index])) > threshold).astype(int)
    truth = is_attack[test_index].astype(int)
    result = {"model": "TensorFlow autoencoder", "data_source": source, "epochs": epochs,
              **trainer._binary_metrics(truth, alarm), "per_dataset": {}}
    names = trainer.dataset_names(df)[test_index]
    for name in sorted(set(names) - {""}):
        result["per_dataset"][name] = trainer._binary_metrics(truth[names == name], alarm[names == name])
    print(json.dumps(result, indent=2))

    settings.MODEL_DIR.mkdir(parents=True, exist_ok=True)
    model.save(settings.MODEL_DIR / "autoencoder.keras")
    if trainer.METRICS_PATH.exists():
        metrics = json.loads(trainer.METRICS_PATH.read_text())
        if metrics.get("data_source") == source:  # only comparable when trained on the same data
            metrics["deep_learning"] = result
            trainer.METRICS_PATH.write_text(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the optional TensorFlow autoencoder")
    parser.add_argument("--datasets", help="Folder with CICIDS2017/ and UNSW-NB15/ (default: DATASET_DIR)")
    parser.add_argument("--rows", type=int, default=60_000, help="Max rows per dataset (use the same as train.py)")
    args = parser.parse_args()
    main(args.datasets, args.rows)
