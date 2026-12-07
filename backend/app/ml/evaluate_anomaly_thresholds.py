from pathlib import Path

import joblib
import numpy as np

from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score
)

import pandas as pd

from .prepare_training_data import prepare_training_data
from .features import RANDOM_STATE


BACKEND_DIR = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    BACKEND_DIR
    / "ml_artifacts"
    / "isolation_forest.joblib"
)


def evaluate_thresholds():

    print("=" * 65)
    print("NETSHIELD AI - ANOMALY THRESHOLD EVALUATION")
    print("=" * 65)

    model = joblib.load(MODEL_PATH)

    _, X_test, _, y_test = prepare_training_data()

    # Separate threshold calibration and diagnostic records
    groups = pd.util.hash_pandas_object(
        X_test,
        index=False
    )

    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=0.5,
        random_state=RANDOM_STATE
    )

    calibration_idx, evaluation_idx = next(
        splitter.split(X_test, y_test, groups)
    )

    X_calibration = X_test.iloc[calibration_idx]
    y_calibration = y_test.iloc[calibration_idx]

    X_evaluation = X_test.iloc[evaluation_idx]
    y_evaluation = y_test.iloc[evaluation_idx]

    normal_mask = y_calibration.str.lower().isin(
        ["benign", "normal"]
    )

    normal_scores = model.score_samples(
        X_calibration.loc[normal_mask]
    )

    scores = model.score_samples(X_evaluation)

    actual = (
        ~y_evaluation.str.lower().isin(
            ["benign", "normal"]
        )
    ).astype(int).to_numpy()

    print("\nCalibration records:", len(X_calibration))
    print("Diagnostic records:", len(X_evaluation))

    print(
        "\nROC AUC:",
        round(roc_auc_score(actual, -scores), 4)
    )

    print("\nNormal score range:")
    print("Minimum:", np.min(scores[actual == 0]))
    print("Maximum:", np.max(scores[actual == 0]))
    print("Mean:", np.mean(scores[actual == 0]))

    print("\nAttack score range:")
    print("Minimum:", np.min(scores[actual == 1]))
    print("Maximum:", np.max(scores[actual == 1]))
    print("Mean:", np.mean(scores[actual == 1]))

    print("\n" + "=" * 65)
    print("THRESHOLD COMPARISON")
    print("=" * 65)

    for percentile in [1, 2, 5, 10, 15, 20]:

        threshold = np.percentile(
            normal_scores,
            percentile
        )

        predictions = (
            scores < threshold
        ).astype(int)

        precision = precision_score(
            actual,
            predictions,
            zero_division=0
        )

        recall = recall_score(
            actual,
            predictions,
            zero_division=0
        )

        f1 = f1_score(
            actual,
            predictions,
            zero_division=0
        )

        tn, fp, fn, tp = confusion_matrix(
            actual,
            predictions,
            labels=[0, 1]
        ).ravel()

        fpr = fp / (fp + tn) if fp + tn else 0

        print(f"\nCalibration percentile: {percentile}%")
        print(f"Threshold: {threshold:.6f}")
        print(f"Precision: {precision * 100:.2f}%")
        print(f"Recall: {recall * 100:.2f}%")
        print(f"F1 Score: {f1 * 100:.2f}%")
        print(f"False Positive Rate: {fpr * 100:.2f}%")
        print(f"Attacks detected: {tp}")
        print(f"Attacks missed: {fn}")

    print("\n" + "=" * 65)
    print("THRESHOLD EVALUATION COMPLETED")
    print("=" * 65)


if __name__ == "__main__":

    evaluate_thresholds()