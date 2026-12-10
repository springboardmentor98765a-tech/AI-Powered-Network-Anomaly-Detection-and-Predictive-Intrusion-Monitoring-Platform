
import pandas as pd
import numpy as np
import joblib

from pathlib import Path

MODEL_PATH = Path(__file__).resolve().parent / "models" / "intrusion_multiclass.joblib"


def load_model():
    """Load the saved NetShield multiclass model."""
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Model file not found: {MODEL_PATH.resolve()}"
        )

    bundle = joblib.load(MODEL_PATH)

    return (
        bundle["model"],
        bundle["feature_columns"],
        bundle["medians"]
    )


def predict_flow(flow_features):
    """
    Predict the category of a network flow.

    flow_features must be a dictionary containing CIC-IDS2017-style
    numeric flow features.
    """

    model, feature_columns, medians = load_model()

    # Convert supplied flow features to a single-row DataFrame
    flow_df = pd.DataFrame([flow_features])

    # Arrange features in the exact order expected by the model
    X = flow_df.reindex(columns=feature_columns)

    # Clean invalid numeric values
    X = X.replace([np.inf, -np.inf], np.nan)

    # Fill missing features using training-data medians
    X = X.fillna(pd.Series(medians))

    # Predict category
    predicted_category = str(model.predict(X)[0])

    # Get class probabilities
    probabilities = model.predict_proba(X)[0]

    probability_by_class = {
        str(class_name): float(probability)
        for class_name, probability
        in zip(model.classes_, probabilities)
    }

    # Probability of the predicted category
    category_probability = probability_by_class[
        predicted_category
    ]

    # Preliminary attack probability:
    # sum of all non-BENIGN class probabilities
    attack_probability = sum(
        probability
        for category, probability
        in probability_by_class.items()
        if category != "BENIGN"
    )

    risk_score = round(attack_probability * 100, 2)

    return {
        "predicted_category": predicted_category,
        "category_probability": round(
            category_probability * 100, 2
        ),
        "attack_probability": round(
            attack_probability * 100, 2
        ),
        "preliminary_risk_score": risk_score,
        "class_probabilities": {
            category: round(probability * 100, 2)
            for category, probability
            in probability_by_class.items()
        }
    }




if __name__ == "__main__":
    test_path = Path("ml/processed/multiclass_test.csv")

    test_data = pd.read_csv(
        test_path,
        low_memory=False
    )

    model, feature_columns, medians = load_model()

    print("=" * 75)
    print("NETSHIELD AI - MULTICLASS FLOW TEST")
    print("=" * 75)

    for category in sorted(
        test_data["attack_category"].unique()
    ):
        sample = test_data[
            test_data["attack_category"] == category
        ].iloc[0]

        sample_features = {
            feature: sample[feature]
            for feature in feature_columns
        }

        result = predict_flow(sample_features)

        print(
            f"Actual: {category:<15} "
            f"Predicted: {result['predicted_category']:<15} "
            f"Attack probability: "
            f"{result['attack_probability']:>6.2f}%"
        )

    print("\nAll category tests completed.")
