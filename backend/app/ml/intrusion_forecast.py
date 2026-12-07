from datetime import datetime, timezone

import numpy as np

from sklearn.linear_model import LinearRegression


def generate_intrusion_forecast(records):

    if len(records) < 20:

        return {
            "status": "INSUFFICIENT_DATA",
            "message": "At least 20 processed flows are required.",
            "forecast": []
        }

    risk_scores = np.array(
        [record["risk_score"] for record in records],
        dtype=float
    )

    window_size = max(
        1,
        len(risk_scores) // 10
    )

    windows = []

    for start in range(
        0,
        len(risk_scores) - window_size + 1,
        window_size
    ):

        window = risk_scores[start:start + window_size]

        windows.append(float(np.mean(window)))

    if len(windows) < 3:

        return {
            "status": "INSUFFICIENT_DATA",
            "forecast": []
        }

    X = np.arange(len(windows)).reshape(-1, 1)

    y = np.array(windows)

    model = LinearRegression()

    model.fit(X, y)

    future_X = np.arange(
        len(windows),
        len(windows) + 5
    ).reshape(-1, 1)

    predictions = np.clip(
        model.predict(future_X),
        0,
        100
    )

    forecast = []

    for index, score in enumerate(predictions, start=1):

        if score >= 90:
            level = "CRITICAL"

        elif score >= 70:
            level = "HIGH"

        elif score >= 20:
            level = "MEDIUM"

        else:
            level = "LOW"

        forecast.append({
            "future_window": index,
            "predicted_risk_score": round(float(score), 2),
            "risk_level": level
        })

    slope = float(model.coef_[0])

    if slope > 0.5:
        trend = "INCREASING"

    elif slope < -0.5:
        trend = "DECREASING"

    else:
        trend = "STABLE"

    return {
        "status": "COMPLETED",
        "mode": "EXPERIMENTAL",
        "method": "Linear Regression",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "flows_per_window": window_size,
        "historical_windows": [
            {
                "window": index + 1,
                "risk_score": round(score, 2)
            }
            for index, score in enumerate(windows)
        ],
        "trend": trend,
        "current_risk_score": round(windows[-1], 2),
        "forecast": forecast,
        "limitations": [
            "Based on historical flow order.",
            "Not a validated future attack prediction.",
            "Forecast represents risk trends, not attack events."
        ]
    }