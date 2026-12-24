# NetShield AI — Anomaly Detection Report

- Trained at: 2026-12-24T11:55:13+00:00
- Data source: CICIDS2017 + UNSW-NB15
- Rows used: 130,000 (train 97,500 / test 30,000)
- Selected classifier: **XGBoost**

## Model comparison

| Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| RandomForest | 0.9161 | 0.8763 | 0.9046 | 0.8858 |
| XGBoost | 0.928 | 0.9029 | 0.8962 | 0.8984 |

## Anomaly detector: NearestNormal

Threshold 0.628959; trained on 49,906 benign flows.
Detection rate 0.4774, false positive rate 0.0158, F1 0.6394

## Final system (attack vs normal)

Threat detection rate 0.9711, false positive rate 0.026

## Results per dataset (unseen test rows)

| Dataset | Test rows | Accuracy | Macro F1 | Detection rate | False positive rate |
|---|---|---|---|---|---|
| CICIDS2017 | 15,001 | 0.9892 | 0.9759 | 0.9951 | 0.0163 |
| UNSW-NB15 | 14,999 | 0.8667 | 0.6741 | 0.9471 | 0.0357 |

## Per-class results

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| BENIGN | 0.971 | 0.974 | 0.973 | 15000 |
| Botnet | 0.797 | 0.822 | 0.810 | 641 |
| BruteForce | 0.999 | 0.998 | 0.999 | 1852 |
| DDoS | 0.921 | 0.782 | 0.846 | 3318 |
| PortScan | 0.913 | 0.920 | 0.916 | 4138 |
| WebAttack | 0.816 | 0.882 | 0.847 | 5051 |
