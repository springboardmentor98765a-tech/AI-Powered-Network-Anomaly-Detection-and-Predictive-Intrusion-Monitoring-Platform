# NetShield AI — Module 4: Intrusion Prediction

## Purpose and four sections

Module 4 estimates whether a captured network flow resembles attack traffic, assigns an explainable numerical risk score, and estimates whether the flow pattern may recur. It uses flow metadata available from NetShield's TShark packet collector. It does not inspect encrypted payloads.

1. **Threat prediction:** A supervised Random Forest model classifies each flow as **Benign** or **Attack**. Training reads a local CIC-IDS-2018 CSV, cleans numeric values, maps non-empty attack labels to Attack, and samples rows across CSV chunks. The model and training medians are saved under the ignored `ml/artifacts/` directory.
2. **Attack probability:** `predict_proba` returns the model's estimated Attack probability for each live flow. It is an estimate learned from the dataset, not proof or a calibrated guarantee for this network.
3. **Risk scoring:** `risk_score = round(attack_probability × 100)`. Bands are Low 0–39, Medium 40–69, High 70–94, and Critical Review 95–100. A score of 95 or higher recommends checking affected account passwords and relevant access point configuration. The recommendation is a review cue only.
4. **Intrusion forecasting:** A 30-day line chart shows packet counts on observed days and, after three days, a next-active-day estimate equal to the mean count across the last three observed days. A recurring-flow table reports `repeat_probability = repeat_active_days ÷ observed_network_days × 100`; that score is also withheld until at least three observed network days are available. These are transparent frequency estimates, not calibrated guarantees that an attack will recur.

## Dataset and evaluation

The local file `ml/data/raw/extracted/cic.csv` was checked for the 11 flow features used by live inference and a `Label` column. It is 358,223,333 bytes and contains 1,048,575 rows: 667,626 Benign, 193,360 FTP-BruteForce, and 187,589 SSH-Bruteforce. Five rows are dated January 1970; the remaining timestamped traffic is on 14 February 2018. This extract therefore supports binary benign-versus-attack training for those represented labels; it does not cover every attack family in the wider CIC-IDS-2018 collection.

Preprocessing converts shared fields to numeric values, treats infinities as missing, fills missing features with training-set medians, and maps labels to binary targets. A stratified 75/25 holdout split reports accuracy, attack precision, attack recall, attack F1, false-positive rate, and a confusion matrix. This file has no source IP field and effectively covers one traffic day, so the split cannot test unseen hosts or future days. Metrics describe this extract and split; validate against representative local captures before operational use.

The initial 240,000-row sample produced 99.9983% accuracy, 99.9956% attack precision, 100% attack recall, 99.9978% attack F1, and a 0.0027% false-positive rate on 60,000 holdout rows (TN 37,143; FP 1; FN 0; TP 22,856). These unusually strong results are dataset-split metrics and should not be interpreted as expected production performance.

The live feature contract is: destination port, transport protocol number, flow duration in microseconds, forward/backward packet counts, forward/backward bytes, flow packets/second, flow bytes/second, packet-length mean, and packet-length standard deviation. The first observed packet sets the forward direction, matching CICFlowMeter's flow convention. IP addresses are not model inputs. Keep the raw CSV and generated model artifact out of Git.

## Operation and boundaries

An Administrator trains or retrains the model from the Intrusion Prediction page after the dataset schema check passes. Authorized workspace roles can view model status, metrics, live predictions, and recurrence estimates. The backend records successful training in the audit log. No alert centre, notification, automatic blocking, or password/access-point action is created by Module 4. High-risk recommendations are displayed for analyst review only.
