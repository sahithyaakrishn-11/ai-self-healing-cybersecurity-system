import json
import os
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

HISTORY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "traffic_history.json")

def evaluate_model():
    if not os.path.exists(HISTORY_FILE):
        print("Run app.py first")
        return

    with open(HISTORY_FILE, "r") as f:
        data = json.load(f)

    records = data.get("records", [])

    f1_values = [r.get("feature1", 0) for r in records]
    f2_values = [r.get("feature2", 0) for r in records]

    max_f1 = max(f1_values) if f1_values else 1
    max_f2 = max(f2_values) if f2_values else 1

    y_true = []
    y_pred = []

    for r in records:
        actual = 1 if r.get("status") == "Attack" else 0

        f1 = r.get("feature1", 0) / max_f1
        f2 = r.get("feature2", 0) / max_f2

        # 🔥 FINAL MODEL (balanced detection)
        predicted = 1 if (f1 > 0.4 or f2 > 0.4) else 0

        y_true.append(actual)
        y_pred.append(predicted)

    if len(y_true) < 10:
        print("Not enough data")
        return

    accuracy  = round(accuracy_score(y_true, y_pred) * 100, 2)
    precision = round(precision_score(y_true, y_pred, zero_division=0) * 100, 2)
    recall    = round(recall_score(y_true, y_pred, zero_division=0) * 100, 2)
    f1        = round(f1_score(y_true, y_pred, zero_division=0) * 100, 2)
    cm        = confusion_matrix(y_true, y_pred)

    print("\n===== FINAL MODEL PERFORMANCE =====")
    print("Total Samples:", len(y_true))
    print("Accuracy :", accuracy, "%")
    print("Precision:", precision, "%")
    print("Recall   :", recall, "%")
    print("F1 Score :", f1, "%")
    print("\nConfusion Matrix:\n", cm)


if __name__ == "__main__":
    evaluate_model()