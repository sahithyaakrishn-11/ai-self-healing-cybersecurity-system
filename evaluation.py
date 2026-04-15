import json
import os
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

HISTORY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "traffic_history.json")

def evaluate_model():
    if not os.path.exists(HISTORY_FILE):
        print("Run app.py first")
        return

    with open(HISTORY_FILE, "r") as f:
        data = json.load(f)

    records = data.get("records", [])[:150]

    X = []
    y = []

    for r in records:
        f1 = r.get("feature1", 0)
        f2 = r.get("feature2", 0)
        risk = r.get("risk_score", 0)

        X.append([f1, f2, risk])
        y.append(1 if r.get("status") == "Attack" else 0)

    X = np.array(X)
    y = np.array(y)

    # 🔥 Train-Test Split (IMPORTANT)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )

    # 🔥 Scaling
    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test = scaler.transform(X_test)

    # 🔥 Model
    model = LogisticRegression(class_weight='balanced')
    model.fit(X_train, y_train)

    # 🔥 Predict
    y_prob = model.predict_proba(X_test)[:, 1]
    y_pred = (y_prob > 0.4).astype(int)

    accuracy  = round(accuracy_score(y_test, y_pred) * 100, 2)
    precision = round(precision_score(y_test, y_pred, zero_division=0) * 100, 2)
    recall    = round(recall_score(y_test, y_pred, zero_division=0) * 100, 2)
    f1        = round(f1_score(y_test, y_pred, zero_division=0) * 100, 2)
    cm        = confusion_matrix(y_test, y_pred)

    print("\n===== MODEL PERFORMANCE =====")
    print("Accuracy :", accuracy, "%")
    print("Precision:", precision, "%")
    print("Recall   :", recall, "%")
    print("F1 Score :", f1, "%")
    print("\nConfusion Matrix:\n", cm)


if __name__ == "__main__":
    evaluate_model()