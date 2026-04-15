import numpy as np
import os

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    import joblib
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    print("scikit-learn not installed. Run: pip install scikit-learn joblib")


MODEL_PATH = "models/model.pkl"
SCALER_PATH = "models/scaler.pkl"


def train_model(data, contamination=0.1):
    """
    Trains an Isolation Forest model on traffic data.
    data: numpy array of shape (n_samples, n_features)
    contamination: expected proportion of anomalies (0.0 - 0.5)
    """

    if not SKLEARN_AVAILABLE:
        print("scikit-learn not available. Cannot train model.")
        return None, None

    os.makedirs("models", exist_ok=True)

    scaler = StandardScaler()
    data_scaled = scaler.fit_transform(data)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42
    )

    model.fit(data_scaled)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)

    print(f"Model trained and saved to {MODEL_PATH}")

    return model, scaler


def load_model():
    """
    Loads a previously trained model and scaler from disk.
    """

    if not SKLEARN_AVAILABLE:
        return None, None

    if not os.path.exists(MODEL_PATH):
        print("No trained model found. Run train_model() first.")
        return None, None

    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)

    return model, scaler


def predict(data, model=None, scaler=None):
    """
    Predicts anomalies in new traffic data.
    Returns list: 1 = Normal, -1 = Anomaly
    """

    if not SKLEARN_AVAILABLE:
        return [1] * len(data)

    if model is None or scaler is None:
        model, scaler = load_model()

    if model is None:
        return [1] * len(data)

    data_scaled = scaler.transform(data)
    predictions = model.predict(data_scaled)

    return predictions


def predict_records(records, model=None, scaler=None):
    """
    Runs anomaly detection on a list of traffic records.
    Updates each record with ml_prediction field.
    -1 = ML flagged as anomaly, 1 = ML says normal
    """

    if not SKLEARN_AVAILABLE:
        for r in records:
            r["ml_prediction"] = "N/A"
        return records

    if model is None or scaler is None:
        model, scaler = load_model()

    if model is None:
        for r in records:
            r["ml_prediction"] = "N/A"
        return records

    features = np.array([[r["feature1"], r["feature2"]] for r in records])
    predictions = predict(features, model, scaler)

    for r, pred in zip(records, predictions):
        r["ml_prediction"] = "Anomaly" if pred == -1 else "Normal"

    return records