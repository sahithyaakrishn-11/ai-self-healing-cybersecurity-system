"""
Run this file once to train and save the Isolation Forest model.
Usage: python models/train_model.py
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
from simulation.live_traffic import simulate_traffic
from models.isolation_forest import train_model


def main():

    print("Generating training data...")
    data, labels = simulate_traffic()

    print(f"Training on {len(data)} samples ({sum(labels)} anomalies)...")
    model, scaler = train_model(data, contamination=0.2)

    if model is not None:
        print("Training complete!")
        print(f"Model saved to: models/model.pkl")
        print(f"Scaler saved to: models/scaler.pkl")
    else:
        print("Training failed. Make sure scikit-learn is installed:")
        print("pip install scikit-learn joblib")


if __name__ == "__main__":
    main()