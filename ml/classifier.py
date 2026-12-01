import joblib, json, numpy as np
import pandas as pd 

model = joblib.load("ml/anomaly_model.pkl")
FEATURE_COLUMNS = json.load(open("ml/feature_columns.json"))

def classify_flow(feature_dict):
    """feature_dict must contain all keys in FEATURE_COLUMNS."""
    X = pd.DataFrame([feature_dict])[FEATURE_COLUMNS]
    pred = model.predict(X)[0]
    confidence = model.predict_proba(X)[0].max() if hasattr(model, "predict_proba") else None
    return {"label": "anomalous" if pred == 1 else "normal", "confidence": confidence}