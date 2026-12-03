import time, json
import pandas as pd, joblib
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.svm import SVC
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from ml.preprocessing import load_split, LIVE_FRIENDLY_FEATURES

X_train, y_train = load_split("data/UNSW_NB15_training-set.csv")
X_test, y_test = load_split("data/UNSW_NB15_testing-set.csv")

supervised = {
    "RandomForest": RandomForestClassifier(n_estimators=150, random_state=42),
    "SVM": SVC(kernel="rbf", probability=False),
    "NaiveBayes": GaussianNB(),
    "KNN": KNeighborsClassifier(n_neighbors=5),
}

results = []
for name, model in supervised.items():
    t0 = time.perf_counter(); model.fit(X_train, y_train); train_s = time.perf_counter() - t0
    t0 = time.perf_counter(); preds = model.predict(X_test)
    infer_ms = (time.perf_counter() - t0) / len(X_test) * 1000
    results.append({"model": name, "accuracy": accuracy_score(y_test, preds),
        "precision": precision_score(y_test, preds), "recall": recall_score(y_test, preds),
        "f1": f1_score(y_test, preds), "train_s": train_s, "inference_ms": infer_ms})
    joblib.dump(model, f"ml/candidates_{name}.pkl")

iso = IsolationForest(contamination=0.1, random_state=42)
t0 = time.perf_counter(); iso.fit(X_train); train_s = time.perf_counter() - t0
t0 = time.perf_counter(); raw = iso.predict(X_test)
infer_ms = (time.perf_counter() - t0) / len(X_test) * 1000
iso_preds = [1 if p == -1 else 0 for p in raw]
results.append({"model": "IsolationForest", "accuracy": accuracy_score(y_test, iso_preds),
    "precision": precision_score(y_test, iso_preds), "recall": recall_score(y_test, iso_preds),
    "f1": f1_score(y_test, iso_preds), "train_s": train_s, "inference_ms": infer_ms})

df = pd.DataFrame(results).sort_values("f1", ascending=False)
print(df.to_string(index=False))
df.to_csv("model_comparison_results.csv", index=False)

best = df.iloc[0]["model"]
print(f"\nBest by F1: {best}")

# Save the winner as the deployment model, plus the feature list it expects —
# this feature_columns.json is exactly what makes the classifier swappable later.
best_model = joblib.load(f"ml/candidates_{best}.pkl") if best != "IsolationForest" else iso
# compress=3: same model, a much smaller file (Git LFS storage/bandwidth, scp to the Pi).
joblib.dump(best_model, "ml/anomaly_model.pkl", compress=3)
json.dump(LIVE_FRIENDLY_FEATURES, open("ml/feature_columns.json", "w"))

