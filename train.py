"""
Train and evaluate fake job detection models on data/fake_job_postings.csv.
Compares:
  - Logistic Regression
  - LinearSVC (Calibrated with probabilities)
  - RandomForestClassifier
Saves:
  - Best F1-score model -> model.joblib
  - Confusion Matrix -> static/confusion_matrix.png
  - Precision-Recall Curve -> static/precision_recall_curve.png
  - Top 20 fraud indicator words -> model_report.json
"""

import os
import json
import joblib
import pandas as pd
import numpy as np

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay,
    precision_recall_curve,
    average_precision_score,
    roc_auc_score,
    precision_score,
    recall_score,
    f1_score,
    accuracy_score
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, "data", "fake_job_postings.csv")
STATIC_DIR = os.path.join(BASE_DIR, "static")
os.makedirs(STATIC_DIR, exist_ok=True)

print("Loading dataset from:", DATA_PATH)
df = pd.read_csv(DATA_PATH).fillna("")

# Support both 2-column format (text, label) and 18-column Kaggle format
if "text" in df.columns and "label" in df.columns:
    X = df["text"].astype(str)
    y = df["label"].astype(int)
elif "fraudulent" in df.columns:
    cols = [c for c in ["title", "company_profile", "description", "requirements", "benefits"] if c in df.columns]
    X = df[cols].astype(str).agg(" ".join, axis=1) if cols else df.iloc[:, 0].astype(str)
    y = df["fraudulent"].astype(int)
else:
    X = df.iloc[:, 0].astype(str)
    y = df.iloc[:, 1].astype(int)

print(f"Total samples: {len(X)} | Legitimate (0): {(y == 0).sum()} | Fraudulent (1): {(y == 1).sum()}")

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
print(f"Train samples: {len(Xtr)} | Test samples: {len(Xte)}")

# Define candidate models in end-to-end TF-IDF pipelines
models = {
    "Logistic Regression": Pipeline([
        ("tfidf", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=40000, sublinear_tf=True)),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", C=3.0, random_state=42))
    ]),
    "LinearSVC (Calibrated)": Pipeline([
        ("tfidf", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=40000, sublinear_tf=True)),
        ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=1.0, random_state=42, dual="auto"), cv=3))
    ]),
    "RandomForest": Pipeline([
        ("tfidf", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=40000, sublinear_tf=True)),
        ("clf", RandomForestClassifier(n_estimators=100, class_weight="balanced", random_state=42, n_jobs=-1))
    ])
}

results = {}
predictions = {}
probabilities = {}

print("\nTraining and evaluating models...")
for name, pipe in models.items():
    print(f" -> Fitting {name}...")
    pipe.fit(Xtr, ytr)
    ypred = pipe.predict(Xte)
    yprob = pipe.predict_proba(Xte)[:, 1]

    acc = accuracy_score(yte, ypred)
    prec = precision_score(yte, ypred, pos_label=1, zero_division=0)
    rec = recall_score(yte, ypred, pos_label=1, zero_division=0)
    f1 = f1_score(yte, ypred, pos_label=1, zero_division=0)
    auc = roc_auc_score(yte, yprob)

    results[name] = {
        "accuracy": float(round(acc, 4)),
        "precision_fraud": float(round(prec, 4)),
        "recall_fraud": float(round(rec, 4)),
        "f1_fraud": float(round(f1, 4)),
        "roc_auc": float(round(auc, 4))
    }
    predictions[name] = ypred
    probabilities[name] = yprob

# Print formatted comparison table
print("\n" + "=" * 80)
print(f"{'Model Comparison Table (Target: Fraudulent Class)':^80}")
print("=" * 80)
print(f"{'Model Name':<28} | {'Accuracy':<9} | {'Precision':<9} | {'Recall':<9} | {'F1-Score':<9} | {'ROC-AUC':<9}")
print("-" * 80)
for name, m in results.items():
    print(f"{name:<28} | {m['accuracy']:<9.4f} | {m['precision_fraud']:<9.4f} | {m['recall_fraud']:<9.4f} | {m['f1_fraud']:<9.4f} | {m['roc_auc']:<9.4f}")
print("=" * 80)

# Select champion based on highest F1-score on fraud class
champion_name = max(results, key=lambda k: results[k]["f1_fraud"])
champion_pipe = models[champion_name]
print(f"\n🏆 Best Model on Fraud F1-Score: {champion_name} (F1: {results[champion_name]['f1_fraud']:.4f})")

# Save winning model to model.joblib
model_joblib_path = os.path.join(BASE_DIR, "model.joblib")
joblib.dump(champion_pipe, model_joblib_path)
print(f" -> Saved champion model to: {model_joblib_path}")

# 1. Confusion Matrix
best_pred = predictions[champion_name]
cm = confusion_matrix(yte, best_pred)
disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=["Legitimate", "Fraudulent"])
fig, ax = plt.subplots(figsize=(6, 5))
disp.plot(ax=ax, cmap="Blues", colorbar=True)
plt.title(f"Confusion Matrix: {champion_name}\n(Test Accuracy: {results[champion_name]['accuracy'] * 100:.1f}%)")
cm_path = os.path.join(STATIC_DIR, "confusion_matrix.png")
plt.tight_layout()
plt.savefig(cm_path, dpi=150)
plt.close()
print(f" -> Saved Confusion Matrix to: {cm_path}")

# 2. Precision-Recall Curve
best_prob = probabilities[champion_name]
prec_vals, rec_vals, _ = precision_recall_curve(yte, best_prob)
avg_prec = average_precision_score(yte, best_prob)
plt.figure(figsize=(6, 5))
plt.plot(rec_vals, prec_vals, color="#e11d48", lw=2.5, label=f"{champion_name} (AP = {avg_prec:.3f})")
plt.xlabel("Recall (Fraud Catch Rate)", fontsize=11)
plt.ylabel("Precision (Accuracy on Flagged Scams)", fontsize=11)
plt.title(f"Precision-Recall Curve: {champion_name}", fontsize=12)
plt.legend(loc="lower left")
plt.grid(True, alpha=0.3)
pr_path = os.path.join(STATIC_DIR, "precision_recall_curve.png")
plt.tight_layout()
plt.savefig(pr_path, dpi=150)
plt.close()
print(f" -> Saved Precision-Recall Curve to: {pr_path}")

# 3. Top 20 words pushing toward "fraudulent" (extracted from Logistic Regression)
lr_pipe = models["Logistic Regression"]
lr_vec = lr_pipe.named_steps["tfidf"]
lr_clf = lr_pipe.named_steps["clf"]
feature_names = lr_vec.get_feature_names_out()
coefficients = lr_clf.coef_[0]

# Positive coefficients push toward class 1 (fraudulent)
top_fraud_indices = np.argsort(coefficients)[::-1][:20]
top_20_words = [
    {"rank": int(idx + 1), "word": str(feature_names[i]), "coefficient": float(round(coefficients[i], 4))}
    for idx, i in enumerate(top_fraud_indices)
]

print("\nTop 10 Words Pushing Toward 'Fraudulent':")
for item in top_20_words[:10]:
    print(f"  #{item['rank']} {item['word']:<20} (coeff: +{item['coefficient']:.4f})")

# Save model_report.json
report_data = {
    "champion_model": champion_name,
    "metrics": results[champion_name],
    "comparison_table": results,
    "top_20_fraud_words": top_20_words,
    "test_set_size": len(Xte),
    "training_set_size": len(Xtr)
}
report_path = os.path.join(BASE_DIR, "model_report.json")
with open(report_path, "w") as f:
    json.dump(report_data, f, indent=2)
print(f"\n -> Saved model evaluation and top words report to: {report_path}")

print("\nTraining and evaluation pipeline completed successfully!")
