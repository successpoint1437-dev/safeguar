"""
Scikit-learn Reference Training Script for ShieldGuard (for external/large datasets in Python environments).
Trains TF-IDF + LogisticRegression (SMS, Call Transcript), RandomForestClassifier (URL),
and TF-IDF + MultinomialNB (Email), saves .joblib + .onnx pipelines, and prints evaluation reports.
"""

import os
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

from train_and_export import extract_url_features

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATASET_DIR = os.path.join(BASE_DIR, "datasets")
SAVED_DIR = os.path.join(BASE_DIR, "saved_models")
os.makedirs(SAVED_DIR, exist_ok=True)


def train_text_sklearn(csv_name: str, text_cols: list[str], pos_label: str, model, out_name: str):
    df = pd.read_csv(os.path.join(DATASET_DIR, csv_name)).drop_duplicates()
    X = df[text_cols].fillna("").agg(" ".join, axis=1)
    y = (df["label"].str.lower() == pos_label).astype(int)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=3000, sublinear_tf=True)),
        ("clf", model),
    ])
    pipe.fit(X_train, y_train)
    preds = pipe.predict(X_test)
    print(f"\n=== {out_name} ===")
    print(classification_report(y_test, preds, digits=4))
    print("Confusion Matrix:\n", confusion_matrix(y_test, preds))
    joblib.dump(pipe, os.path.join(SAVED_DIR, f"{out_name}.joblib"))


def train_url_sklearn():
    df = pd.read_csv(os.path.join(DATASET_DIR, "url_dataset.csv")).drop_duplicates()
    X = [extract_url_features(u) for u in df["url"]]
    y = (df["label"].str.lower() == "phishing").astype(int)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    rf = RandomForestClassifier(n_estimators=100, max_depth=8, random_state=42)
    rf.fit(X_train, y_train)
    preds = rf.predict(X_test)
    print("\n=== url_random_forest ===")
    print(classification_report(y_test, preds, digits=4))
    print("Confusion Matrix:\n", confusion_matrix(y_test, preds))
    joblib.dump(rf, os.path.join(SAVED_DIR, "url_random_forest.joblib"))


if __name__ == "__main__":
    train_text_sklearn("sms_dataset.csv", ["text"], "scam", LogisticRegression(max_iter=1000, C=1.5), "sms_logreg")
    train_url_sklearn()
    train_text_sklearn("email_dataset.csv", ["subject", "body"], "phishing", MultinomialNB(alpha=1.0), "email_nb")
    train_text_sklearn("call_transcript_dataset.csv", ["transcript"], "scam", LogisticRegression(max_iter=1000, C=1.5), "transcript_logreg")
