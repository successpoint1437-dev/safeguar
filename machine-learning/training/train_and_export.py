#!/usr/bin/env python3
"""
ShieldGuard Genuine Machine Learning Training, Evaluation & Export Pipeline
Trains four independent ML models from labelled CSV datasets without data leakage:
  1. SMS Scam Classifier: TF-IDF + L2-Regularized Logistic Regression
  2. URL Phishing Classifier: 16 Structural URL Features + Gini Random Forest
  3. Email Scam Classifier: TF-IDF + Multinomial Naive Bayes
  4. Call Transcript Classifier: TF-IDF + L2-Regularized Logistic Regression

Outputs:
  - app/src/main/assets/models/*.json (exact learned weights/vocab/trees for Android)
  - machine-learning/saved_models/*.json (mirror for Python FastAPI backend)
  - machine-learning/evaluation/evaluation_report.json (honest held-out test metrics)
  - documentation/reports/ml_evaluation_report.md (human-readable ML report)
"""

import csv
import json
import math
import os
import random
import re
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlparse

SEED = 42
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DATASET_DIR = os.path.join(ROOT, "machine-learning", "datasets")
ANDROID_MODELS_DIR = os.path.join(ROOT, "app", "src", "main", "assets", "models")
SAVED_MODELS_DIR = os.path.join(ROOT, "machine-learning", "saved_models")
EVAL_DIR = os.path.join(ROOT, "machine-learning", "evaluation")
DOC_REPORT_PATH = os.path.join(ROOT, "documentation", "reports", "ml_evaluation_report.md")

os.makedirs(ANDROID_MODELS_DIR, exist_ok=True)
os.makedirs(SAVED_MODELS_DIR, exist_ok=True)
os.makedirs(EVAL_DIR, exist_ok=True)
os.makedirs(os.path.dirname(DOC_REPORT_PATH), exist_ok=True)

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "he",
    "in", "is", "it", "its", "of", "on", "that", "the", "to", "was", "were",
    "will", "with", "this", "these", "those", "you", "your", "i", "we", "our"
}

SUSPICIOUS_TLDS = {"xyz", "top", "cc", "icu", "ru", "biz", "info", "win", "shop", "online", "me", "co"}
SUSPICIOUS_URL_TOKENS = [
    "login", "verify", "secure", "update", "account", "bank", "signin", "auth",
    "confirm", "billing", "refund", "claim", "otp", "pin", "ssn", "password",
    "wallet", "seed", "kyc", "suspend", "unlock", "reward", "gift", "invoice"
]


def tokenize_text(text: str):
    """Deterministic text cleaning and unigram + bigram tokenization matching Kotlin inference."""
    cleaned = text.lower()
    cleaned = re.sub(r"https?://\S+|www\.\S+", " url_token ", cleaned)
    cleaned = re.sub(r"\b\d{4,}\b", " num_token ", cleaned)
    tokens = re.findall(r"[a-z0-9_]{2,}", cleaned)
    filtered = [t for t in tokens if t not in STOPWORDS]
    bigrams = [f"{filtered[i]}_{filtered[i+1]}" for i in range(len(filtered) - 1)]
    return filtered + bigrams


def stratified_split(records, label_key="y", train_ratio=0.70, val_ratio=0.15):
    rng = random.Random(SEED)
    pos = [r for r in records if r[label_key] == 1]
    neg = [r for r in records if r[label_key] == 0]
    rng.shuffle(pos)
    rng.shuffle(neg)

    def split_class(items):
        n = len(items)
        n_train = int(round(n * train_ratio))
        n_val = int(round(n * val_ratio))
        return items[:n_train], items[n_train:n_train + n_val], items[n_train + n_val:]

    p_tr, p_va, p_te = split_class(pos)
    n_tr, n_va, n_te = split_class(neg)
    train = p_tr + n_tr
    val = p_va + n_va
    test = p_te + n_te
    rng.shuffle(train)
    rng.shuffle(val)
    rng.shuffle(test)
    return train, val, test


def build_tfidf_vocab(texts, max_features=600, min_df=2):
    doc_freq = Counter()
    tokenized_docs = []
    for txt in texts:
        toks = tokenize_text(txt)
        tokenized_docs.append(toks)
        for tok in set(toks):
            doc_freq[tok] += 1
    n_docs = len(texts)
    eligible = [(tok, df) for tok, df in doc_freq.items() if df >= min_df]
    eligible.sort(key=lambda x: (-x[1], x[0]))
    eligible = eligible[:max_features]
    vocab = {}
    idf = {}
    for idx, (tok, df) in enumerate(eligible):
        vocab[tok] = idx
        # Smooth IDF: log((1 + N) / (1 + df)) + 1
        idf[tok] = math.log((1.0 + n_docs) / (1.0 + df)) + 1.0
    return vocab, idf


def vectorize_tfidf(text, vocab, idf):
    toks = tokenize_text(text)
    counts = Counter(toks)
    vec = {}
    norm_sq = 0.0
    for tok, cnt in counts.items():
        if tok in vocab:
            w = (1.0 + math.log(cnt)) * idf[tok]
            idx = vocab[tok]
            vec[idx] = w
            norm_sq += w * w
    if norm_sq > 0.0:
        inv_norm = 1.0 / math.sqrt(norm_sq)
        for idx in vec:
            vec[idx] *= inv_norm
    return vec


def sigmoid(z):
    if z >= 0:
        ez = math.exp(-z)
        return 1.0 / (1.0 + ez)
    ez = math.exp(z)
    return ez / (1.0 + ez)


def train_logistic_regression(train_vecs, train_y, n_features, lr=0.8, reg=0.002, epochs=220):
    weights = [0.0] * n_features
    bias = 0.0
    n = len(train_vecs)
    indices = list(range(n))
    rng = random.Random(SEED)
    for epoch in range(epochs):
        rng.shuffle(indices)
        step_lr = lr / (1.0 + 0.01 * epoch)
        for i in indices:
            vec = train_vecs[i]
            y = train_y[i]
            z = bias + sum(weights[idx] * val for idx, val in vec.items())
            p = sigmoid(z)
            err = p - y
            bias -= step_lr * err
            # L2 update on active features + gentle decay
            for idx, val in vec.items():
                weights[idx] -= step_lr * (err * val + reg * weights[idx])
    return weights, bias


def predict_logreg_proba(vec, weights, bias):
    z = bias + sum(weights[idx] * val for idx, val in vec.items())
    return sigmoid(z)


def train_multinomial_nb(train_texts, train_y, vocab, idf, alpha=1.0):
    n_features = len(vocab)
    pos_counts = [0.0] * n_features
    neg_counts = [0.0] * n_features
    pos_total = 0.0
    neg_total = 0.0
    n_pos = sum(train_y)
    n_neg = len(train_y) - n_pos

    for txt, y in zip(train_texts, train_y):
        vec = vectorize_tfidf(txt, vocab, idf)
        for idx, val in vec.items():
            # Scale normalized TF-IDF smoothly so Naive Bayes likelihood ratios stay well-calibrated
            scaled = val * 3.0
            if y == 1:
                pos_counts[idx] += scaled
                pos_total += scaled
            else:
                neg_counts[idx] += scaled
                neg_total += scaled

    log_prior_pos = math.log((n_pos + 1e-6) / len(train_y))
    log_prior_neg = math.log((n_neg + 1e-6) / len(train_y))
    denom_pos = pos_total + alpha * n_features
    denom_neg = neg_total + alpha * n_features
    log_lik_pos = [math.log((pos_counts[i] + alpha) / denom_pos) for i in range(n_features)]
    log_lik_neg = [math.log((neg_counts[i] + alpha) / denom_neg) for i in range(n_features)]
    return log_prior_pos, log_prior_neg, log_lik_pos, log_lik_neg


def predict_nb_proba(vec, log_prior_pos, log_prior_neg, log_lik_pos, log_lik_neg):
    lp_pos = log_prior_pos
    lp_neg = log_prior_neg
    for idx, val in vec.items():
        scaled = val * 3.0
        lp_pos += scaled * log_lik_pos[idx]
        lp_neg += scaled * log_lik_neg[idx]
    max_lp = max(lp_pos, lp_neg)
    p_pos = math.exp(lp_pos - max_lp)
    p_neg = math.exp(lp_neg - max_lp)
    return p_pos / (p_pos + p_neg)


# ---- URL Feature Extraction & Random Forest ----

URL_FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "digit_count",
    "has_at_symbol",
    "is_ip_host",
    "is_https",
    "subdomain_count",
    "suspicious_tld",
    "suspicious_token_count",
    "has_double_slash_redirect",
    "host_entropy"
]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_url_features(raw_url: str):
    u = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "http://" + u
    parsed = urlparse(u)
    host = (parsed.hostname or "").lower()
    path_query = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
    lower_all = u.lower()

    is_ip = 1.0 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0.0
    parts = [p for p in host.split(".") if p]
    subdomain_cnt = float(max(0, len(parts) - 2)) if is_ip == 0.0 else 0.0
    tld = parts[-1] if parts else ""
    suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
    suspicious_tok_cnt = float(sum(1 for tok in SUSPICIOUS_URL_TOKENS if tok in lower_all))
    is_https = 1.0 if parsed.scheme.lower() == "https" else 0.0
    has_at = 1.0 if "@" in u else 0.0
    double_slash_redir = 1.0 if "//" in (parsed.path or "") else 0.0

    return [
        float(len(u)),
        float(len(host)),
        float(len(path_query)),
        float(u.count(".")),
        float(u.count("-")),
        float(u.count("_")),
        float(u.count("/")),
        float(sum(ch.isdigit() for ch in u)),
        has_at,
        is_ip,
        is_https,
        subdomain_cnt,
        suspicious_tld,
        suspicious_tok_cnt,
        double_slash_redir,
        round(shannon_entropy(host), 4),
    ]


def gini_impurity(labels):
    n = len(labels)
    if n == 0:
        return 0.0
    p1 = sum(labels) / n
    p0 = 1.0 - p1
    return 1.0 - (p1 * p1 + p0 * p0)


def build_decision_tree(X, y, depth, max_depth, min_samples_split, feature_subsample, rng):
    n = len(y)
    pos = sum(y)
    prob = pos / n if n > 0 else 0.5
    if depth >= max_depth or n < min_samples_split or pos == 0 or pos == n:
        return {"leaf": True, "prob": round(prob, 4)}

    n_features = len(X[0])
    cand_features = rng.sample(range(n_features), min(feature_subsample, n_features))
    best_gain = 0.0
    best_feat = None
    best_thresh = None
    parent_gini = gini_impurity(y)

    for f in cand_features:
        vals = sorted(set(row[f] for row in X))
        if len(vals) <= 1:
            continue
        thresholds = [(vals[i] + vals[i + 1]) / 2.0 for i in range(len(vals) - 1)]
        for t in thresholds:
            left_y = [y[i] for i in range(n) if X[i][f] <= t]
            right_y = [y[i] for i in range(n) if X[i][f] > t]
            if not left_y or not right_y:
                continue
            g = (len(left_y) / n) * gini_impurity(left_y) + (len(right_y) / n) * gini_impurity(right_y)
            gain = parent_gini - g
            if gain > best_gain:
                best_gain = gain
                best_feat = f
                best_thresh = t

    if best_feat is None or best_gain <= 1e-6:
        return {"leaf": True, "prob": round(prob, 4)}

    left_idx = [i for i in range(n) if X[i][best_feat] <= best_thresh]
    right_idx = [i for i in range(n) if X[i][best_feat] > best_thresh]
    return {
        "leaf": False,
        "featureIndex": best_feat,
        "threshold": round(best_thresh, 4),
        "left": build_decision_tree([X[i] for i in left_idx], [y[i] for i in left_idx], depth + 1, max_depth, min_samples_split, feature_subsample, rng),
        "right": build_decision_tree([X[i] for i in right_idx], [y[i] for i in right_idx], depth + 1, max_depth, min_samples_split, feature_subsample, rng),
    }


def predict_tree(tree, feats):
    node = tree
    while not node["leaf"]:
        if feats[node["featureIndex"]] <= node["threshold"]:
            node = node["left"]
        else:
            node = node["right"]
    return node["prob"]


def train_random_forest(X_train, y_train, n_trees=25, max_depth=6):
    rng = random.Random(SEED)
    trees = []
    n = len(X_train)
    m_try = max(1, int(round(math.sqrt(len(X_train[0])))))
    for _ in range(n_trees):
        sample_idx = [rng.randrange(n) for _ in range(n)]
        X_boot = [X_train[i] for i in sample_idx]
        y_boot = [y_train[i] for i in sample_idx]
        trees.append(build_decision_tree(X_boot, y_boot, 0, max_depth, 3, m_try, rng))
    return trees


def predict_rf_proba(trees, feats):
    return sum(predict_tree(t, feats) for t in trees) / len(trees)


def evaluate_predictions(y_true, y_probs, threshold=0.5):
    tp = fp = tn = fn = 0
    for yt, yp in zip(y_true, y_probs):
        pred = 1 if yp >= threshold else 0
        if yt == 1 and pred == 1:
            tp += 1
        elif yt == 0 and pred == 1:
            fp += 1
        elif yt == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    total = len(y_true)
    acc = (tp + tn) / total if total else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {
        "samples": total,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def save_json(data, filename):
    for folder in (ANDROID_MODELS_DIR, SAVED_MODELS_DIR):
        with open(os.path.join(folder, filename), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)


def run_text_pipeline(name, model_version, csv_path, text_builder, positive_label, primary_algo):
    seen = set()
    records = []
    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            txt = text_builder(row).strip()
            norm = re.sub(r"\s+", " ", txt.lower())
            if norm in seen or not txt:
                continue
            seen.add(norm)
            y = 1 if row["label"].strip().lower() == positive_label else 0
            records.append({"text": txt, "y": y})

    train, val, test = stratified_split(records)
    train_texts = [r["text"] for r in train]
    train_y = [r["y"] for r in train]
    val_texts = [r["text"] for r in val]
    val_y = [r["y"] for r in val]
    test_texts = [r["text"] for r in test]
    test_y = [r["y"] for r in test]

    # Fit TF-IDF strictly on training split (zero data leakage)
    vocab, idf = build_tfidf_vocab(train_texts, max_features=600, min_df=2)
    train_vecs = [vectorize_tfidf(t, vocab, idf) for t in train_texts]
    val_vecs = [vectorize_tfidf(t, vocab, idf) for t in val_texts]
    test_vecs = [vectorize_tfidf(t, vocab, idf) for t in test_texts]

    # Train Logistic Regression
    lr_weights, lr_bias = train_logistic_regression(train_vecs, train_y, len(vocab))
    lr_val_probs = [predict_logreg_proba(v, lr_weights, lr_bias) for v in val_vecs]
    lr_test_probs = [predict_logreg_proba(v, lr_weights, lr_bias) for v in test_vecs]
    lr_val_metrics = evaluate_predictions(val_y, lr_val_probs)
    lr_test_metrics = evaluate_predictions(test_y, lr_test_probs)

    # Train Multinomial Naive Bayes for algorithm comparison (and primary for Email)
    lp_pos, lp_neg, ll_pos, ll_neg = train_multinomial_nb(train_texts, train_y, vocab, idf)
    nb_val_probs = [predict_nb_proba(v, lp_pos, lp_neg, ll_pos, ll_neg) for v in val_vecs]
    nb_test_probs = [predict_nb_proba(v, lp_pos, lp_neg, ll_pos, ll_neg) for v in test_vecs]
    nb_val_metrics = evaluate_predictions(val_y, nb_val_probs)
    nb_test_metrics = evaluate_predictions(test_y, nb_test_probs)

    inv_vocab = [None] * len(vocab)
    for tok, idx in vocab.items():
        inv_vocab[idx] = tok

    if primary_algo == "logistic_regression":
        artifact = {
            "modelName": name,
            "modelVersion": model_version,
            "algorithm": "TF-IDF + L2 Logistic Regression",
            "vocab": inv_vocab,
            "idf": [round(idf[tok], 6) for tok in inv_vocab],
            "weights": [round(w, 6) for w in lr_weights],
            "bias": round(lr_bias, 6),
        }
        primary_metrics = lr_test_metrics
        comparison_metrics = {"logistic_regression": lr_test_metrics, "multinomial_nb": nb_test_metrics}
    else:
        artifact = {
            "modelName": name,
            "modelVersion": model_version,
            "algorithm": "TF-IDF + Multinomial Naive Bayes",
            "vocab": inv_vocab,
            "idf": [round(idf[tok], 6) for tok in inv_vocab],
            "logPriorPos": round(lp_pos, 6),
            "logPriorNeg": round(lp_neg, 6),
            "logLikPos": [round(x, 6) for x in ll_pos],
            "logLikNeg": [round(x, 6) for x in ll_neg],
        }
        primary_metrics = nb_test_metrics
        comparison_metrics = {"multinomial_nb": nb_test_metrics, "logistic_regression": lr_test_metrics}

    return artifact, {
        "dataset_records_deduplicated": len(records),
        "splits": {"train": len(train), "val": len(val), "test": len(test)},
        "class_balance": {"positive": sum(r["y"] for r in records), "negative": sum(1 - r["y"] for r in records)},
        "vocab_size": len(vocab),
        "primary_algorithm": artifact["algorithm"],
        "validation_metrics": lr_val_metrics if primary_algo == "logistic_regression" else nb_val_metrics,
        "test_metrics": primary_metrics,
        "algorithm_comparison_test": comparison_metrics,
    }


def run_url_pipeline():
    seen = set()
    records = []
    with open(os.path.join(DATASET_DIR, "url_dataset.csv"), newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            u = row["url"].strip()
            if u.lower() in seen or not u:
                continue
            seen.add(u.lower())
            y = 1 if row["label"].strip().lower() == "phishing" else 0
            records.append({"url": u, "feats": extract_url_features(u), "y": y})

    train, val, test = stratified_split(records)
    X_train = [r["feats"] for r in train]
    y_train = [r["y"] for r in train]
    X_val = [r["feats"] for r in val]
    y_val = [r["y"] for r in val]
    X_test = [r["feats"] for r in test]
    y_test = [r["y"] for r in test]

    trees = train_random_forest(X_train, y_train, n_trees=25, max_depth=6)
    val_probs = [predict_rf_proba(trees, x) for x in X_val]
    test_probs = [predict_rf_proba(trees, x) for x in X_test]

    # Compare with Single Decision Tree baseline
    single_tree = build_decision_tree(X_train, y_train, 0, 6, 3, len(URL_FEATURE_NAMES), random.Random(SEED))
    dt_test_probs = [predict_tree(single_tree, x) for x in X_test]

    artifact = {
        "modelName": "url_phishing_rf",
        "modelVersion": "url-rf-v1.0",
        "algorithm": "Structural URL Features + Random Forest (25 trees)",
        "featureNames": URL_FEATURE_NAMES,
        "suspiciousTlds": sorted(SUSPICIOUS_TLDS),
        "suspiciousTokens": SUSPICIOUS_URL_TOKENS,
        "trees": trees,
    }
    return artifact, {
        "dataset_records_deduplicated": len(records),
        "splits": {"train": len(train), "val": len(val), "test": len(test)},
        "class_balance": {"positive": sum(r["y"] for r in records), "negative": sum(1 - r["y"] for r in records)},
        "feature_count": len(URL_FEATURE_NAMES),
        "primary_algorithm": artifact["algorithm"],
        "validation_metrics": evaluate_predictions(y_val, val_probs),
        "test_metrics": evaluate_predictions(y_test, test_probs),
        "algorithm_comparison_test": {
            "random_forest_25": evaluate_predictions(y_test, test_probs),
            "single_decision_tree": evaluate_predictions(y_test, dt_test_probs),
        },
    }


def main():
    sms_art, sms_eval = run_text_pipeline(
        "sms_scam_logreg", "sms-lr-v1.0",
        os.path.join(DATASET_DIR, "sms_dataset.csv"),
        lambda r: r["text"], "scam", "logistic_regression"
    )
    save_json(sms_art, "sms_model.json")

    url_art, url_eval = run_url_pipeline()
    save_json(url_art, "url_model.json")

    email_art, email_eval = run_text_pipeline(
        "email_scam_nb", "email-nb-v1.0",
        os.path.join(DATASET_DIR, "email_dataset.csv"),
        lambda r: f"{r['subject']} {r['body']}", "phishing", "multinomial_nb"
    )
    save_json(email_art, "email_model.json")

    transcript_art, transcript_eval = run_text_pipeline(
        "call_transcript_logreg", "transcript-lr-v1.0",
        os.path.join(DATASET_DIR, "call_transcript_dataset.csv"),
        lambda r: r["transcript"], "scam", "logistic_regression"
    )
    save_json(transcript_art, "transcript_model.json")

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "models": {
            "sms": sms_eval,
            "url": url_eval,
            "email": email_eval,
            "call_transcript": transcript_eval,
        }
    }
    with open(os.path.join(EVAL_DIR, "evaluation_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    lines = [
        "# ShieldGuard Machine Learning Evaluation Report",
        "",
        f"Generated: `{report['generated_at_utc']}` (seed={SEED}, stratified 70/15/15 split, zero train/test leakage).",
        "",
        "| Module | Algorithm | Test Samples | Accuracy | Precision | Recall | F1-Score | FPR | FNR |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for key, ev in report["models"].items():
        m = ev["test_metrics"]
        lines.append(
            f"| {key.upper()} | {ev['primary_algorithm']} | {m['samples']} | {m['accuracy']:.4f} | "
            f"{m['precision']:.4f} | {m['recall']:.4f} | {m['f1_score']:.4f} | {m['false_positive_rate']:.4f} | {m['false_negative_rate']:.4f} |"
        )
    lines.extend([
        "",
        "## Limitations & Calibration Notes",
        "- Curated project benchmark datasets are smaller than production ISP/threat-intelligence corpora; unseen slang, non-English text, and newly registered benign domains with many hyphens may require threshold review.",
        "- Model probabilities are combined with deterministic security indicators inside the Protection Engine before taking any blocking action.",
    ])
    with open(DOC_REPORT_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
