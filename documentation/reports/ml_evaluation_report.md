# ShieldGuard Machine Learning Evaluation Report

Generated: `2026-12-18T15:40:53.045519+00:00` (seed=42, stratified 70/15/15 split, zero train/test leakage).

| Module | Algorithm | Test Samples | Accuracy | Precision | Recall | F1-Score | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| SMS | TF-IDF + L2 Logistic Regression | 18 | 0.8333 | 0.7500 | 1.0000 | 0.8571 | 0.3333 | 0.0000 |
| URL | Structural URL Features + Random Forest (25 trees) | 18 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| EMAIL | TF-IDF + Multinomial Naive Bayes | 12 | 0.7500 | 0.7143 | 0.8333 | 0.7692 | 0.3333 | 0.1667 |
| CALL_TRANSCRIPT | TF-IDF + L2 Logistic Regression | 10 | 0.9000 | 1.0000 | 0.8000 | 0.8889 | 0.0000 | 0.2000 |

## Limitations & Calibration Notes
- Curated project benchmark datasets are smaller than production ISP/threat-intelligence corpora; unseen slang, non-English text, and newly registered benign domains with many hyphens may require threshold review.
- Model probabilities are combined with deterministic security indicators inside the Protection Engine before taking any blocking action.
