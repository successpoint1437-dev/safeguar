# ShieldGuard Module 5 — Image Threat & Steganography ML Evaluation

Generated: `2026-12-19T10:02:29.859762+00:00` (seed=2026, stratified 70/15/15 split).

## Dataset Source & Safety Note
- **Source**: Reproducible ShieldGuard malware-free binary corpus (PNG/JPEG/GIF synthetic baselines + controlled LSB, payload-append, metadata, corruption, spoofed-extension, and harmless EICAR perturbations)
- **Total samples**: 840 (420 benign baseline images including noisy ISO hard-negatives, 420 controlled non-executable threat-indicator samples across 7 categories).
- **Safety**: Zero live malware was used. Only harmless markers (e.g., standard EICAR test string, benign ZIP/PDF/ELF/PE headers, synthetic LSB flips) were embedded.

## Held-Out Test Split Metrics

| Metric | Value |
|---|---:|
| Samples | 126 |
| Accuracy | 0.9206 |
| Precision | 1.0000 |
| Recall | 0.8413 |
| F1-Score | 0.9138 |
| False Positive Rate | 0.0000 |
| False Negative Rate | 0.1587 |

### Confusion Matrix
- **TP**: 53 | **FP**: 0
- **FN**: 10 | **TN**: 63

## Feature Weights (Explainability)

| Feature | Weight |
|---|---:|
| `mime_ext_mismatch` | 1.1342 |
| `double_or_suspicious_ext` | 0.4471 |
| `structure_invalid` | 2.2860 |
| `trailing_byte_ratio` | -0.0000 |
| `trailing_bytes_large` | 2.6819 |
| `global_entropy_norm` | -0.4500 |
| `tail_entropy_norm` | 1.8450 |
| `lsb_chi_square_score` | -1.0696 |
| `metadata_anomaly_score` | 2.2652 |
| `embedded_payload_count_norm` | 0.9529 |
| `known_signature_hit` | 0.6806 |
| `oversized_header_or_comment` | 0.7061 |
| `(bias)` | -1.1976 |

## Limitations & Honest Caveats
- Real-world messaging photos (WhatsApp/Telegram re-encoded JPEGs, HDR PNGs, DSLR RAW derivatives) can show high entropy or metadata variation; model outputs are always paired with deterministic checks.
- Benchmark metrics reflect this reproducible synthetic-plus-perturbed corpus and must NOT be cited as real-world wild-malware detection accuracy.
- Uncertain predictions (`0.35..0.58`) without deterministic confirmation are surfaced as **INCONCLUSIVE / UNVERIFIED** rather than safe.
