# ShieldGuard — AI-Powered Digital Scam Detection & Protection System

[![Download safeguard.apk](https://img.shields.io/badge/Download-safeguard.apk-00B4D8?style=for-the-badge&logo=android&logoColor=white)](releases/latest/download/safeguard.apk)
[![Latest Release](https://img.shields.io/badge/GitHub-Releases-181717?style=for-the-badge&logo=github)](releases/latest)

## Download APKs (`safeguard.apk` & `shieldguar1.apk`)

- **Direct Download (Latest Build):** [`safeguard.apk`](releases/latest/download/safeguard.apk)
- **Identical Mirror:** [`shieldguar1.apk`](releases/latest/download/shieldguar1.apk)
- **SHA-256 Checksums:** [`SHA256SUMS.txt`](releases/latest/download/SHA256SUMS.txt)
- **All Releases:** [Open GitHub Releases](releases/latest)
- **Workflow Build Artifacts:** [Open GitHub Actions](actions) → select the latest **Build & Publish safeguard.apk** run → download `safeguard-apk` or `shieldguar1-apk`.

> Requires Android 7.0+ (API 24+). To allow the GitHub Action to publish Releases automatically, make sure **Settings → Actions → General → Workflow permissions → Read and write permissions** is enabled in this repository.

---

ShieldGuard is a complete Android cybersecurity application and Machine Learning system built with **Kotlin, Jetpack Compose, Material Design 3, Room, WorkManager, Retrofit**, an **on-device deterministic ML inference engine**, and a **FastAPI + PostgreSQL/SQLAlchemy + Alembic** backend.

## Detection Modules
1. **SMS Scam Detection** — `TF-IDF + L2 Logistic Regression` (`sms-lr-v1.0`), Android `SMS_DELIVER` / `SMS_RECEIVED` receiver, optional `ROLE_SMS` Default SMS App support, Quarantine, and safe message deletion.
2. **URL Phishing Detection** — `16-Feature Structural Random Forest` (`url-rf-v1.0`), Share Intent (`ACTION_SEND`) intake, live structural analyzer, and an **In-App Secure Browser** that intercepts high-risk navigation and pre-scans downloads before saving.
3. **Email Scam Detection** — `TF-IDF + Multinomial Naive Bayes` (`email-nb-v1.0`), official **Gmail OAuth 2.0 PKCE (`gmail.readonly`)** integration with revocation, plus a manual email analyzer.
4. **Call Screening & Transcript Analysis** — Official Android `CallScreeningService` (`ROLE_CALL_SCREENING`) using carrier **STIR/SHAKEN** verification verdicts + local reputation, paired with a separate **Call Transcript ML Analyzer** (`TF-IDF + Logistic Regression`, `transcript-lr-v1.0`).
5. **Image Threat & Steganography Scanner** — 8-stage non-executing binary/header/metadata/LSB/payload/signature analyzer paired with a `12-Feature Structural/Stego L2 Logistic Regression` (`img-lr-v1.0`), manual deep scan (Photo Picker & SAF), Secure Browser pre-download scanning, post-download MediaStore monitoring, high-risk warning gate, quarantine, and safe deletion.

## Quick Commands

### 1. Re-train & Evaluate ML Models
```bash
python3 machine-learning/training/train_and_export.py
python3 machine-learning/training/train_image_threat_model.py
```

### 2. Run FastAPI Backend (Local / PostgreSQL)
```bash
cd backend
pip install -r requirements.txt
export DATABASE_URL="postgresql+psycopg2://user:password@localhost:5432/shieldguard"
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### 3. Build & Test Android App
```bash
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug
```
