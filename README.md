# ShieldGuard — AI-Powered Digital Scam Detection & Protection System

ShieldGuard is a complete Android cybersecurity application and Machine Learning system built with **Kotlin, Jetpack Compose, Material Design 3, Room, WorkManager, Retrofit**, an **on-device deterministic ML inference engine**, and a **FastAPI + PostgreSQL/SQLAlchemy + Alembic** backend.

## Detection Modules
1. **SMS Scam Detection** — `TF-IDF + L2 Logistic Regression` (`sms-lr-v1.0`), Android `SMS_DELIVER` / `SMS_RECEIVED` receiver, optional `ROLE_SMS` Default SMS App support, Quarantine, and safe message deletion.
2. **URL Phishing Detection** — `16-Feature Structural Random Forest` (`url-rf-v1.0`), Share Intent (`ACTION_SEND`) intake, live structural analyzer, and an **In-App Secure Browser** that intercepts and blocks high-risk navigation before loading.
3. **Email Scam Detection** — `TF-IDF + Multinomial Naive Bayes` (`email-nb-v1.0`), official **Gmail OAuth 2.0 PKCE (`gmail.readonly`)** integration with revocation, plus a manual email analyzer.
4. **Call Screening & Transcript Analysis** — Official Android `CallScreeningService` (`ROLE_CALL_SCREENING`) using carrier **STIR/SHAKEN** verification verdicts + local reputation, paired with a separate **Call Transcript ML Analyzer** (`TF-IDF + Logistic Regression`, `transcript-lr-v1.0`).

## Quick Commands

### 1. Re-train & Evaluate ML Models
```bash
python3 machine-learning/training/train_and_export.py
cp machine-learning/evaluation/evaluation_report.json app/src/main/assets/models/evaluation_report.json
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
