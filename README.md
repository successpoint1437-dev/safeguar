# ShieldGuard — AI-Powered Digital Scam Detection & Protection System

[![Download shieldguar1.apk](https://img.shields.io/badge/Download-shieldguar1.apk-00B4D8?style=for-the-badge&logo=android&logoColor=white)](releases/latest/download/shieldguar1.apk)
[![Latest Release](https://img.shields.io/badge/GitHub-Releases-181717?style=for-the-badge&logo=github)](releases/latest)

## Download `shieldguar1.apk`

- **Direct Download (Latest Build):** [`shieldguar1.apk`](releases/latest/download/shieldguar1.apk)
- **SHA-256 Checksum:** [`SHA256SUMS.txt`](releases/latest/download/SHA256SUMS.txt)
- **All Releases:** [Open GitHub Releases](releases/latest)
- **Workflow Build Artifacts:** [Open GitHub Actions](actions) → select the latest **Build & Publish shieldguar1.apk** run → download `shieldguar1-apk`.

> Requires Android 7.0+ (API 24+). To allow the GitHub Action to publish Releases automatically, make sure **Settings → Actions → General → Workflow permissions → Read and write permissions** is enabled in this repository.

---

ShieldGuard is a complete Android cybersecurity application and Machine Learning system built with **Kotlin, Jetpack Compose, Material Design 3, Firebase Authentication (Continue with Google), Firebase Firestore, WorkManager**, and an **on-device deterministic ML inference engine**.

## Detection Modules
1. **SMS Scam Detection** — `TF-IDF + L2 Logistic Regression` (`sms-lr-v1.0`), Android `SMS_DELIVER` / `SMS_RECEIVED` receiver, optional `ROLE_SMS` Default SMS App support, Quarantine, and safe message deletion.
2. **URL Phishing Detection** — `16-Feature Structural Random Forest` (`url-rf-v1.0`), Share Intent (`ACTION_SEND`) intake, live structural analyzer, and an **In-App Secure Browser** that intercepts high-risk navigation and pre-scans downloads before saving.
3. **Email Scam Detection** — `TF-IDF + Multinomial Naive Bayes` (`email-nb-v1.0`), official **Gmail OAuth 2.0 PKCE (`gmail.readonly`)** integration with revocation, plus a manual email analyzer.
4. **Call Screening & Transcript Analysis** — Official Android `CallScreeningService` (`ROLE_CALL_SCREENING`) using carrier **STIR/SHAKEN** verification verdicts + cloud reputation, paired with a separate **Call Transcript ML Analyzer** (`TF-IDF + Logistic Regression`, `transcript-lr-v1.0`).
5. **Image Threat & Steganography Scanner** — 8-stage non-executing binary/header/metadata/LSB/payload/signature analyzer paired with a `12-Feature Structural/Stego L2 Logistic Regression` (`img-lr-v1.0`), manual deep scan (Photo Picker, SAF & **live Camera Scan**), Secure Browser pre-download scanning, post-download MediaStore monitoring, high-risk warning gate, quarantine, and safe deletion.
6. **Visual Gallery Security Scanner** — Scans gallery images and screenshots on-device and displays actual **dangerous and suspicious image thumbnails** visually (without showing raw image file names), with zoomed preview and user-confirmed actions.

## Cloud Storage & Authentication
- **Continue with Google** (Sign In / Sign Up) via Jetpack `CredentialManager` and Firebase Authentication.
- **Firebase Firestore** stores user protection settings, scan history metadata, caller rules, redacted SMS records, media finding metadata (never raw image bytes), and image threat reports — zero local Room/DataStore database and no FastAPI backend required.

## Quick Commands

### 1. Re-train & Evaluate ML Models
```bash
python3 machine-learning/training/train_and_export.py
python3 machine-learning/training/train_image_threat_model.py
```

### 2. Build & Test Android App
```bash
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug
```
