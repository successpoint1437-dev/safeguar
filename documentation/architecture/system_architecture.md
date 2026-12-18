# ShieldGuard System Architecture & Android Permission Boundaries

## Protection Policy & Risk Tiering
- **LOWER RISK**: Normal operation (`ALLOWED`).
- **UNCERTAIN**: Caution banner / notification (`WARNED`).
- **HIGH RISK**: Prominent security warning & Secure Browser block (`WARNED` / `BLOCKED` in Secure Browser).
- **CONFIRMED THREAT**: Requires both high calibrated ML probability AND corroborating security evidence (e.g., failed STIR/SHAKEN, raw IP host, brand lookalike domain, or credential/urgency pattern) before automatic quarantine/blocking (`QUARANTINED` / `BLOCKED`).

## Official Android OS Boundaries
1. **SMS**: Ordinary `SMS_RECEIVED` broadcast receivers cannot abort SMS delivery or delete messages from the system inbox on Android 4.4+. Full inbox quarantine/deletion requires the user to grant `RoleManager.ROLE_SMS`.
2. **Calls**: `CallScreeningService` (`ROLE_CALL_SCREENING`) receives caller handle and STIR/SHAKEN carrier verification status for numbers outside contacts, and can allow, silence, or reject calls. It does **not** expose live call audio.
3. **Email**: Uses Google OAuth 2.0 PKCE (`gmail.readonly`) or explicit manual paste—never Accessibility services or third-party app scraping.
