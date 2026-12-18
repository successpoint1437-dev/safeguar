package com.example.media

import com.example.domain.model.ApkStaticReport
import com.example.domain.model.MediaDetectionCategory
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.QrFinding
import com.example.domain.model.SensitivityMode
import com.example.engine.ProtectionEngine
import com.example.ml.OnDeviceMlEngine

data class ThreatEvaluationOutput(
    val classification: MediaRiskClassification,
    val category: MediaDetectionCategory,
    val riskScore: Double,
    val indicators: List<String>,
    val explanation: String,
    val recommendedAction: String
)

/**
 * Shared threat intelligence & classification engine combining the existing on-device ML models
 * (SMS TF-IDF+LR, URL Random Forest, Email NB, Transcript LR) with media-specific fraud indicators.
 * Never claims 100% safety and classifies unreadable/unverified items as UNKNOWN.
 */
class ThreatIntelligenceAndClassifier(
    private val mlEngine: OnDeviceMlEngine,
    private val protectionEngine: ProtectionEngine
) {
    private val fakePaymentRegex = Regex(
        """(?i)\b(payment successful|transaction successful|paid successfully|amount credited|rs\.?\s*\d|inr\s*\d|utr|ref no|upi ref|sent to|money sent|debited)\b"""
    )
    private val fakePaymentAnomalyRegex = Regex(
        """(?i)\b(pending verification|reverse payment|screenshot shared|confirm receipt|scan to receive|receive cashback|approve pin|enter pin to receive|claim refund)\b"""
    )
    private val kycFraudRegex = Regex(
        """(?i)\b(kyc|pan card|aadhaar|account blocked|account suspended|sim blocked|update immediately|reactivate|deactivat|electricity bill|power disconnect)\b"""
    )
    private val cashbackAdRegex = Regex(
        """(?i)\b(congratulations|you won|cashback|lucky draw|scratch card|claim reward|free gift|lottery|instant loan|guaranteed return|double your money|work from home.*\d+)\b"""
    )
    private val phishingScreenRegex = Regex(
        """(?i)\b(sign in|verify account|password expired|unusual activity|confirm identity|reset password|login now|secure verification|otp)\b"""
    )
    private val bankAlertRegex = Regex(
        """(?i)\b(dear customer|valued customer|bank alert|rbi|npci|netbanking|debit card blocked|credit card suspended|fraudulent transaction)\b"""
    )

    fun evaluateTextAndQr(
        ocr: OcrExtractionResult,
        qrFindings: List<QrFinding>,
        sensitivity: SensitivityMode,
        unreadableReason: String? = null
    ): ThreatEvaluationOutput {
        val text = ocr.fullText.trim()
        val hasContent = text.isNotEmpty() || qrFindings.isNotEmpty() || ocr.urls.isNotEmpty()

        if (!hasContent) {
            return ThreatEvaluationOutput(
                classification = MediaRiskClassification.UNKNOWN,
                category = MediaDetectionCategory.UNVERIFIED,
                riskScore = 0.0,
                indicators = listOf(unreadableReason ?: "No readable text or QR code found in this media item"),
                explanation = "No analyzable text, link, or QR code could be extracted. This does not guarantee the file is safe; visually manipulated or low-contrast content may evade automated OCR.",
                recommendedAction = "Review the item manually if it came from an unknown sender."
            )
        }

        val indicators = mutableListOf<String>()
        var score = 0.0
        var bestCategory = MediaDetectionCategory.NO_THREAT_DETECTED
        var strongestCategoryScore = 0.0

        fun registerCategory(cat: MediaDetectionCategory, weight: Double, reason: String) {
            indicators.add(reason)
            if (weight > strongestCategoryScore) {
                strongestCategoryScore = weight
                bestCategory = cat
            }
        }

        // 1. Shared on-device ML models (SMS + Email)
        // Only escalate risk when a model has matching scam/phishing features and high confidence
        // so neutral photo captions with out-of-vocabulary words do not trigger ~0.50 priors.
        if (text.length >= 12) {
            val smsPred = mlEngine.predictSms(text)
            val emailPred = mlEngine.predictEmail("", text)
            if (smsPred.probability >= 0.62 && smsPred.topFeatures.isNotEmpty()) {
                score = maxOf(score, smsPred.probability)
                registerCategory(
                    MediaDetectionCategory.SCAM_PATTERN,
                    smsPred.probability * 0.65,
                    "SMS ML model flagged text (${(smsPred.probability * 100).toInt()}%)"
                )
                indicators.addAll(smsPred.topFeatures.take(2))
            }
            if (emailPred.probability >= 0.65 && emailPred.topFeatures.isNotEmpty()) {
                score = maxOf(score, emailPred.probability)
                indicators.add("Email ML model flagged phishing markers (${(emailPred.probability * 100).toInt()}%)")
            }
        }

        // 2. Shared URL Random Forest model
        var maxUrlRisk = 0.0
        for (url in ocr.urls.take(8)) {
            val assessment = protectionEngine.assessUrl(url, sensitivity)
            if (assessment.calibratedScore > maxUrlRisk) maxUrlRisk = assessment.calibratedScore
            if (assessment.calibratedScore >= 0.55) {
                registerCategory(
                    MediaDetectionCategory.MALICIOUS_URL,
                    assessment.calibratedScore + 0.05,
                    "Suspicious URL detected: ${assessment.sourceLabel} (${(assessment.calibratedScore * 100).toInt()}%)"
                )
            }
        }
        score = maxOf(score, maxUrlRisk)

        // 3. QR Code threat intelligence
        var maxQrRisk = 0.0
        for (qr in qrFindings) {
            if (qr.riskScore > maxQrRisk) maxQrRisk = qr.riskScore
            if (qr.isUpi && qr.riskScore >= 0.55) {
                registerCategory(
                    MediaDetectionCategory.SUSPICIOUS_QR_CODE,
                    qr.riskScore + 0.08,
                    "Suspicious UPI QR: ${qr.warning}"
                )
            } else if (qr.isUrl && qr.riskScore >= 0.55) {
                registerCategory(
                    MediaDetectionCategory.SUSPICIOUS_QR_CODE,
                    qr.riskScore + 0.06,
                    "Risky URL inside QR code: ${qr.rawValue.take(80)}"
                )
            } else if (qr.isUpi) {
                indicators.add("Contains UPI payment QR (${qr.upiPayeeVpa ?: "unverified VPA"})")
            } else {
                indicators.add("QR code detected (${qr.valueType})")
            }
        }
        score = maxOf(score, maxQrRisk)

        // 4. Domain-specific fraud categories
        val hasPaymentTerms = fakePaymentRegex.containsMatchIn(text)
        val hasPaymentAnomaly = fakePaymentAnomalyRegex.containsMatchIn(text)
        if (hasPaymentTerms && hasPaymentAnomaly) {
            score = maxOf(score, 0.84)
            registerCategory(
                MediaDetectionCategory.FAKE_PAYMENT_RECEIPT,
                0.86,
                "Payment receipt language paired with refund/receive-money social-engineering cues"
            )
        } else if (ocr.upiIds.isNotEmpty() && (ocr.hasSensitiveInfoAsk || hasPaymentAnomaly)) {
            score = maxOf(score, 0.82)
            registerCategory(
                MediaDetectionCategory.FRAUDULENT_UPI,
                0.85,
                "UPI ID paired with PIN/refund/receive-money prompt (${ocr.upiIds.first()})"
            )
        } else if (hasPaymentTerms) {
            indicators.add("Contains financial receipt / transaction wording — verify directly in your official bank app")
            score = maxOf(score, 0.25)
        }

        if (kycFraudRegex.containsMatchIn(text) && (ocr.urls.isNotEmpty() || ocr.phoneNumbers.isNotEmpty() || ocr.hasSensitiveInfoAsk)) {
            score = maxOf(score, 0.85)
            registerCategory(
                MediaDetectionCategory.FRAUDULENT_KYC,
                0.88,
                "KYC/utility suspension claim with action link, phone number, or credential prompt"
            )
        }

        if (cashbackAdRegex.containsMatchIn(text)) {
            val weight = if (ocr.urls.isNotEmpty() || qrFindings.isNotEmpty()) 0.78 else 0.56
            score = maxOf(score, weight)
            registerCategory(
                MediaDetectionCategory.FAKE_CASHBACK_AD,
                weight,
                "Promotional cashback / prize / instant-loan lure detected"
            )
        }

        if (ocr.hasBankImpersonation && (ocr.hasSensitiveInfoAsk || bankAlertRegex.containsMatchIn(text))) {
            val weight = if (ocr.urls.isNotEmpty() || ocr.hasSensitiveInfoAsk) 0.80 else 0.54
            score = maxOf(score, weight)
            registerCategory(
                MediaDetectionCategory.FAKE_BANK_MESSAGE,
                weight,
                "Bank/authority impersonation markers detected"
            )
        }

        if (phishingScreenRegex.containsMatchIn(text) && ocr.urls.isNotEmpty()) {
            score = maxOf(score, 0.76)
            registerCategory(
                MediaDetectionCategory.PHISHING_SCREENSHOT,
                0.79,
                "Credential verification wording combined with clickable/visible link"
            )
        }

        if (ocr.hasSensitiveInfoAsk && ocr.phoneNumbers.isNotEmpty()) {
            score = maxOf(score, 0.72)
            indicators.add("Requests OTP/PIN/sensitive details alongside a callback phone number")
        }

        val offset = sensitivity.thresholdOffset
        val dangerousThreshold = (0.76 + offset).coerceIn(0.62, 0.88)
        val suspiciousThreshold = (0.42 + offset).coerceIn(0.32, 0.58)
        val clamped = score.coerceIn(0.0, 1.0)

        val classification = when {
            clamped >= dangerousThreshold -> MediaRiskClassification.DANGEROUS
            clamped >= suspiciousThreshold -> MediaRiskClassification.SUSPICIOUS
            else -> MediaRiskClassification.SAFE
        }

        if (classification == MediaRiskClassification.SAFE && indicators.isEmpty()) {
            indicators.add("No known scam, phishing, or malicious QR indicators found locally")
        }

        val finalCategory = if (classification == MediaRiskClassification.SAFE && bestCategory == MediaDetectionCategory.NO_THREAT_DETECTED) {
            MediaDetectionCategory.NO_THREAT_DETECTED
        } else if (bestCategory == MediaDetectionCategory.NO_THREAT_DETECTED && classification != MediaRiskClassification.SAFE) {
            MediaDetectionCategory.SCAM_PATTERN
        } else {
            bestCategory
        }

        return ThreatEvaluationOutput(
            classification = classification,
            category = finalCategory,
            riskScore = clamped,
            indicators = indicators.distinct().take(10),
            explanation = buildExplanation(classification, finalCategory, clamped),
            recommendedAction = buildRecommendation(classification, qrFindings.any { it.isUpi })
        )
    }

    fun evaluateApk(report: ApkStaticReport?): ThreatEvaluationOutput {
        if (report == null) {
            return ThreatEvaluationOutput(
                classification = MediaRiskClassification.UNKNOWN,
                category = MediaDetectionCategory.UNVERIFIED,
                riskScore = 0.0,
                indicators = listOf("APK archive could not be parsed statically (corrupted or inaccessible)"),
                explanation = "Static inspection failed without executing the file. Do not install unverified APK packages.",
                recommendedAction = "Delete or verify the package directly from Google Play."
            )
        }

        val indicators = mutableListOf<String>()
        var score = 0.20 // Sideloaded APK baseline caution
        indicators.add("Static analysis only — file was never executed or installed")
        indicators.add("Package: ${report.packageName} • ${report.signatureSummary}")

        val perms = report.highRiskPermissions
        val hasSms = perms.any { it.contains("SMS") }
        val hasAccessibility = perms.any { it.contains("BIND_ACCESSIBILITY_SERVICE") }
        val hasOverlay = perms.any { it.contains("SYSTEM_ALERT_WINDOW") }
        val hasInstall = perms.any { it.contains("REQUEST_INSTALL_PACKAGES") }
        val hasNotifListener = perms.any { it.contains("BIND_NOTIFICATION_LISTENER_SERVICE") }

        if (hasAccessibility) {
            score += 0.35
            indicators.add("Requests Accessibility Service (common banking-trojan abuse vector)")
        }
        if (hasSms) {
            score += 0.30
            indicators.add("Requests SMS read/receive/send permissions (OTP interception risk)")
        }
        if (hasOverlay) {
            score += 0.20
            indicators.add("Requests System Alert Window overlay permission (phishing overlay risk)")
        }
        if (hasInstall) {
            score += 0.18
            indicators.add("Requests permission to install additional APK packages (dropper pattern)")
        }
        if (hasNotifListener) {
            score += 0.20
            indicators.add("Requests Notification Listener access (OTP/alert harvesting risk)")
        }
        if (report.suspiciousEntries.isNotEmpty()) {
            score += 0.28
            indicators.add("Contains suspicious archive entries: ${report.suspiciousEntries.take(3).joinToString(", ")}")
        }
        if (report.signatureSummary.contains("Unsigned", true) || report.signatureSummary.contains("Unverified", true)) {
            score += 0.25
            indicators.add("APK signature is missing or could not be verified")
        }
        if (report.packageName.contains("kyc", true) || report.packageName.contains("support", true) || report.packageName.contains("bank", true)) {
            score += 0.15
            indicators.add("Package name mimics banking/support/KYC service")
        }

        val clamped = score.coerceIn(0.0, 1.0)
        val classification = when {
            clamped >= 0.72 -> MediaRiskClassification.DANGEROUS
            clamped >= 0.42 -> MediaRiskClassification.SUSPICIOUS
            else -> MediaRiskClassification.UNKNOWN
        }
        val category = if (classification == MediaRiskClassification.UNKNOWN) {
            MediaDetectionCategory.UNVERIFIED
        } else {
            MediaDetectionCategory.SUSPICIOUS_APK
        }

        return ThreatEvaluationOutput(
            classification = classification,
            category = category,
            riskScore = clamped,
            indicators = indicators.distinct().take(10),
            explanation = when (classification) {
                MediaRiskClassification.DANGEROUS -> "This APK requests high-risk permission combinations or contains suspicious entries frequently used by banking trojans and OTP stealers."
                MediaRiskClassification.SUSPICIOUS -> "Sideloaded APK with elevated permissions. Static checks cannot rule out obfuscated malware."
                else -> "Static manifest looks modest, but sideloaded APKs outside Google Play cannot be guaranteed safe without full verification."
            },
            recommendedAction = when (classification) {
                MediaRiskClassification.DANGEROUS -> "Do NOT install this APK. Remove the shared file and warn the sender if compromised."
                else -> "Avoid sideloading apps from chat attachments. Install official versions from Google Play."
            }
        )
    }

    private fun buildExplanation(
        classification: MediaRiskClassification,
        category: MediaDetectionCategory,
        score: Double
    ): String {
        val pct = (score * 100).toInt()
        return when (classification) {
            MediaRiskClassification.DANGEROUS ->
                "On-device ML and threat heuristics detected strong indicators of ${category.displayName} (risk $pct%)."
            MediaRiskClassification.SUSPICIOUS ->
                "Potential ${category.displayName} signals were found (risk $pct%). Independent verification is strongly advised."
            MediaRiskClassification.SAFE ->
                "Automated OCR/QR and ML checks found low risk ($pct%). Note: no automated scanner can guarantee 100% safety."
            MediaRiskClassification.UNKNOWN ->
                "Content could not be reliably verified locally."
        }
    }

    private fun buildRecommendation(classification: MediaRiskClassification, hasUpiQr: Boolean): String = when {
        classification == MediaRiskClassification.DANGEROUS && hasUpiQr ->
            "Do NOT scan this QR to pay or enter your UPI PIN. Scanning a payment QR only sends money."
        classification == MediaRiskClassification.DANGEROUS ->
            "Do NOT open links, share OTPs/PINs, or trust this screenshot. Verify directly via the official app."
        classification == MediaRiskClassification.SUSPICIOUS ->
            "Proceed with caution. Verify the sender, domain, or payment status inside your official bank/service app."
        classification == MediaRiskClassification.SAFE ->
            "No immediate action required, though always double-check unexpected payment requests."
        else ->
            "Inspect manually if received from an untrusted contact."
    }
}
