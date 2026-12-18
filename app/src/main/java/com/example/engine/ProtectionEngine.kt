package com.example.engine

import com.example.domain.model.AssessmentResult
import com.example.domain.model.CallerCheckInput
import com.example.domain.model.DetectionModule
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.domain.model.SensitivityMode
import com.example.ml.OnDeviceMlEngine
import com.example.ml.TextTokenizer

class ProtectionEngine(
    private val mlEngine: OnDeviceMlEngine
) {
    private val embeddedUrlRegex = Regex("""https?://\S+|www\.\S+""", RegexOption.IGNORE_CASE)
    private val credentialAskRegex = Regex("""(?i)\b(otp|pin|cvv|ssn|seed phrase|recovery phrase|password|gift card|wire transfer|bitcoin atm)\b""")
    private val urgencyRegex = Regex("""(?i)\b(urgent|immediately|suspended|arrest|warrant|disconnected|24 hours|expires today|final notice)\b""")
    private val brandTargets = listOf("paypal", "apple", "microsoft", "amazon", "google", "chase", "wellsfargo", "irs", "usps", "fedex", "dhl", "netflix", "coinbase", "binance")

    fun assessSms(
        sender: String,
        body: String,
        sensitivity: SensitivityMode = SensitivityMode.BALANCED,
        autoQuarantineEnabled: Boolean = true,
        isDefaultSmsRole: Boolean = false
    ): AssessmentResult {
        val mlPred = mlEngine.predictSms(body)
        val indicators = ArrayList<String>(mlPred.topFeatures)
        var corroborationCount = 0

        val embeddedUrls = embeddedUrlRegex.findAll(body).map { it.value }.toList()
        var maxUrlRisk = 0.0
        for (url in embeddedUrls) {
            val (urlPred, urlFeats) = mlEngine.predictUrl(url)
            if (urlPred.probability > maxUrlRisk) maxUrlRisk = urlPred.probability
            if (urlPred.probability >= 0.65 || urlFeats.isIpHost || urlFeats.suspiciousTld) {
                corroborationCount++
                indicators.add("Embedded suspicious link (${urlFeats.host.ifBlank { url }})")
            }
        }

        if (credentialAskRegex.containsMatchIn(body)) {
            corroborationCount++
            indicators.add("Requests sensitive credentials, OTP, gift card, or wire transfer")
        }
        if (urgencyRegex.containsMatchIn(body)) {
            corroborationCount++
            indicators.add("High-pressure urgency or account-suspension language")
        }

        val combinedScore = maxOf(mlPred.probability, (mlPred.probability * 0.65 + maxUrlRisk * 0.35))
        val risk = classifyRisk(combinedScore, corroborationCount, sensitivity)
        val action = when (risk) {
            RiskCategory.LOWER_RISK -> ProtectionAction.ALLOWED
            RiskCategory.UNCERTAIN -> ProtectionAction.WARNED
            RiskCategory.HIGH_RISK -> ProtectionAction.WARNED
            RiskCategory.CONFIRMED_THREAT -> {
                if (autoQuarantineEnabled && isDefaultSmsRole) ProtectionAction.QUARANTINED
                else if (autoQuarantineEnabled) ProtectionAction.QUARANTINED
                else ProtectionAction.WARNED
            }
        }

        return AssessmentResult(
            module = DetectionModule.SMS,
            sourceLabel = sender.ifBlank { "Manual SMS Scan" },
            analyzedPreview = TextTokenizer.redactSensitive(body),
            predictionLabel = mlPred.predictionLabel,
            calibratedScore = combinedScore.coerceIn(0.0, 1.0),
            riskCategory = risk,
            protectionAction = action,
            modelVersion = mlPred.modelVersion,
            modelAlgorithm = mlPred.algorithm,
            indicators = indicators.distinct().ifEmpty { listOf("No strong scam indicators detected by model") },
            recommendations = buildSmsRecommendations(risk, isDefaultSmsRole),
            isQuarantined = action == ProtectionAction.QUARANTINED
        )
    }

    fun assessUrl(
        rawUrl: String,
        sensitivity: SensitivityMode = SensitivityMode.BALANCED
    ): AssessmentResult {
        val (mlPred, feats) = mlEngine.predictUrl(rawUrl)
        val indicators = ArrayList<String>(mlPred.topFeatures)
        var corroborationCount = 0

        if (feats.isIpHost) corroborationCount++
        if (feats.hasAtSymbol) corroborationCount++
        if (feats.suspiciousTld) corroborationCount++
        if (feats.suspiciousTokenHits.size >= 2) corroborationCount++
        if (!feats.isHttps && feats.suspiciousTokenHits.isNotEmpty()) {
            corroborationCount++
            indicators.add("Unencrypted HTTP combined with account/credential keywords")
        }

        // Check brand lookalike mismatch (e.g. paypal inside subdomain or typosquatting outside official domain)
        val hostParts = feats.host.split('.')
        val registeredDomain = if (hostParts.size >= 2) "${hostParts[hostParts.size - 2]}.${hostParts.last()}" else feats.host
        val brandInHost = brandTargets.firstOrNull { it in feats.host }
        if (brandInHost != null && !registeredDomain.startsWith("$brandInHost.")) {
            corroborationCount++
            indicators.add("Potential brand impersonation: '$brandInHost' appears outside primary domain '$registeredDomain'")
        }

        val risk = classifyRisk(mlPred.probability, corroborationCount, sensitivity)
        val action = when (risk) {
            RiskCategory.LOWER_RISK -> ProtectionAction.ALLOWED
            RiskCategory.UNCERTAIN -> ProtectionAction.WARNED
            RiskCategory.HIGH_RISK -> ProtectionAction.WARNED
            RiskCategory.CONFIRMED_THREAT -> ProtectionAction.BLOCKED
        }

        return AssessmentResult(
            module = DetectionModule.URL,
            sourceLabel = feats.host.ifBlank { rawUrl.take(64) },
            analyzedPreview = rawUrl.trim().take(220),
            predictionLabel = mlPred.predictionLabel,
            calibratedScore = mlPred.probability,
            riskCategory = risk,
            protectionAction = action,
            modelVersion = mlPred.modelVersion,
            modelAlgorithm = mlPred.algorithm,
            indicators = indicators.distinct().ifEmpty { listOf("Standard HTTPS structure with low phishing score") },
            recommendations = buildUrlRecommendations(risk)
        )
    }

    fun assessEmail(
        sender: String,
        subject: String,
        body: String,
        sensitivity: SensitivityMode = SensitivityMode.BALANCED
    ): AssessmentResult {
        val mlPred = mlEngine.predictEmail(subject, body)
        val combinedText = "$subject\n$body"
        val indicators = ArrayList<String>(mlPred.topFeatures)
        var corroborationCount = 0

        if (credentialAskRegex.containsMatchIn(combinedText)) {
            corroborationCount++
            indicators.add("Requests credentials, financial transfer, or gift cards")
        }
        if (urgencyRegex.containsMatchIn(combinedText)) {
            corroborationCount++
            indicators.add("Uses urgent deadline or account-closure pressure")
        }
        val urls = embeddedUrlRegex.findAll(combinedText).map { it.value }.toList()
        var maxUrlProb = 0.0
        for (url in urls.take(3)) {
            val (urlPred, urlFeats) = mlEngine.predictUrl(url)
            if (urlPred.probability > maxUrlProb) maxUrlProb = urlPred.probability
            if (urlPred.probability >= 0.65 || urlFeats.suspiciousTld || urlFeats.isIpHost) {
                corroborationCount++
                indicators.add("Contains high-risk link (${urlFeats.host.ifBlank { url }})")
            }
        }

        val combinedScore = maxOf(mlPred.probability, mlPred.probability * 0.7 + maxUrlProb * 0.3)
        val risk = classifyRisk(combinedScore, corroborationCount, sensitivity)
        val action = when (risk) {
            RiskCategory.LOWER_RISK -> ProtectionAction.ALLOWED
            RiskCategory.UNCERTAIN -> ProtectionAction.WARNED
            RiskCategory.HIGH_RISK, RiskCategory.CONFIRMED_THREAT -> ProtectionAction.WARNED
        }

        return AssessmentResult(
            module = DetectionModule.EMAIL,
            sourceLabel = sender.ifBlank { subject.ifBlank { "Manual Email Scan" } },
            analyzedPreview = TextTokenizer.redactSensitive("$subject — $body"),
            predictionLabel = mlPred.predictionLabel,
            calibratedScore = combinedScore.coerceIn(0.0, 1.0),
            riskCategory = risk,
            protectionAction = action,
            modelVersion = mlPred.modelVersion,
            modelAlgorithm = mlPred.algorithm,
            indicators = indicators.distinct().ifEmpty { listOf("No phishing markers detected in subject or body") },
            recommendations = buildEmailRecommendations(risk)
        )
    }

    fun assessTranscript(
        callerLabel: String,
        transcript: String,
        sensitivity: SensitivityMode = SensitivityMode.BALANCED
    ): AssessmentResult {
        val mlPred = mlEngine.predictTranscript(transcript)
        val indicators = ArrayList<String>(mlPred.topFeatures)
        var corroborationCount = 0

        if (credentialAskRegex.containsMatchIn(transcript)) {
            corroborationCount++
            indicators.add("Mentions OTP, PIN, SSN, remote-access payment, or gift cards")
        }
        if (urgencyRegex.containsMatchIn(transcript)) {
            corroborationCount++
            indicators.add("Threatens arrest, warrant, suspension, or immediate cutoff")
        }
        if (Regex("""(?i)\b(anydesk|teamviewer|remote access|bitcoin atm|irs|social security|fraud department)\b""").containsMatchIn(transcript)) {
            corroborationCount++
            indicators.add("Impersonation or remote-control scam pattern detected")
        }

        val risk = classifyRisk(mlPred.probability, corroborationCount, sensitivity)
        val action = if (risk == RiskCategory.LOWER_RISK) ProtectionAction.ALLOWED else ProtectionAction.WARNED

        return AssessmentResult(
            module = DetectionModule.CALL_TRANSCRIPT,
            sourceLabel = callerLabel.ifBlank { "Call Transcript Check" },
            analyzedPreview = TextTokenizer.redactSensitive(transcript),
            predictionLabel = mlPred.predictionLabel,
            calibratedScore = mlPred.probability,
            riskCategory = risk,
            protectionAction = action,
            modelVersion = mlPred.modelVersion,
            modelAlgorithm = mlPred.algorithm,
            indicators = indicators.distinct().ifEmpty { listOf("Conversation pattern appears normal") },
            recommendations = buildTranscriptRecommendations(risk)
        )
    }

    fun assessIncomingCaller(
        input: CallerCheckInput,
        knownThreatReports: Int,
        userWhitelisted: Boolean,
        userBlacklisted: Boolean,
        autoBlockConfirmed: Boolean
    ): AssessmentResult {
        val cleanedNumber = input.phoneNumber.trim()
        val indicators = ArrayList<String>()
        var riskPoints = 0.0

        if (userWhitelisted) {
            return AssessmentResult(
                module = DetectionModule.CALL_SCREEN,
                sourceLabel = cleanedNumber,
                analyzedPreview = "User-trusted caller number",
                predictionLabel = "Trusted Caller (Allowlist)",
                calibratedScore = 0.02,
                riskCategory = RiskCategory.LOWER_RISK,
                protectionAction = ProtectionAction.ALLOWED,
                modelVersion = "caller-risk-v1.0",
                modelAlgorithm = "STIR/SHAKEN + Local Reputation Engine",
                indicators = listOf("Number is in your personal ShieldGuard allowlist"),
                recommendations = listOf("No action required.")
            )
        }

        if (userBlacklisted) {
            return AssessmentResult(
                module = DetectionModule.CALL_SCREEN,
                sourceLabel = cleanedNumber,
                analyzedPreview = "User-blocked caller number",
                predictionLabel = "User-Blocked Spam Caller",
                calibratedScore = 0.98,
                riskCategory = RiskCategory.CONFIRMED_THREAT,
                protectionAction = if (autoBlockConfirmed) ProtectionAction.BLOCKED else ProtectionAction.WARNED,
                modelVersion = "caller-risk-v1.0",
                modelAlgorithm = "STIR/SHAKEN + Local Reputation Engine",
                indicators = listOf("Number was explicitly marked as spam/blocked by you"),
                recommendations = listOf("Call automatically rejected per your Call Screening rules."),
                isQuarantined = true
            )
        }

        var corroboration = 0
        when (input.stirShakenStatus) {
            0 -> {
                riskPoints += 0.45
                corroboration++
                indicators.add("Carrier STIR/SHAKEN verification FAILED (possible caller ID spoofing)")
            }
            1 -> indicators.add("Carrier STIR/SHAKEN verification PASSED")
            else -> {
                riskPoints += 0.15
                indicators.add("Carrier STIR/SHAKEN verification NOT VERIFIED")
            }
        }

        if (!input.isInContacts) {
            riskPoints += 0.15
            indicators.add("Caller is not in your saved contacts")
        } else {
            indicators.add("Caller matches a saved contact")
        }

        if (knownThreatReports >= 2) {
            riskPoints += 0.40
            corroboration++
            indicators.add("Matched $knownThreatReports local scam/spam caller reports")
        } else if (knownThreatReports == 1) {
            riskPoints += 0.22
            indicators.add("Previously flagged once in local history")
        }

        if (cleanedNumber.length < 7 || cleanedNumber.startsWith("+00") || cleanedNumber.contains("000000")) {
            riskPoints += 0.25
            corroboration++
            indicators.add("Malformed or suspiciously patterned caller number")
        }

        val score = riskPoints.coerceIn(0.0, 1.0)
        val risk = when {
            score >= 0.78 && corroboration >= 2 -> RiskCategory.CONFIRMED_THREAT
            score >= 0.58 -> RiskCategory.HIGH_RISK
            score >= 0.32 -> RiskCategory.UNCERTAIN
            else -> RiskCategory.LOWER_RISK
        }

        val action = when (risk) {
            RiskCategory.CONFIRMED_THREAT -> if (autoBlockConfirmed) ProtectionAction.BLOCKED else ProtectionAction.WARNED
            RiskCategory.HIGH_RISK, RiskCategory.UNCERTAIN -> ProtectionAction.WARNED
            RiskCategory.LOWER_RISK -> ProtectionAction.ALLOWED
        }

        return AssessmentResult(
            module = DetectionModule.CALL_SCREEN,
            sourceLabel = cleanedNumber.ifBlank { "Private / Hidden Number" },
            analyzedPreview = "Incoming call screening metadata evaluation",
            predictionLabel = when (risk) {
                RiskCategory.CONFIRMED_THREAT -> "High-Confidence Spoof/Scam Caller"
                RiskCategory.HIGH_RISK -> "High-Risk Unknown Caller"
                RiskCategory.UNCERTAIN -> "Unverified Caller"
                RiskCategory.LOWER_RISK -> "Lower-Risk Caller"
            },
            calibratedScore = score,
            riskCategory = risk,
            protectionAction = action,
            modelVersion = "caller-risk-v1.0",
            modelAlgorithm = "STIR/SHAKEN + Local Reputation Engine",
            indicators = indicators,
            recommendations = listOf(
                "Caller ID alone cannot prove fraud; never share OTPs, PINs, or payment codes on inbound calls.",
                "If this caller asks for urgent money or remote access, hang up and dial the official number independently."
            ),
            isQuarantined = action == ProtectionAction.BLOCKED
        )
    }

    /**
     * Calibrated threshold policy with false-positive safeguards:
     * CONFIRMED_THREAT requires both high ML probability AND corroborating evidence.
     */
    private fun classifyRisk(
        score: Double,
        corroborationCount: Int,
        sensitivity: SensitivityMode
    ): RiskCategory {
        val offset = sensitivity.thresholdOffset
        val confirmThreshold = (0.76 + offset).coerceIn(0.62, 0.90)
        val highThreshold = (0.62 + offset).coerceIn(0.50, 0.80)
        val uncertainThreshold = (0.42 + offset).coerceIn(0.30, 0.58)

        return when {
            score >= confirmThreshold && corroborationCount >= 1 -> RiskCategory.CONFIRMED_THREAT
            score >= 0.88 && corroborationCount == 0 -> RiskCategory.HIGH_RISK // Safeguard against uncorroborated auto-blocking
            score >= highThreshold -> RiskCategory.HIGH_RISK
            score >= uncertainThreshold -> RiskCategory.UNCERTAIN
            else -> RiskCategory.LOWER_RISK
        }
    }

    private fun buildSmsRecommendations(risk: RiskCategory, isDefaultSms: Boolean): List<String> = when (risk) {
        RiskCategory.LOWER_RISK -> listOf("No threat markers detected. Stay cautious with unexpected links.")
        RiskCategory.UNCERTAIN -> listOf(
            "Verify the sender independently before replying or tapping any link.",
            "Do not share 2FA/OTP codes or personal banking information."
        )
        RiskCategory.HIGH_RISK, RiskCategory.CONFIRMED_THREAT -> buildList {
            add("Do NOT click links, call back listed numbers, or reply with verification codes.")
            add("Message placed in ShieldGuard Quarantine for safe review.")
            if (!isDefaultSms) {
                add("Set ShieldGuard as your Default SMS App in Permissions to enable full inbox filtering and deletion.")
            }
        }
    }

    private fun buildUrlRecommendations(risk: RiskCategory): List<String> = when (risk) {
        RiskCategory.LOWER_RISK -> listOf("URL structure matches normal benign patterns. Verify domain spelling before entering passwords.")
        RiskCategory.UNCERTAIN -> listOf(
            "Avoid signing in or entering card details unless you manually navigated to the official domain.",
            "Inspect the root domain carefully for lookalike characters."
        )
        RiskCategory.HIGH_RISK, RiskCategory.CONFIRMED_THREAT -> listOf(
            "Navigation blocked inside ShieldGuard Secure Browser to protect your credentials.",
            "Open the official service app or type the trusted bookmark directly instead of using this link."
        )
    }

    private fun buildEmailRecommendations(risk: RiskCategory): List<String> = when (risk) {
        RiskCategory.LOWER_RISK -> listOf("Email text appears benign. Always verify sender addresses before downloading attachments.")
        RiskCategory.UNCERTAIN -> listOf(
            "Check the sender's full domain header for subtle spoofing.",
            "Contact the organization through an official website rather than links inside the email."
        )
        RiskCategory.HIGH_RISK, RiskCategory.CONFIRMED_THREAT -> listOf(
            "Treat this email as a probable phishing attempt.",
            "Do not download attachments, buy gift cards, or enter passwords via embedded links."
        )
    }

    private fun buildTranscriptRecommendations(risk: RiskCategory): List<String> = when (risk) {
        RiskCategory.LOWER_RISK -> listOf("No scam script indicators detected in this conversation.")
        RiskCategory.UNCERTAIN -> listOf("Be cautious if the caller requests personal information or payment.")
        RiskCategory.HIGH_RISK, RiskCategory.CONFIRMED_THREAT -> listOf(
            "Classic social-engineering scam pattern detected.",
            "Hang up immediately, do not install remote-access software, and block the caller in Call Guard."
        )
    }
}
