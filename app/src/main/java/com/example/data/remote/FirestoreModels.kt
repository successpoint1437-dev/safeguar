package com.example.data.remote

import androidx.annotation.Keep
import com.example.domain.model.AssessmentResult
import com.example.domain.model.CallerRiskRecord
import com.example.domain.model.DetectionModule
import com.example.domain.model.MediaAssessmentResult
import com.example.domain.model.MediaDetectionCategory
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.MediaSourceType
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.domain.model.SensitivityMode
import com.example.domain.model.SmsMessageRecord
import com.example.domain.model.UserProtectionSettings
import com.example.imagethreat.ImageCheckFinding
import com.example.imagethreat.ImageCheckSeverity
import com.example.imagethreat.ImageRiskLevel
import com.example.imagethreat.ImageScanSourceMode
import com.example.imagethreat.ImageThreatMetrics
import com.example.imagethreat.ImageThreatReport
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp
import org.json.JSONArray

@Keep
@IgnoreExtraProperties
data class CloudUserProfile(
    @DocumentId val id: String = "",
    val userId: String = "",
    val displayName: String = "",
    val email: String? = null,
    val sensitivityMode: String = SensitivityMode.BALANCED.name,
    val autoQuarantineEnabled: Boolean = true,
    val autoBlockConfirmedCalls: Boolean = false,
    val redactSensitiveHistory: Boolean = true,
    val onboardingCompleted: Boolean = false,
    val darkThemeEnabled: Boolean = true,
    val smsGuardEnabled: Boolean = true,
    val urlGuardEnabled: Boolean = true,
    val emailGuardEnabled: Boolean = true,
    val callGuardEnabled: Boolean = true,
    val autoMediaScanEnabled: Boolean = false,
    val autoImageThreatScanEnabled: Boolean = false,
    val externalAiMediaConsent: Boolean = false,
    val lastGalleryScanMillis: Long = 0L,
    val gmailAccountEmail: String = "",
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    fun mergeInto(current: UserProtectionSettings): UserProtectionSettings {
        val mode = enumValues<SensitivityMode>().firstOrNull { it.name == sensitivityMode }
            ?: SensitivityMode.BALANCED
        return current.copy(
            onboardingCompleted = onboardingCompleted,
            darkThemeEnabled = darkThemeEnabled,
            smsGuardEnabled = smsGuardEnabled,
            urlGuardEnabled = urlGuardEnabled,
            emailGuardEnabled = emailGuardEnabled,
            callGuardEnabled = callGuardEnabled,
            autoQuarantineEnabled = autoQuarantineEnabled,
            autoBlockConfirmedCalls = autoBlockConfirmedCalls,
            redactSensitiveHistory = redactSensitiveHistory,
            sensitivityMode = mode,
            autoMediaScanEnabled = autoMediaScanEnabled,
            autoImageThreatScanEnabled = autoImageThreatScanEnabled,
            externalAiMediaConsent = externalAiMediaConsent,
            lastGalleryScanMillis = lastGalleryScanMillis,
            gmailAccountEmail = gmailAccountEmail
        )
    }
}

@Keep
@IgnoreExtraProperties
data class CloudScanRecord(
    @DocumentId val id: String = "",
    val userId: String = "",
    val localScanId: Long = 0L,
    val module: String = DetectionModule.SMS.name,
    val sourceLabel: String = "",
    val analyzedPreview: String = "",
    val predictionLabel: String = "",
    val calibratedScore: Double = 0.0,
    val riskCategory: String = RiskCategory.UNCERTAIN.name,
    val protectionAction: String = ProtectionAction.WARNED.name,
    val modelVersion: String = "",
    val modelAlgorithm: String = "",
    val indicators: List<String> = emptyList(),
    val recommendations: List<String> = emptyList(),
    val quarantined: Boolean = false,
    val userFeedback: String? = null,
    val clientTimestampMillis: Long = 0L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    fun toDomain(): AssessmentResult {
        return AssessmentResult(
            id = localScanId,
            module = enumValues<DetectionModule>().firstOrNull { it.name == module } ?: DetectionModule.SMS,
            sourceLabel = sourceLabel,
            analyzedPreview = analyzedPreview,
            predictionLabel = predictionLabel,
            calibratedScore = calibratedScore.coerceIn(0.0, 1.0),
            riskCategory = enumValues<RiskCategory>().firstOrNull { it.name == riskCategory } ?: RiskCategory.UNCERTAIN,
            protectionAction = enumValues<ProtectionAction>().firstOrNull { it.name == protectionAction } ?: ProtectionAction.WARNED,
            modelVersion = modelVersion,
            modelAlgorithm = modelAlgorithm,
            indicators = indicators,
            recommendations = recommendations,
            timestampMillis = if (clientTimestampMillis > 0L) clientTimestampMillis else (createdAt?.toDate()?.time ?: 0L),
            isQuarantined = quarantined,
            userFeedback = userFeedback
        )
    }
}

@Keep
@IgnoreExtraProperties
data class CloudCallerRule(
    @DocumentId val id: String = "",
    val userId: String = "",
    val phoneNumber: String = "",
    val riskCategory: String = RiskCategory.LOWER_RISK.name,
    val lastScore: Double = 0.0,
    val lastAction: String = ProtectionAction.ALLOWED.name,
    val stirShakenStatus: Int = -1,
    val reportCount: Int = 0,
    val whitelisted: Boolean = false,
    val blacklisted: Boolean = false,
    val lastReason: String = "",
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    fun toRecord(): CallerRiskRecord = CallerRiskRecord(
        phoneNumber = phoneNumber,
        riskCategory = riskCategory,
        lastScore = lastScore.coerceIn(0.0, 1.0),
        lastAction = lastAction,
        stirShakenStatus = stirShakenStatus,
        reportCount = reportCount,
        isWhitelisted = whitelisted,
        isBlacklisted = blacklisted,
        lastReason = lastReason,
        updatedAtMillis = updatedAt?.toDate()?.time ?: createdAt?.toDate()?.time ?: 0L
    )
}

@Keep
@IgnoreExtraProperties
data class CloudSmsMessage(
    @DocumentId val id: String = "",
    val userId: String = "",
    val recordId: Long = 0L,
    val sender: String = "",
    val redactedBody: String = "",
    val riskCategory: String = RiskCategory.UNCERTAIN.name,
    val calibratedScore: Double = 0.0,
    val protectionAction: String = ProtectionAction.WARNED.name,
    val indicators: List<String> = emptyList(),
    val quarantined: Boolean = false,
    val receivedAtMillis: Long = 0L,
    val scanHistoryId: Long = 0L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    fun toRecord(): SmsMessageRecord = SmsMessageRecord(
        id = recordId,
        sender = sender,
        redactedBody = redactedBody,
        riskCategory = riskCategory,
        calibratedScore = calibratedScore.coerceIn(0.0, 1.0),
        protectionAction = protectionAction,
        indicatorsJoined = indicators.joinToString("||"),
        isQuarantined = quarantined,
        receivedAtMillis = receivedAtMillis,
        scanHistoryId = scanHistoryId
    )
}

@Keep
@IgnoreExtraProperties
data class CloudMediaFinding(
    @DocumentId val id: String = "",
    val userId: String = "",
    val recordId: Long = 0L,
    val sha256Hash: String = "",
    val contentUri: String = "",
    val fileName: String = "",
    val mimeType: String = "",
    val sourceType: String = MediaSourceType.GALLERY.name,
    val isScreenshot: Boolean = false,
    val classification: String = MediaRiskClassification.UNKNOWN.name,
    val category: String = MediaDetectionCategory.UNVERIFIED.name,
    val riskScore: Double = 0.0,
    val redactedPreview: String = "",
    val detectedUrls: List<String> = emptyList(),
    val detectedPhoneNumbers: List<String> = emptyList(),
    val detectedUpiIds: List<String> = emptyList(),
    val qrSummaryLines: List<String> = emptyList(),
    val indicators: List<String> = emptyList(),
    val explanation: String = "",
    val recommendedAction: String = "",
    val reviewStatus: String = MediaReviewStatus.PENDING_REVIEW.name,
    val sizeBytes: Long = 0L,
    val scannedAtMillis: Long = 0L,
    val scanHistoryId: Long = 0L,
    val apkSummary: String? = null,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    fun toDomain(): MediaAssessmentResult = MediaAssessmentResult(
        id = recordId,
        sha256Hash = sha256Hash,
        contentUri = contentUri,
        fileName = fileName,
        mimeType = mimeType,
        sourceType = enumValues<MediaSourceType>().firstOrNull { it.name == sourceType } ?: MediaSourceType.GALLERY,
        isScreenshot = isScreenshot,
        classification = enumValues<MediaRiskClassification>().firstOrNull { it.name == classification }
            ?: MediaRiskClassification.UNKNOWN,
        category = enumValues<MediaDetectionCategory>().firstOrNull { it.name == category }
            ?: MediaDetectionCategory.UNVERIFIED,
        riskScore = riskScore.coerceIn(0.0, 1.0),
        extractedText = redactedPreview,
        redactedPreview = redactedPreview,
        detectedUrls = detectedUrls,
        detectedPhoneNumbers = detectedPhoneNumbers,
        detectedUpiIds = detectedUpiIds,
        qrFindings = emptyList(),
        qrSummaryLines = qrSummaryLines,
        indicators = indicators,
        explanation = explanation,
        recommendedAction = recommendedAction,
        reviewStatus = enumValues<MediaReviewStatus>().firstOrNull { it.name == reviewStatus }
            ?: MediaReviewStatus.PENDING_REVIEW,
        sizeBytes = sizeBytes,
        scannedAtMillis = scannedAtMillis,
        apkSummary = apkSummary
    )
}

@Keep
@IgnoreExtraProperties
data class CloudImageThreatReport(
    @DocumentId val id: String = "",
    val userId: String = "",
    val recordId: Long = 0L,
    val sha256Hash: String = "",
    val contentUri: String = "",
    val fileName: String = "",
    val declaredMime: String = "",
    val detectedMagicMime: String = "",
    val sizeBytes: Long = 0L,
    val sourceMode: String = ImageScanSourceMode.MANUAL_DEEP_SCAN.name,
    val riskLevel: String = ImageRiskLevel.INCONCLUSIVE.name,
    val calibratedScore: Double = 0.0,
    val mlProbability: Double = 0.0,
    val modelVersion: String = "",
    val modelAlgorithm: String = "",
    val summary: String = "",
    val recommendations: List<String> = emptyList(),
    val findingsJson: String = "[]",
    val globalEntropyBits: Double = 0.0,
    val tailEntropyBits: Double = 0.0,
    val trailingBytes: Int = 0,
    val trailingRatio: Double = 0.0,
    val lsbChiSquareScore: Double = 0.0,
    val lsbOneRatio: Double = 0.0,
    val metadataAnomalyScore: Double = 0.0,
    val embeddedPayloadHits: Int = 0,
    val signatureMatch: Boolean = false,
    val isQuarantined: Boolean = false,
    val warningAcknowledged: Boolean = false,
    val quarantineReason: String? = null,
    val scannedAtMillis: Long = 0L,
    val scanHistoryId: Long = 0L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    fun toDomain(): ImageThreatReport {
        val parsedFindings = runCatching {
            val arr = JSONArray(findingsJson)
            List(arr.length()) { idx ->
                val o = arr.getJSONObject(idx)
                ImageCheckFinding(
                    stageIndex = o.optInt("stageIndex", idx + 1),
                    stageName = o.optString("stageName", "Check"),
                    severity = runCatching { ImageCheckSeverity.valueOf(o.optString("severity")) }
                        .getOrDefault(ImageCheckSeverity.INFO),
                    summary = o.optString("summary", ""),
                    evidenceDetail = o.optString("evidenceDetail", "")
                )
            }
        }.getOrDefault(emptyList())

        return ImageThreatReport(
            id = recordId,
            sha256Hash = sha256Hash,
            contentUri = contentUri,
            fileName = fileName,
            declaredMime = declaredMime,
            detectedMagicMime = detectedMagicMime,
            sizeBytes = sizeBytes,
            sourceMode = runCatching { ImageScanSourceMode.valueOf(sourceMode) }
                .getOrDefault(ImageScanSourceMode.MANUAL_DEEP_SCAN),
            riskLevel = runCatching { ImageRiskLevel.valueOf(riskLevel) }
                .getOrDefault(ImageRiskLevel.INCONCLUSIVE),
            calibratedScore = calibratedScore.coerceIn(0.0, 1.0),
            mlProbability = mlProbability.coerceIn(0.0, 1.0),
            modelVersion = modelVersion,
            modelAlgorithm = modelAlgorithm,
            summary = summary,
            recommendations = recommendations,
            findings = parsedFindings,
            metrics = ImageThreatMetrics(
                globalEntropyBits = globalEntropyBits,
                tailEntropyBits = tailEntropyBits,
                trailingBytes = trailingBytes,
                trailingRatio = trailingRatio,
                lsbChiSquareScore = lsbChiSquareScore,
                lsbOneRatio = lsbOneRatio,
                metadataAnomalyScore = metadataAnomalyScore,
                embeddedPayloadHits = embeddedPayloadHits,
                signatureMatch = signatureMatch
            ),
            isQuarantined = isQuarantined,
            warningAcknowledged = warningAcknowledged,
            quarantineReason = quarantineReason,
            scannedAtMillis = scannedAtMillis,
            scanHistoryId = scanHistoryId
        )
    }
}
