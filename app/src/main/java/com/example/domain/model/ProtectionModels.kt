package com.example.domain.model

enum class DetectionModule(val displayName: String) {
    SMS("SMS Guard"),
    URL("URL Phishing"),
    EMAIL("Email Guard"),
    CALL_SCREEN("Call Screening"),
    CALL_TRANSCRIPT("Transcript AI"),
    MEDIA_SECURITY("Media Security"),
    GALLERY_SECURITY("Gallery Security"),
    IMAGE_THREAT("Image Threat Scanner")
}

enum class RiskCategory(val label: String, val severityRank: Int) {
    LOWER_RISK("LOWER RISK", 0),
    UNCERTAIN("UNCERTAIN", 1),
    HIGH_RISK("HIGH RISK", 2),
    CONFIRMED_THREAT("CONFIRMED THREAT", 3)
}

enum class ProtectionAction(val label: String) {
    ALLOWED("Allowed"),
    WARNED("Caution Warning"),
    QUARANTINED("Quarantined"),
    BLOCKED("Blocked")
}

enum class SensitivityMode(val label: String, val thresholdOffset: Double) {
    BALANCED("Balanced (Recommended)", 0.0),
    STRICT("Strict Protection", -0.08)
}

data class MlPrediction(
    val probability: Double,
    val predictionLabel: String,
    val modelName: String,
    val modelVersion: String,
    val algorithm: String,
    val topFeatures: List<String>
)

data class AssessmentResult(
    val id: Long = 0L,
    val module: DetectionModule,
    val sourceLabel: String,
    val analyzedPreview: String,
    val predictionLabel: String,
    val calibratedScore: Double,
    val riskCategory: RiskCategory,
    val protectionAction: ProtectionAction,
    val modelVersion: String,
    val modelAlgorithm: String,
    val indicators: List<String>,
    val recommendations: List<String>,
    val timestampMillis: Long = System.currentTimeMillis(),
    val isQuarantined: Boolean = false,
    val userFeedback: String? = null
)

data class ModelMetricsSnapshot(
    val moduleKey: String,
    val algorithm: String,
    val datasetCount: Int,
    val testSamples: Int,
    val accuracy: Double,
    val precision: Double,
    val recall: Double,
    val f1Score: Double,
    val falsePositiveRate: Double,
    val falseNegativeRate: Double,
    val tp: Int,
    val fp: Int,
    val tn: Int,
    val fn: Int
)

data class GmailMessageSummary(
    val messageId: String,
    val sender: String,
    val subject: String,
    val snippet: String,
    val bodyText: String
)

data class CallerCheckInput(
    val phoneNumber: String,
    val isInContacts: Boolean,
    val stirShakenStatus: Int // -1 = not verified, 0 = failed, 1 = passed
)
