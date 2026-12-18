package com.example.domain.model

enum class MediaRiskClassification(val label: String) {
    SAFE("SAFE"),
    SUSPICIOUS("SUSPICIOUS"),
    DANGEROUS("DANGEROUS"),
    UNKNOWN("UNKNOWN")
}

enum class MediaSourceType(val displayName: String) {
    WHATSAPP_SHARED("WhatsApp Shared"),
    WHATSAPP_MEDIA("WhatsApp Media"),
    SCREENSHOT("Screenshot"),
    GALLERY("Phone Gallery"),
    DOWNLOADS("Downloads"),
    PDF_DOCUMENT("PDF Document"),
    SHARED_DOCUMENT("Shared Document"),
    APK_FILE("APK Package")
}

enum class MediaDetectionCategory(val displayName: String) {
    FAKE_PAYMENT_RECEIPT("Fake Payment Receipt"),
    FRAUDULENT_UPI("Fraudulent UPI Request"),
    FAKE_CASHBACK_AD("Fake Cashback / Offer Ad"),
    PHISHING_SCREENSHOT("Phishing Screenshot"),
    FAKE_BANK_MESSAGE("Fake Bank / Alert Message"),
    SUSPICIOUS_QR_CODE("Suspicious QR Code"),
    MALICIOUS_URL("Malicious / Suspicious URL"),
    FRAUDULENT_KYC("Fraudulent KYC Message"),
    SUSPICIOUS_APK("Suspicious APK File"),
    SCAM_PATTERN("Online Scam Pattern"),
    UNVERIFIED("Unverified / Needs Review"),
    NO_THREAT_DETECTED("No Strong Threat Indicators")
}

enum class MediaReviewStatus(val label: String) {
    PENDING_REVIEW("Pending Review"),
    REVIEWED("Reviewed"),
    FALSE_POSITIVE_IGNORED("Ignored (False Positive)")
}

data class QrFinding(
    val rawValue: String,
    val valueType: String,
    val isUpi: Boolean,
    val isUrl: Boolean,
    val upiPayeeVpa: String? = null,
    val upiPayeeName: String? = null,
    val upiAmount: String? = null,
    val riskScore: Double = 0.0,
    val warning: String = ""
) {
    fun toSummaryLine(): String {
        val kind = when {
            isUpi -> "UPI QR (${upiPayeeVpa ?: "unknown VPA"}${upiAmount?.let { ", amt=$it" }.orEmpty()})"
            isUrl -> "URL QR ($rawValue)"
            else -> "QR ($valueType): ${rawValue.take(100)}"
        }
        return if (warning.isNotBlank()) "$kind — $warning" else kind
    }
}

data class ApkStaticReport(
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val requestedPermissions: List<String>,
    val highRiskPermissions: List<String>,
    val dexCount: Int,
    val hasNativeLibs: Boolean,
    val suspiciousEntries: List<String>,
    val signatureSummary: String
) {
    fun toSummaryText(): String {
        return buildString {
            append("Package: $packageName (v$versionName, code $versionCode, minSdk $minSdk, targetSdk $targetSdk)")
            append(" | DEX: $dexCount | NativeLibs: ${if (hasNativeLibs) "Yes" else "No"}")
            append(" | High-risk perms: ${highRiskPermissions.size}/${requestedPermissions.size}")
            append(" | Signature: $signatureSummary")
        }
    }
}

data class MediaAssessmentResult(
    val id: Long = 0L,
    val sha256Hash: String,
    val contentUri: String,
    val fileName: String,
    val mimeType: String,
    val sourceType: MediaSourceType,
    val isScreenshot: Boolean = false,
    val classification: MediaRiskClassification,
    val category: MediaDetectionCategory,
    val riskScore: Double,
    val extractedText: String,
    val redactedPreview: String,
    val detectedUrls: List<String>,
    val detectedPhoneNumbers: List<String>,
    val detectedUpiIds: List<String>,
    val qrFindings: List<QrFinding>,
    val qrSummaryLines: List<String> = qrFindings.map { it.toSummaryLine() },
    val indicators: List<String>,
    val explanation: String,
    val recommendedAction: String,
    val reviewStatus: MediaReviewStatus = MediaReviewStatus.PENDING_REVIEW,
    val sizeBytes: Long = 0L,
    val scannedAtMillis: Long = System.currentTimeMillis(),
    val apkSummary: String? = null,
    val fromCache: Boolean = false
)

data class GalleryImageItem(
    val uri: String,
    val displayName: String,
    val relativePath: String,
    val bucketName: String,
    val dateAddedMillis: Long,
    val sizeBytes: Long,
    val mimeType: String,
    val isScreenshot: Boolean,
    val isWhatsAppMedia: Boolean
)

data class GalleryScanProgress(
    val isScanning: Boolean = false,
    val isPaused: Boolean = false,
    val totalCount: Int = 0,
    val scannedCount: Int = 0,
    val currentFileName: String = "",
    val lastCompletedMillis: Long = 0L
)

data class GalleryDashboardStats(
    val totalAccessible: Int = 0,
    val totalScanned: Int = 0,
    val pending: Int = 0,
    val safeCount: Int = 0,
    val suspiciousCount: Int = 0,
    val dangerousCount: Int = 0,
    val unknownCount: Int = 0,
    val lastScanMillis: Long = 0L
)
