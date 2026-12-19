package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val module: String,
    val sourceLabel: String,
    val analyzedPreview: String,
    val predictionLabel: String,
    val calibratedScore: Double,
    val riskCategory: String,
    val protectionAction: String,
    val modelVersion: String,
    val modelAlgorithm: String,
    val indicatorsJoined: String,
    val recommendationsJoined: String,
    val timestampMillis: Long,
    val isQuarantined: Boolean,
    val userFeedback: String? = null
)

@Entity(tableName = "sms_messages")
data class SmsMessageEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val sender: String,
    val redactedBody: String,
    val riskCategory: String,
    val calibratedScore: Double,
    val protectionAction: String,
    val indicatorsJoined: String,
    val isQuarantined: Boolean,
    val receivedAtMillis: Long,
    val scanHistoryId: Long
)

@Entity(tableName = "caller_risks")
data class CallerRiskEntity(
    @PrimaryKey val phoneNumber: String,
    val riskCategory: String,
    val lastScore: Double,
    val lastAction: String,
    val stirShakenStatus: Int,
    val reportCount: Int,
    val isWhitelisted: Boolean,
    val isBlacklisted: Boolean,
    val lastReason: String,
    val updatedAtMillis: Long
)

@Entity(
    tableName = "media_findings",
    indices = [androidx.room.Index(value = ["sha256Hash"], unique = true)]
)
data class MediaFindingEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val sha256Hash: String,
    val contentUri: String,
    val fileName: String,
    val mimeType: String,
    val sourceType: String,
    val isScreenshot: Boolean,
    val classification: String,
    val category: String,
    val riskScore: Double,
    val encryptedExtractedText: String,
    val redactedPreview: String,
    val detectedUrlsJoined: String,
    val detectedPhoneNumbersJoined: String,
    val detectedUpiIdsJoined: String,
    val qrSummariesJoined: String,
    val indicatorsJoined: String,
    val explanation: String,
    val recommendedAction: String,
    val reviewStatus: String,
    val sizeBytes: Long,
    val scannedAtMillis: Long,
    val scanHistoryId: Long = 0L,
    val apkSummary: String? = null
)

@Entity(tableName = "media_scan_queue")
data class MediaScanQueueEntity(
    @PrimaryKey val contentUri: String,
    val fileName: String,
    val mimeType: String,
    val sourceType: String,
    val isScreenshot: Boolean,
    val sha256Hash: String? = null,
    val status: String, // QUEUED, IN_PROGRESS, DONE, FAILED
    val enqueuedAtMillis: Long,
    val attempts: Int = 0
)

@Entity(
    tableName = "image_threat_reports",
    indices = [androidx.room.Index(value = ["sha256Hash"], unique = true)]
)
data class ImageThreatReportEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val sha256Hash: String,
    val contentUri: String,
    val fileName: String,
    val declaredMime: String,
    val detectedMagicMime: String,
    val sizeBytes: Long,
    val sourceMode: String,
    val riskLevel: String,
    val calibratedScore: Double,
    val mlProbability: Double,
    val modelVersion: String,
    val modelAlgorithm: String,
    val summary: String,
    val recommendationsJoined: String,
    val findingsJson: String,
    val globalEntropyBits: Double,
    val tailEntropyBits: Double,
    val trailingBytes: Int,
    val trailingRatio: Double,
    val lsbChiSquareScore: Double,
    val lsbOneRatio: Double,
    val metadataAnomalyScore: Double,
    val embeddedPayloadHits: Int,
    val signatureMatch: Boolean,
    val isQuarantined: Boolean = false,
    val warningAcknowledged: Boolean = false,
    val quarantineReason: String? = null,
    val scannedAtMillis: Long,
    val scanHistoryId: Long = 0L
)
