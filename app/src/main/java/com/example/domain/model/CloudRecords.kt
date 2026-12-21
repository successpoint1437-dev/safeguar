package com.example.domain.model

import java.util.concurrent.atomic.AtomicLong

/**
 * Pure domain models persisted exclusively in Firebase Firestore (no Room or DataStore).
 */
data class UserProtectionSettings(
    val onboardingCompleted: Boolean = false,
    val darkThemeEnabled: Boolean = true,
    val smsGuardEnabled: Boolean = true,
    val urlGuardEnabled: Boolean = true,
    val emailGuardEnabled: Boolean = true,
    val callGuardEnabled: Boolean = true,
    val autoQuarantineEnabled: Boolean = true,
    val autoBlockConfirmedCalls: Boolean = false,
    val redactSensitiveHistory: Boolean = true,
    val sensitivityMode: SensitivityMode = SensitivityMode.BALANCED,
    val gmailAccountEmail: String = "",
    // Transient in-memory OAuth session values (never stored in Firestore or local disk)
    val gmailAccessToken: String = "",
    val gmailOAuthCodeVerifier: String = "",
    val autoMediaScanEnabled: Boolean = false,
    val externalAiMediaConsent: Boolean = false,
    val lastGalleryScanMillis: Long = 0L,
    val autoImageThreatScanEnabled: Boolean = false
)

data class SmsMessageRecord(
    val id: Long = 0L,
    val sender: String = "",
    val redactedBody: String = "",
    val riskCategory: String = RiskCategory.UNCERTAIN.name,
    val calibratedScore: Double = 0.0,
    val protectionAction: String = ProtectionAction.WARNED.name,
    val indicatorsJoined: String = "",
    val isQuarantined: Boolean = false,
    val receivedAtMillis: Long = 0L,
    val scanHistoryId: Long = 0L
)

data class CallerRiskRecord(
    val phoneNumber: String = "",
    val riskCategory: String = RiskCategory.LOWER_RISK.name,
    val lastScore: Double = 0.0,
    val lastAction: String = ProtectionAction.ALLOWED.name,
    val stirShakenStatus: Int = -1,
    val reportCount: Int = 0,
    val isWhitelisted: Boolean = false,
    val isBlacklisted: Boolean = false,
    val lastReason: String = "",
    val updatedAtMillis: Long = 0L
)

data class MediaScanQueueEntry(
    val contentUri: String,
    val fileName: String,
    val mimeType: String,
    val sourceType: String,
    val isScreenshot: Boolean,
    val sha256Hash: String? = null,
    val status: String = "QUEUED",
    val enqueuedAtMillis: Long = System.currentTimeMillis(),
    val attempts: Int = 0
)

/**
 * Generates positive, monotonically increasing numeric IDs for scan records and Compose keys
 * without relying on Room auto-increment primary keys.
 */
object CloudIdGenerator {
    private val lastId = AtomicLong(System.currentTimeMillis() * 1000L)

    fun nextId(): Long {
        val nowCandidate = System.currentTimeMillis() * 1000L
        while (true) {
            val prev = lastId.get()
            val next = maxOf(nowCandidate, prev + 1L)
            if (lastId.compareAndSet(prev, next)) return next
        }
    }
}
