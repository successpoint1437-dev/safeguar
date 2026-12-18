package com.example.data.remote

import androidx.annotation.Keep
import com.example.domain.model.AssessmentResult
import com.example.domain.model.DetectionModule
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.domain.model.SensitivityMode
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp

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
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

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
)
