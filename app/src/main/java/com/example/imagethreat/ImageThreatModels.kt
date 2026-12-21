package com.example.imagethreat

import android.content.Context
import org.json.JSONObject
import kotlin.math.exp

enum class ImageRiskLevel(val label: String, val severityRank: Int) {
    LOW_RISK("LOW RISK", 0),
    INCONCLUSIVE("INCONCLUSIVE / UNVERIFIED", 1),
    MEDIUM_RISK("MEDIUM RISK", 2),
    HIGH_RISK("HIGH RISK", 3)
}

enum class ImageScanSourceMode(val label: String, val badge: String) {
    MANUAL_DEEP_SCAN("Manual Deep Scan (SAF / Photo Picker)", "Manual SAF"),
    CAMERA_CAPTURE("Camera Capture Scan", "Camera Scan"),
    SHARE_INTENT("Shared File Intent", "Shared"),
    MEDIASTORE_POST_DOWNLOAD("Post-Download Scan (MediaStore)", "Post-Download"),
    IN_APP_BROWSER_PRE_DOWNLOAD("Pre-Download Scan (In-App Browser)", "Pre-Download")
}

enum class ImageCheckSeverity {
    PASS,
    INFO,
    WARNING,
    CRITICAL,
    INCONCLUSIVE
}

data class ImageCheckFinding(
    val stageIndex: Int,
    val stageName: String,
    val severity: ImageCheckSeverity,
    val summary: String,
    val evidenceDetail: String = ""
)

data class ImageScanProgress(
    val stageIndex: Int,
    val totalStages: Int = 8,
    val stageTitle: String,
    val fraction: Float
)

data class ImageThreatMetrics(
    val globalEntropyBits: Double,
    val tailEntropyBits: Double,
    val trailingBytes: Int,
    val trailingRatio: Double,
    val lsbChiSquareScore: Double,
    val lsbOneRatio: Double,
    val metadataAnomalyScore: Double,
    val embeddedPayloadHits: Int,
    val signatureMatch: Boolean
)

data class ImageThreatReport(
    val id: Long = 0L,
    val sha256Hash: String,
    val contentUri: String,
    val fileName: String,
    val declaredMime: String,
    val detectedMagicMime: String,
    val sizeBytes: Long,
    val sourceMode: ImageScanSourceMode,
    val riskLevel: ImageRiskLevel,
    val calibratedScore: Double,
    val mlProbability: Double,
    val modelVersion: String,
    val modelAlgorithm: String,
    val summary: String,
    val recommendations: List<String>,
    val findings: List<ImageCheckFinding>,
    val metrics: ImageThreatMetrics,
    val isQuarantined: Boolean = false,
    val warningAcknowledged: Boolean = false,
    val quarantineReason: String? = null,
    val scannedAtMillis: Long = System.currentTimeMillis(),
    val scanHistoryId: Long = 0L
) {
    val isHighRiskGated: Boolean
        get() = riskLevel == ImageRiskLevel.HIGH_RISK && !warningAcknowledged
}

data class ImageThreatMlModel(
    val modelName: String,
    val modelVersion: String,
    val algorithm: String,
    val datasetSource: String,
    val featureNames: List<String>,
    val weights: DoubleArray,
    val bias: Double,
    val uncertaintyLow: Double,
    val uncertaintyHigh: Double
) {
    fun predictProbability(features: DoubleArray): Double {
        var z = bias
        val n = minOf(weights.size, features.size)
        for (i in 0 until n) {
            z += weights[i] * features[i]
        }
        return if (z >= 0.0) {
            1.0 / (1.0 + exp(-z))
        } else {
            val ez = exp(z)
            ez / (1.0 + ez)
        }.coerceIn(0.0, 1.0)
    }

    fun isInUncertaintyBand(prob: Double): Boolean = prob in uncertaintyLow..uncertaintyHigh

    companion object {
        fun fromAssets(context: Context): ImageThreatMlModel {
            val jsonText = context.assets.open("models/image_threat_model.json")
                .bufferedReader()
                .use { it.readText() }
            return fromJson(jsonText)
        }

        fun fromJson(jsonText: String): ImageThreatMlModel {
            val obj = JSONObject(jsonText)
            val featArr = obj.getJSONArray("featureNames")
            val wArr = obj.getJSONArray("weights")
            val bandArr = obj.optJSONArray("uncertaintyBand")
            return ImageThreatMlModel(
                modelName = obj.getString("modelName"),
                modelVersion = obj.getString("modelVersion"),
                algorithm = obj.getString("algorithm"),
                datasetSource = obj.optString("datasetSource", "ShieldGuard benchmark corpus"),
                featureNames = List(featArr.length()) { featArr.getString(it) },
                weights = DoubleArray(wArr.length()) { wArr.getDouble(it) },
                bias = obj.getDouble("bias"),
                uncertaintyLow = bandArr?.optDouble(0, 0.35) ?: 0.35,
                uncertaintyHigh = bandArr?.optDouble(1, 0.58) ?: 0.58
            )
        }
    }
}
