package com.example.media

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.data.remote.CloudSettingsStore
import com.example.data.remote.CloudSyncRepository
import com.example.data.repository.ShieldGuardRepository
import com.example.domain.model.AssessmentResult
import com.example.domain.model.CloudIdGenerator
import com.example.domain.model.DetectionModule
import com.example.domain.model.MediaAssessmentResult
import com.example.domain.model.MediaDetectionCategory
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.MediaScanQueueEntry
import com.example.domain.model.MediaSourceType
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.engine.ProtectionEngine
import com.example.ml.OnDeviceMlEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

/**
 * Centralized Universal Media Security engine shared by both Universal Media Security and
 * Gallery Security Scanner. Runs OCR, QR scanning, static APK inspection, and ML scoring
 * on-device; persists ONLY privacy-redacted metadata & hashes to Firebase Firestore (never raw image bytes).
 */
class UniversalMediaSecurityEngine(
    private val context: Context,
    private val mlEngine: OnDeviceMlEngine,
    private val protectionEngine: ProtectionEngine,
    private val settingsStore: CloudSettingsStore,
    private val shieldGuardRepository: ShieldGuardRepository,
    private val cloudSyncProvider: () -> CloudSyncRepository?
) {
    val ocrEngine = MediaOcrEngine()
    val qrEngine = MediaQrEngine(protectionEngine)
    private val docApkAnalyzer = DocumentAndApkAnalyzer(context, ocrEngine, qrEngine)
    private val classifier = ThreatIntelligenceAndClassifier(mlEngine, protectionEngine)

    private val _findings = MutableStateFlow<List<MediaAssessmentResult>>(emptyList())
    val findingsFlow: Flow<List<MediaAssessmentResult>> = _findings.asStateFlow()

    private val _scanQueue = MutableStateFlow<List<MediaScanQueueEntry>>(emptyList())
    val pendingQueueCountFlow: Flow<Int> = _scanQueue.map { queue ->
        queue.count { it.status == "QUEUED" || it.status == "IN_PROGRESS" }
    }

    private val findingHistoryIdMap = java.util.concurrent.ConcurrentHashMap<Long, Long>()

    fun applyRemoteFindings(remote: List<MediaAssessmentResult>) {
        _findings.value = remote.sortedByDescending { it.scannedAtMillis }
    }

    fun resetOnSignOut() {
        _findings.value = emptyList()
        _scanQueue.value = emptyList()
        findingHistoryIdMap.clear()
    }

    fun hasFindingForUri(uri: String): Boolean =
        _findings.value.any { it.contentUri == uri }

    // --- In-memory queue helpers for WorkManager batch runs ---

    fun resetInProgressQueueToQueued() {
        _scanQueue.update { list ->
            list.map { if (it.status == "IN_PROGRESS") it.copy(status = "QUEUED") else it }
        }
    }

    fun enqueueBatch(entries: List<MediaScanQueueEntry>) {
        if (entries.isEmpty()) return
        _scanQueue.update { current ->
            val existing = current.mapTo(HashSet()) { it.contentUri }
            current + entries.filter { it.contentUri !in existing }
        }
    }

    fun getPendingBatch(limit: Int): List<MediaScanQueueEntry> =
        _scanQueue.value.filter { it.status == "QUEUED" }.take(limit)

    fun updateQueueStatus(uri: String, status: String, hash: String? = null, attemptDelta: Int = 0) {
        _scanQueue.update { list ->
            list.map {
                if (it.contentUri == uri) {
                    it.copy(
                        status = status,
                        sha256Hash = hash ?: it.sha256Hash,
                        attempts = it.attempts + attemptDelta
                    )
                } else it
            }
        }
    }

    fun clearCompletedQueue() {
        _scanQueue.update { list -> list.filterNot { it.status == "DONE" || it.status == "FAILED" } }
    }

    suspend fun analyzeUri(
        uri: Uri,
        sourceHint: MediaSourceType? = null,
        isScreenshotHint: Boolean = false,
        forceRescan: Boolean = false,
        logToSharedHistory: Boolean = true
    ): MediaAssessmentResult = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val (fileName, sizeBytes) = queryDisplayNameAndSize(uri)
        val mimeType = resolver.getType(uri) ?: inferMimeFromName(fileName)
        val sourceType = sourceHint ?: inferSourceType(uri, fileName, mimeType, isScreenshotHint)
        val isScreenshot = isScreenshotHint || sourceType == MediaSourceType.SCREENSHOT ||
            fileName.startsWith("Screenshot", ignoreCase = true)

        val sha256 = CryptoRedactionHelper.sha256Hex(resolver, uri)
            ?: "uri_${CryptoRedactionHelper.sha256Hex(uri.toString().toByteArray(Charsets.UTF_8))}"

        // Deduplicate using SHA-256 hash unless user explicitly requests a rescan
        if (!forceRescan) {
            val cached = _findings.value.firstOrNull { it.sha256Hash == sha256 }
            if (cached != null) {
                return@withContext cached.copy(
                    contentUri = uri.toString(),
                    fromCache = true
                )
            }
        }

        val settings = settingsStore.settingsFlow.first()
        val now = System.currentTimeMillis()
        val isApk = mimeType.equals("application/vnd.android.package-archive", ignoreCase = true) ||
            fileName.endsWith(".apk", ignoreCase = true)
        val isPdf = mimeType.equals("application/pdf", ignoreCase = true) ||
            fileName.endsWith(".pdf", ignoreCase = true)
        val isImage = mimeType.startsWith("image/", ignoreCase = true)
        val isTextDoc = mimeType.startsWith("text/", ignoreCase = true) ||
            fileName.endsWith(".txt", ignoreCase = true) ||
            fileName.endsWith(".csv", ignoreCase = true) ||
            fileName.endsWith(".html", ignoreCase = true) ||
            fileName.endsWith(".eml", ignoreCase = true)

        val result: MediaAssessmentResult = when {
            isApk -> {
                val report = docApkAnalyzer.analyzeApkStatic(uri)
                val eval = classifier.evaluateApk(report)
                MediaAssessmentResult(
                    sha256Hash = sha256,
                    contentUri = uri.toString(),
                    fileName = fileName,
                    mimeType = mimeType,
                    sourceType = MediaSourceType.APK_FILE,
                    isScreenshot = false,
                    classification = eval.classification,
                    category = eval.category,
                    riskScore = eval.riskScore,
                    extractedText = report?.toSummaryText().orEmpty(),
                    redactedPreview = report?.toSummaryText() ?: "Unreadable APK archive",
                    detectedUrls = emptyList(),
                    detectedPhoneNumbers = emptyList(),
                    detectedUpiIds = emptyList(),
                    qrFindings = emptyList(),
                    indicators = eval.indicators,
                    explanation = eval.explanation,
                    recommendedAction = eval.recommendedAction,
                    reviewStatus = MediaReviewStatus.PENDING_REVIEW,
                    sizeBytes = sizeBytes,
                    scannedAtMillis = now,
                    apkSummary = report?.toSummaryText()
                )
            }
            isPdf -> {
                val pdfRes = docApkAnalyzer.analyzePdf(uri)
                val ocr = MediaOcrEngine.analyzeExtractedText(pdfRes.extractedText)
                val eval = classifier.evaluateTextAndQr(
                    ocr = ocr,
                    qrFindings = pdfRes.qrFindings,
                    sensitivity = settings.sensitivityMode,
                    unreadableReason = pdfRes.errorMessage
                )
                MediaAssessmentResult(
                    sha256Hash = sha256,
                    contentUri = uri.toString(),
                    fileName = fileName,
                    mimeType = mimeType,
                    sourceType = if (sourceType == MediaSourceType.WHATSAPP_SHARED) sourceType else MediaSourceType.PDF_DOCUMENT,
                    isScreenshot = false,
                    classification = eval.classification,
                    category = eval.category,
                    riskScore = eval.riskScore,
                    extractedText = ocr.fullText,
                    redactedPreview = CryptoRedactionHelper.redactForPreview(ocr.fullText.ifBlank { "PDF (${pdfRes.pageCount} pages) — no readable text" }),
                    detectedUrls = ocr.urls,
                    detectedPhoneNumbers = ocr.phoneNumbers,
                    detectedUpiIds = ocr.upiIds,
                    qrFindings = pdfRes.qrFindings,
                    indicators = eval.indicators,
                    explanation = eval.explanation,
                    recommendedAction = eval.recommendedAction,
                    reviewStatus = MediaReviewStatus.PENDING_REVIEW,
                    sizeBytes = sizeBytes,
                    scannedAtMillis = now
                )
            }
            isImage -> {
                val ocr = ocrEngine.extractFromUri(resolver, uri)
                val qrFindings = qrEngine.scanUri(resolver, uri)
                val eval = classifier.evaluateTextAndQr(
                    ocr = ocr,
                    qrFindings = qrFindings,
                    sensitivity = settings.sensitivityMode,
                    unreadableReason = ocr.errorMessage
                )
                MediaAssessmentResult(
                    sha256Hash = sha256,
                    contentUri = uri.toString(),
                    fileName = fileName,
                    mimeType = mimeType,
                    sourceType = sourceType,
                    isScreenshot = isScreenshot,
                    classification = eval.classification,
                    category = eval.category,
                    riskScore = eval.riskScore,
                    extractedText = ocr.fullText,
                    redactedPreview = CryptoRedactionHelper.redactForPreview(
                        ocr.fullText.ifBlank {
                            if (qrFindings.isNotEmpty()) qrFindings.first().toSummaryLine()
                            else "No readable text detected in image"
                        }
                    ),
                    detectedUrls = ocr.urls,
                    detectedPhoneNumbers = ocr.phoneNumbers,
                    detectedUpiIds = ocr.upiIds,
                    qrFindings = qrFindings,
                    indicators = eval.indicators,
                    explanation = eval.explanation,
                    recommendedAction = eval.recommendedAction,
                    reviewStatus = MediaReviewStatus.PENDING_REVIEW,
                    sizeBytes = sizeBytes,
                    scannedAtMillis = now
                )
            }
            isTextDoc -> {
                val text = docApkAnalyzer.analyzePlainTextDocument(uri)
                val ocr = MediaOcrEngine.analyzeExtractedText(text)
                val eval = classifier.evaluateTextAndQr(ocr, emptyList(), settings.sensitivityMode)
                MediaAssessmentResult(
                    sha256Hash = sha256,
                    contentUri = uri.toString(),
                    fileName = fileName,
                    mimeType = mimeType,
                    sourceType = MediaSourceType.SHARED_DOCUMENT,
                    isScreenshot = false,
                    classification = eval.classification,
                    category = eval.category,
                    riskScore = eval.riskScore,
                    extractedText = ocr.fullText,
                    redactedPreview = CryptoRedactionHelper.redactForPreview(ocr.fullText),
                    detectedUrls = ocr.urls,
                    detectedPhoneNumbers = ocr.phoneNumbers,
                    detectedUpiIds = ocr.upiIds,
                    qrFindings = emptyList(),
                    indicators = eval.indicators,
                    explanation = eval.explanation,
                    recommendedAction = eval.recommendedAction,
                    reviewStatus = MediaReviewStatus.PENDING_REVIEW,
                    sizeBytes = sizeBytes,
                    scannedAtMillis = now
                )
            }
            else -> {
                MediaAssessmentResult(
                    sha256Hash = sha256,
                    contentUri = uri.toString(),
                    fileName = fileName,
                    mimeType = mimeType,
                    sourceType = sourceType,
                    isScreenshot = false,
                    classification = MediaRiskClassification.UNKNOWN,
                    category = MediaDetectionCategory.UNVERIFIED,
                    riskScore = 0.0,
                    extractedText = "",
                    redactedPreview = "Unsupported file format ($mimeType)",
                    detectedUrls = emptyList(),
                    detectedPhoneNumbers = emptyList(),
                    detectedUpiIds = emptyList(),
                    qrFindings = emptyList(),
                    indicators = listOf("File type '$mimeType' is not supported for local content inspection"),
                    explanation = "ShieldGuard cannot safely parse this file format offline. Do not trust unverified attachments.",
                    recommendedAction = "Verify the sender independently before opening this file.",
                    reviewStatus = MediaReviewStatus.PENDING_REVIEW,
                    sizeBytes = sizeBytes,
                    scannedAtMillis = now
                )
            }
        }

        val existing = _findings.value.firstOrNull { it.sha256Hash == sha256 }
        val assignedId = existing?.id ?: CloudIdGenerator.nextId()
        var scanHistoryId = existing?.let { findingHistoryIdMap[it.id] } ?: 0L

        if (logToSharedHistory && (scanHistoryId == 0L || result.classification == MediaRiskClassification.DANGEROUS || forceRescan)) {
            val module = if (sourceType == MediaSourceType.GALLERY || sourceType == MediaSourceType.SCREENSHOT) {
                DetectionModule.GALLERY_SECURITY
            } else {
                DetectionModule.MEDIA_SECURITY
            }
            scanHistoryId = shieldGuardRepository.upsertSharedHistory(
                AssessmentResult(
                    id = scanHistoryId,
                    module = module,
                    sourceLabel = if (module == DetectionModule.GALLERY_SECURITY) {
                        result.category.displayName.take(120)
                    } else {
                        fileName.take(120)
                    },
                    analyzedPreview = result.redactedPreview.take(220),
                    predictionLabel = "${result.classification.label} • ${result.category.displayName}",
                    calibratedScore = result.riskScore,
                    riskCategory = mapToRiskCategory(result.classification),
                    protectionAction = mapToAction(result.classification),
                    modelVersion = "media-ml-v1.0",
                    modelAlgorithm = "ML Kit OCR/QR + On-Device ML + Static Rules",
                    indicators = result.indicators,
                    recommendations = listOf(result.recommendedAction),
                    timestampMillis = now,
                    isQuarantined = false
                )
            )
            findingHistoryIdMap[assignedId] = scanHistoryId
        }

        val saved = result.copy(
            id = assignedId,
            reviewStatus = existing?.reviewStatus ?: result.reviewStatus
        )
        _findings.update { list ->
            (list.filterNot { it.id == assignedId } + saved)
                .sortedByDescending { it.scannedAtMillis }
        }
        cloudSyncProvider()?.let { sync ->
            if (sync.isSignedIn()) {
                sync.saveMediaFinding(saved, scanHistoryId)
            }
        }
        saved
    }

    suspend fun analyzeRawQrOrText(rawPayload: String): MediaAssessmentResult = withContext(Dispatchers.Default) {
        val trimmed = rawPayload.trim()
        val settings = settingsStore.settingsFlow.first()
        val isQrScheme = trimmed.startsWith("upi://", ignoreCase = true) ||
            trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        val qrFindings = if (isQrScheme) {
            listOf(
                MediaQrEngine.analyzeRawQrPayload(
                    trimmed,
                    if (trimmed.startsWith("upi://", true)) "UPI_PAYMENT" else "URL",
                    protectionEngine
                )
            )
        } else emptyList()
        val ocr = MediaOcrEngine.analyzeExtractedText(trimmed)
        val eval = classifier.evaluateTextAndQr(ocr, qrFindings, settings.sensitivityMode)
        val hash = CryptoRedactionHelper.sha256Hex(trimmed.toByteArray(Charsets.UTF_8))
        val existing = _findings.value.firstOrNull { it.sha256Hash == hash }
        val assignedId = existing?.id ?: CloudIdGenerator.nextId()

        val saved = MediaAssessmentResult(
            id = assignedId,
            sha256Hash = hash,
            contentUri = "",
            fileName = if (trimmed.startsWith("upi://", true)) "Manual UPI QR Payload" else "Manual Media/QR Payload",
            mimeType = "text/plain",
            sourceType = MediaSourceType.SHARED_DOCUMENT,
            classification = eval.classification,
            category = eval.category,
            riskScore = eval.riskScore,
            extractedText = trimmed,
            redactedPreview = CryptoRedactionHelper.redactForPreview(trimmed),
            detectedUrls = ocr.urls,
            detectedPhoneNumbers = ocr.phoneNumbers,
            detectedUpiIds = ocr.upiIds,
            qrFindings = qrFindings,
            indicators = eval.indicators,
            explanation = eval.explanation,
            recommendedAction = eval.recommendedAction,
            sizeBytes = trimmed.toByteArray(Charsets.UTF_8).size.toLong(),
            scannedAtMillis = System.currentTimeMillis()
        )
        _findings.update { list ->
            (list.filterNot { it.id == assignedId } + saved)
                .sortedByDescending { it.scannedAtMillis }
        }
        cloudSyncProvider()?.let { sync ->
            if (sync.isSignedIn()) {
                sync.saveMediaFinding(saved, 0L)
            }
        }
        saved
    }

    suspend fun updateReviewStatus(id: Long, status: MediaReviewStatus) {
        _findings.update { list ->
            list.map { if (it.id == id) it.copy(reviewStatus = status) else it }
        }
        cloudSyncProvider()?.let { sync ->
            if (sync.isSignedIn()) {
                sync.updateMediaReviewStatus(id, status)
            }
        }
    }

    suspend fun deleteFinding(id: Long) {
        _findings.update { list -> list.filterNot { it.id == id } }
        findingHistoryIdMap.remove(id)
        cloudSyncProvider()?.let { sync ->
            if (sync.isSignedIn()) {
                sync.deleteMediaFinding(id)
            }
        }
    }

    suspend fun deleteFindingByUri(uri: String) {
        val matchingIds = _findings.value.filter { it.contentUri == uri }.map { it.id }
        _findings.update { list -> list.filterNot { it.contentUri == uri } }
        matchingIds.forEach { id ->
            findingHistoryIdMap.remove(id)
            cloudSyncProvider()?.let { sync ->
                if (sync.isSignedIn()) {
                    sync.deleteMediaFinding(id)
                }
            }
        }
    }

    suspend fun clearAllMediaHistory() {
        _findings.value = emptyList()
        _scanQueue.value = emptyList()
        findingHistoryIdMap.clear()
        cloudSyncProvider()?.let { sync ->
            if (sync.isSignedIn()) {
                sync.clearAllMediaFindings()
            }
        }
    }

    private fun queryDisplayNameAndSize(uri: Uri): Pair<String, Long> {
        var name = uri.lastPathSegment?.substringAfterLast('/') ?: "shared_media"
        var size = 0L
        runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) name = cursor.getString(nameIdx)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx)
                }
            }
        }
        return name to size
    }

    private fun inferMimeFromName(fileName: String): String {
        val lower = fileName.lowercase()
        return when {
            lower.endsWith(".pdf") -> "application/pdf"
            lower.endsWith(".apk") -> "application/vnd.android.package-archive"
            lower.endsWith(".png") -> "image/png"
            lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> "image/jpeg"
            lower.endsWith(".webp") -> "image/webp"
            lower.endsWith(".txt") || lower.endsWith(".eml") || lower.endsWith(".csv") -> "text/plain"
            else -> "application/octet-stream"
        }
    }

    private fun inferSourceType(uri: Uri, fileName: String, mimeType: String, isScreenshot: Boolean): MediaSourceType {
        val s = "$uri $fileName".lowercase()
        return when {
            mimeType.equals("application/vnd.android.package-archive", true) || fileName.endsWith(".apk", true) -> MediaSourceType.APK_FILE
            mimeType.equals("application/pdf", true) || fileName.endsWith(".pdf", true) -> MediaSourceType.PDF_DOCUMENT
            isScreenshot || "screenshot" in s -> MediaSourceType.SCREENSHOT
            "whatsapp" in s -> MediaSourceType.WHATSAPP_MEDIA
            "download" in s -> MediaSourceType.DOWNLOADS
            mimeType.startsWith("image/", true) -> MediaSourceType.GALLERY
            else -> MediaSourceType.SHARED_DOCUMENT
        }
    }

    private fun mapToRiskCategory(c: MediaRiskClassification): RiskCategory = when (c) {
        MediaRiskClassification.SAFE -> RiskCategory.LOWER_RISK
        MediaRiskClassification.SUSPICIOUS -> RiskCategory.HIGH_RISK
        MediaRiskClassification.DANGEROUS -> RiskCategory.CONFIRMED_THREAT
        MediaRiskClassification.UNKNOWN -> RiskCategory.UNCERTAIN
    }

    private fun mapToAction(c: MediaRiskClassification): ProtectionAction = when (c) {
        MediaRiskClassification.SAFE -> ProtectionAction.ALLOWED
        MediaRiskClassification.SUSPICIOUS -> ProtectionAction.WARNED
        MediaRiskClassification.DANGEROUS -> ProtectionAction.WARNED
        MediaRiskClassification.UNKNOWN -> ProtectionAction.WARNED
    }
}
