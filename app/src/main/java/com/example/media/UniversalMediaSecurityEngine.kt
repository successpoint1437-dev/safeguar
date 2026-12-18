package com.example.media

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.data.local.MediaFindingDao
import com.example.data.local.MediaFindingEntity
import com.example.data.local.MediaScanQueueDao
import com.example.data.local.ProtectionPreferences
import com.example.data.local.ScanHistoryDao
import com.example.data.local.ScanHistoryEntity
import com.example.domain.model.DetectionModule
import com.example.domain.model.MediaAssessmentResult
import com.example.domain.model.MediaDetectionCategory
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.MediaSourceType
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.engine.ProtectionEngine
import com.example.ml.OnDeviceMlEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

/**
 * Centralized Universal Media Security engine shared by both Universal Media Security and
 * Gallery Security Scanner. Reuses one ML Kit OCR engine, one ML Kit QR engine, existing
 * on-device ML models, threat intelligence rules, and local Room storage.
 *
 * Privacy: Processes everything locally on-device; NEVER uploads gallery items or media to Firestore.
 */
class UniversalMediaSecurityEngine(
    private val context: Context,
    private val mlEngine: OnDeviceMlEngine,
    private val protectionEngine: ProtectionEngine,
    private val mediaFindingDao: MediaFindingDao,
    private val mediaScanQueueDao: MediaScanQueueDao,
    private val scanHistoryDao: ScanHistoryDao,
    private val preferences: ProtectionPreferences
) {
    val ocrEngine = MediaOcrEngine()
    val qrEngine = MediaQrEngine(protectionEngine)
    private val docApkAnalyzer = DocumentAndApkAnalyzer(context, ocrEngine, qrEngine)
    private val classifier = ThreatIntelligenceAndClassifier(mlEngine, protectionEngine)

    val findingsFlow: Flow<List<MediaAssessmentResult>> = mediaFindingDao.observeAll().map { list ->
        list.map { it.toDomain() }
    }

    val pendingQueueCountFlow: Flow<Int> = mediaScanQueueDao.observePendingCount()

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
            val cached = mediaFindingDao.findByHash(sha256)
            if (cached != null) {
                return@withContext cached.toDomain().copy(
                    contentUri = uri.toString(),
                    fromCache = true
                )
            }
        }

        val settings = preferences.settingsFlow.first()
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

        // Record local-only summary in shared scan_history (NEVER uploaded to Firestore)
        val existingEntity = mediaFindingDao.findByHash(sha256)
        var scanHistoryId = existingEntity?.scanHistoryId ?: 0L
        if (logToSharedHistory && (scanHistoryId == 0L || result.classification == MediaRiskClassification.DANGEROUS || forceRescan)) {
            val module = if (sourceType == MediaSourceType.GALLERY || sourceType == MediaSourceType.SCREENSHOT) {
                DetectionModule.GALLERY_SECURITY
            } else {
                DetectionModule.MEDIA_SECURITY
            }
            scanHistoryId = scanHistoryDao.insert(
                ScanHistoryEntity(
                    module = module.name,
                    sourceLabel = fileName.take(120),
                    analyzedPreview = result.redactedPreview.take(220),
                    predictionLabel = "${result.classification.label} • ${result.category.displayName}",
                    calibratedScore = result.riskScore,
                    riskCategory = mapToRiskCategory(result.classification).name,
                    protectionAction = mapToAction(result.classification).name,
                    modelVersion = "media-ml-v1.0",
                    modelAlgorithm = "ML Kit OCR/QR + On-Device ML + Static Rules",
                    indicatorsJoined = result.indicators.joinToString("||"),
                    recommendationsJoined = result.recommendedAction,
                    timestampMillis = now,
                    isQuarantined = false
                )
            )
        }

        val entity = MediaFindingEntity(
            id = existingEntity?.id ?: 0L,
            sha256Hash = sha256,
            contentUri = result.contentUri,
            fileName = result.fileName,
            mimeType = result.mimeType,
            sourceType = result.sourceType.name,
            isScreenshot = result.isScreenshot,
            classification = result.classification.name,
            category = result.category.name,
            riskScore = result.riskScore,
            encryptedExtractedText = CryptoRedactionHelper.encryptAtRest(result.extractedText),
            redactedPreview = result.redactedPreview,
            detectedUrlsJoined = result.detectedUrls.joinToString("||"),
            detectedPhoneNumbersJoined = result.detectedPhoneNumbers.joinToString("||"),
            detectedUpiIdsJoined = result.detectedUpiIds.joinToString("||"),
            qrSummariesJoined = result.qrSummaryLines.joinToString("||"),
            indicatorsJoined = result.indicators.joinToString("||"),
            explanation = result.explanation,
            recommendedAction = result.recommendedAction,
            reviewStatus = existingEntity?.reviewStatus ?: result.reviewStatus.name,
            sizeBytes = result.sizeBytes,
            scannedAtMillis = result.scannedAtMillis,
            scanHistoryId = scanHistoryId,
            apkSummary = result.apkSummary
        )
        val savedId = mediaFindingDao.upsert(entity)
        result.copy(id = savedId)
    }

    suspend fun analyzeRawQrOrText(rawPayload: String): MediaAssessmentResult = withContext(Dispatchers.Default) {
        val trimmed = rawPayload.trim()
        val settings = preferences.settingsFlow.first()
        val isQrScheme = trimmed.startsWith("upi://", ignoreCase = true) ||
            trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        val qrFindings = if (isQrScheme) {
            listOf(MediaQrEngine.analyzeRawQrPayload(trimmed, if (trimmed.startsWith("upi://", true)) "UPI_PAYMENT" else "URL", protectionEngine))
        } else emptyList()
        val ocr = MediaOcrEngine.analyzeExtractedText(trimmed)
        val eval = classifier.evaluateTextAndQr(ocr, qrFindings, settings.sensitivityMode)
        val hash = CryptoRedactionHelper.sha256Hex(trimmed.toByteArray(Charsets.UTF_8))

        val result = MediaAssessmentResult(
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
            scannedAtMillis = System.currentTimeMillis()
        )
        val existing = mediaFindingDao.findByHash(hash)
        val savedId = mediaFindingDao.upsert(
            MediaFindingEntity(
                id = existing?.id ?: 0L,
                sha256Hash = hash,
                contentUri = "",
                fileName = result.fileName,
                mimeType = result.mimeType,
                sourceType = result.sourceType.name,
                isScreenshot = false,
                classification = result.classification.name,
                category = result.category.name,
                riskScore = result.riskScore,
                encryptedExtractedText = CryptoRedactionHelper.encryptAtRest(result.extractedText),
                redactedPreview = result.redactedPreview,
                detectedUrlsJoined = result.detectedUrls.joinToString("||"),
                detectedPhoneNumbersJoined = result.detectedPhoneNumbers.joinToString("||"),
                detectedUpiIdsJoined = result.detectedUpiIds.joinToString("||"),
                qrSummariesJoined = result.qrSummaryLines.joinToString("||"),
                indicatorsJoined = result.indicators.joinToString("||"),
                explanation = result.explanation,
                recommendedAction = result.recommendedAction,
                reviewStatus = MediaReviewStatus.PENDING_REVIEW.name,
                sizeBytes = trimmed.toByteArray(Charsets.UTF_8).size.toLong(),
                scannedAtMillis = result.scannedAtMillis
            )
        )
        result.copy(id = savedId)
    }

    suspend fun updateReviewStatus(id: Long, status: MediaReviewStatus) {
        mediaFindingDao.updateReviewStatus(id, status.name)
    }

    suspend fun deleteFinding(id: Long) {
        mediaFindingDao.deleteById(id)
    }

    suspend fun deleteFindingByUri(uri: String) {
        mediaFindingDao.deleteByUri(uri)
    }

    suspend fun clearAllMediaHistory() {
        mediaFindingDao.clearAll()
        mediaScanQueueDao.clearAll()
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

    private fun MediaFindingEntity.toDomain() = MediaAssessmentResult(
        id = id,
        sha256Hash = sha256Hash,
        contentUri = contentUri,
        fileName = fileName,
        mimeType = mimeType,
        sourceType = enumValues<MediaSourceType>().firstOrNull { it.name == sourceType } ?: MediaSourceType.GALLERY,
        isScreenshot = isScreenshot,
        classification = enumValues<MediaRiskClassification>().firstOrNull { it.name == classification } ?: MediaRiskClassification.UNKNOWN,
        category = enumValues<MediaDetectionCategory>().firstOrNull { it.name == category } ?: MediaDetectionCategory.UNVERIFIED,
        riskScore = riskScore,
        extractedText = CryptoRedactionHelper.decryptAtRest(encryptedExtractedText),
        redactedPreview = redactedPreview,
        detectedUrls = detectedUrlsJoined.split("||").filter { it.isNotBlank() },
        detectedPhoneNumbers = detectedPhoneNumbersJoined.split("||").filter { it.isNotBlank() },
        detectedUpiIds = detectedUpiIdsJoined.split("||").filter { it.isNotBlank() },
        qrFindings = emptyList(),
        qrSummaryLines = qrSummariesJoined.split("||").filter { it.isNotBlank() },
        indicators = indicatorsJoined.split("||").filter { it.isNotBlank() },
        explanation = explanation,
        recommendedAction = recommendedAction,
        reviewStatus = enumValues<MediaReviewStatus>().firstOrNull { it.name == reviewStatus } ?: MediaReviewStatus.PENDING_REVIEW,
        sizeBytes = sizeBytes,
        scannedAtMillis = scannedAtMillis,
        apkSummary = apkSummary
    )
}
