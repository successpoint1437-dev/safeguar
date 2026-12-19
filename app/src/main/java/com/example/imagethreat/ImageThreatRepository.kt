package com.example.imagethreat

import android.content.ContentValues
import android.content.Context
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import com.example.data.local.ImageThreatReportDao
import com.example.data.local.ImageThreatReportEntity
import com.example.data.local.ScanHistoryDao
import com.example.data.local.ScanHistoryEntity
import com.example.domain.model.DetectionModule
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.services.NotificationHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream

class ImageThreatRepository(
    private val context: Context,
    private val engine: ImageThreatAnalysisEngine,
    private val reportDao: ImageThreatReportDao,
    private val scanHistoryDao: ScanHistoryDao
) {
    val reportsFlow: Flow<List<ImageThreatReport>> =
        reportDao.observeAll().map { rows -> rows.map { it.toDomain() } }

    val quarantinedFlow: Flow<List<ImageThreatReport>> =
        reportDao.observeQuarantined().map { rows -> rows.map { it.toDomain() } }

    suspend fun getReportById(id: Long): ImageThreatReport? = withContext(Dispatchers.IO) {
        reportDao.getById(id)?.toDomain()
    }

    suspend fun scanUri(
        uri: Uri,
        sourceMode: ImageScanSourceMode,
        notifyIfRisky: Boolean = true,
        onProgress: ((ImageScanProgress) -> Unit)? = null
    ): Result<ImageThreatReport> = withContext(Dispatchers.IO) {
        runCatching {
            val resolver = context.contentResolver
            val fileName = queryDisplayName(uri) ?: uri.lastPathSegment ?: "selected_image"
            val declaredMime = resolver.getType(uri) ?: guessMimeFromName(fileName)

            val readResult = resolver.openInputStream(uri)?.use { stream ->
                readBoundedBytes(stream, ImageThreatAnalysisEngine.MAX_SCAN_BYTES)
            } ?: return@runCatching persistInconclusive(
                fileName = fileName,
                declaredMime = declaredMime,
                uriString = uri.toString(),
                sourceMode = sourceMode,
                reason = "Unable to open input stream (permission revoked or provider unavailable)."
            )

            val (bytes, wasTruncated) = readResult
            val pixelSample = extractSafePixelSample(bytes)
            val baseReport = engine.analyzeBytes(
                bytes = bytes,
                fileName = fileName,
                declaredMime = declaredMime,
                contentUri = uri.toString(),
                sourceMode = sourceMode,
                pixelSample = pixelSample,
                onProgress = onProgress
            )
            val finalReport = if (wasTruncated && baseReport.riskLevel == ImageRiskLevel.LOW_RISK) {
                baseReport.copy(
                    riskLevel = ImageRiskLevel.INCONCLUSIVE,
                    calibratedScore = 0.50,
                    summary = "Scan inconclusive: file exceeded 15 MB inspection cap; tail bytes were not analyzed.",
                    recommendations = listOf(
                        "Large files capped at 15 MB cannot be verified completely and are marked unverified.",
                        "Confirm file authenticity before opening."
                    )
                )
            } else baseReport

            persistReport(finalReport, notifyIfRisky = notifyIfRisky)
        }
    }

    suspend fun scanFileBuffer(
        file: File,
        displayName: String,
        declaredMime: String,
        sourceMode: ImageScanSourceMode,
        notifyIfRisky: Boolean = false,
        onProgress: ((ImageScanProgress) -> Unit)? = null
    ): Result<ImageThreatReport> = withContext(Dispatchers.IO) {
        runCatching {
            val (bytes, wasTruncated) = file.inputStream().use {
                readBoundedBytes(it, ImageThreatAnalysisEngine.MAX_SCAN_BYTES)
            }
            val pixelSample = extractSafePixelSample(bytes)
            val base = engine.analyzeBytes(
                bytes = bytes,
                fileName = displayName,
                declaredMime = declaredMime,
                contentUri = Uri.fromFile(file).toString(),
                sourceMode = sourceMode,
                pixelSample = pixelSample,
                onProgress = onProgress
            )
            val finalReport = if (wasTruncated && base.riskLevel == ImageRiskLevel.LOW_RISK) {
                base.copy(
                    riskLevel = ImageRiskLevel.INCONCLUSIVE,
                    calibratedScore = 0.50,
                    summary = "Pre-download scan inconclusive: file exceeded 15 MB cap; full tail could not be checked."
                )
            } else base
            persistReport(finalReport, notifyIfRisky = notifyIfRisky)
        }
    }

    suspend fun scanExistingBytesForTest(
        bytes: ByteArray,
        fileName: String,
        declaredMime: String,
        sourceMode: ImageScanSourceMode
    ): ImageThreatReport = withContext(Dispatchers.IO) {
        val report = engine.analyzeBytes(
            bytes = bytes,
            fileName = fileName,
            declaredMime = declaredMime,
            contentUri = "memory://$fileName",
            sourceMode = sourceMode
        )
        persistReport(report, notifyIfRisky = false)
    }

    suspend fun setQuarantined(reportId: Long, quarantined: Boolean, reason: String? = null) =
        withContext(Dispatchers.IO) {
            val existing = reportDao.getById(reportId) ?: return@withContext
            val effectiveReason = if (quarantined) {
                reason ?: "Quarantined for review (${existing.riskLevel})"
            } else null
            reportDao.setQuarantined(reportId, quarantined, effectiveReason)

            if (existing.scanHistoryId > 0L) {
                val history = scanHistoryDao.getById(existing.scanHistoryId)
                if (history != null) {
                    val newAction = if (quarantined) ProtectionAction.QUARANTINED.name else ProtectionAction.ALLOWED.name
                    scanHistoryDao.insert(
                        history.copy(
                            isQuarantined = quarantined,
                            protectionAction = newAction,
                            userFeedback = if (quarantined) "Quarantined by user" else "Restored from quarantine"
                        )
                    )
                }
            }
        }

    suspend fun acknowledgeWarning(reportId: Long) = withContext(Dispatchers.IO) {
        reportDao.acknowledgeWarning(reportId)
    }

    suspend fun deleteReportOnly(reportId: Long) = withContext(Dispatchers.IO) {
        val existing = reportDao.getById(reportId) ?: return@withContext
        reportDao.deleteById(reportId)
        if (existing.scanHistoryId > 0L) {
            scanHistoryDao.deleteById(existing.scanHistoryId)
        }
    }

    /**
     * Copies a verified pre-download temp buffer into the public Downloads/ShieldGuard directory
     * only after explicit user confirmation.
     */
    suspend fun saveVerifiedDownloadToPublicStorage(
        tempFile: File,
        displayName: String,
        mimeType: String
    ): Result<Uri> = withContext(Dispatchers.IO) {
        runCatching {
            val safeName = displayName.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "download.bin" }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                    put(MediaStore.Downloads.MIME_TYPE, mimeType.ifBlank { "application/octet-stream" })
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/ShieldGuard")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val resolver = context.contentResolver
                val destUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: error("Could not create MediaStore download entry.")
                resolver.openOutputStream(destUri)?.use { out ->
                    tempFile.inputStream().use { input -> input.copyTo(out) }
                } ?: error("Could not write to download destination.")
                values.clear()
                values.put(MediaStore.Downloads.IS_PENDING, 0)
                resolver.update(destUri, values, null, null)
                destUri
            } else {
                @Suppress("DEPRECATION")
                val dir = File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    "ShieldGuard"
                ).apply { mkdirs() }
                val dest = File(dir, safeName)
                tempFile.copyTo(dest, overwrite = true)
                Uri.fromFile(dest)
            }
        }
    }

    suspend fun getRecentImageUrisFromMediaStore(limit: Int = 20): List<Uri> = withContext(Dispatchers.IO) {
        val result = ArrayList<Uri>()
        val projection = arrayOf(MediaStore.Images.Media._ID, MediaStore.Images.Media.DATE_ADDED)
        runCatching {
            context.contentResolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                projection,
                null,
                null,
                "${MediaStore.Images.Media.DATE_ADDED} DESC"
            )?.use { cursor ->
                val idCol = cursor.getColumnIndexOrThrow(MediaStore.Images.Media._ID)
                while (cursor.moveToNext() && result.size < limit) {
                    val id = cursor.getLong(idCol)
                    result.add(Uri.withAppendedPath(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id.toString()))
                }
            }
        }
        result
    }

    suspend fun scanMediaStoreRecent(limit: Int = 12): Int = withContext(Dispatchers.IO) {
        val uris = getRecentImageUrisFromMediaStore(limit)
        var newlyScanned = 0
        for (uri in uris) {
            val res = scanUri(uri, ImageScanSourceMode.MEDIASTORE_POST_DOWNLOAD, notifyIfRisky = true)
            if (res.isSuccess) newlyScanned++
        }
        newlyScanned
    }

    private suspend fun persistInconclusive(
        fileName: String,
        declaredMime: String,
        uriString: String,
        sourceMode: ImageScanSourceMode,
        reason: String
    ): ImageThreatReport {
        val hash = MalwareSignatureChecker.sha256Hex("$uriString|$fileName|$reason".toByteArray())
        val report = ImageThreatReport(
            sha256Hash = hash,
            contentUri = uriString,
            fileName = fileName,
            declaredMime = declaredMime,
            detectedMagicMime = "unknown",
            sizeBytes = 0L,
            sourceMode = sourceMode,
            riskLevel = ImageRiskLevel.INCONCLUSIVE,
            calibratedScore = 0.50,
            mlProbability = 0.50,
            modelVersion = "img-lr-v1.0",
            modelAlgorithm = "12-Feature Structural/Stego L2 Logistic Regression",
            summary = reason,
            recommendations = listOf(
                "Unreadable files are never labeled safe.",
                "Re-grant file access or verify the original source."
            ),
            findings = listOf(
                ImageCheckFinding(1, "Stream Access", ImageCheckSeverity.INCONCLUSIVE, reason)
            ),
            metrics = ImageThreatMetrics(0.0, 0.0, 0, 0.0, 0.0, 0.0, 0.0, 0, false)
        )
        return persistReport(report, notifyIfRisky = false)
    }

    private suspend fun persistReport(report: ImageThreatReport, notifyIfRisky: Boolean): ImageThreatReport {
        val existing = reportDao.findByHash(report.sha256Hash)
        val riskCat = when (report.riskLevel) {
            ImageRiskLevel.LOW_RISK -> RiskCategory.LOWER_RISK
            ImageRiskLevel.INCONCLUSIVE -> RiskCategory.UNCERTAIN
            ImageRiskLevel.MEDIUM_RISK -> RiskCategory.UNCERTAIN
            ImageRiskLevel.HIGH_RISK -> RiskCategory.HIGH_RISK
        }
        val isQuarantined = existing?.isQuarantined ?: report.isQuarantined
        val action = when {
            isQuarantined -> ProtectionAction.QUARANTINED
            report.riskLevel == ImageRiskLevel.HIGH_RISK -> ProtectionAction.WARNED
            report.riskLevel == ImageRiskLevel.MEDIUM_RISK -> ProtectionAction.WARNED
            report.riskLevel == ImageRiskLevel.INCONCLUSIVE -> ProtectionAction.WARNED
            else -> ProtectionAction.ALLOWED
        }

        val indicators = report.findings
            .filter { it.severity != ImageCheckSeverity.PASS }
            .map { "${it.stageName}: ${it.summary}" }
            .ifEmpty { listOf("All implemented checks completed with no suspicious indicators.") }

        val historyId = if (existing != null && existing.scanHistoryId > 0L) {
            val prev = scanHistoryDao.getById(existing.scanHistoryId)
            if (prev != null) {
                scanHistoryDao.insert(
                    prev.copy(
                        sourceLabel = "${report.fileName} (${report.sourceMode.badge})",
                        analyzedPreview = report.summary,
                        predictionLabel = report.riskLevel.label,
                        calibratedScore = report.calibratedScore,
                        riskCategory = riskCat.name,
                        protectionAction = action.name,
                        indicatorsJoined = indicators.joinToString("||"),
                        recommendationsJoined = report.recommendations.joinToString("||"),
                        timestampMillis = report.scannedAtMillis,
                        isQuarantined = isQuarantined
                    )
                )
                prev.id
            } else insertHistoryRow(report, riskCat, action, indicators, isQuarantined)
        } else {
            insertHistoryRow(report, riskCat, action, indicators, isQuarantined)
        }

        val entity = report.toEntity(
            id = existing?.id ?: 0L,
            scanHistoryId = historyId,
            isQuarantined = isQuarantined,
            warningAcknowledged = existing?.warningAcknowledged ?: report.warningAcknowledged,
            quarantineReason = existing?.quarantineReason ?: report.quarantineReason
        )
        val savedId = reportDao.upsert(entity)
        val saved = entity.copy(id = savedId).toDomain()

        if (notifyIfRisky && saved.riskLevel != ImageRiskLevel.LOW_RISK && existing == null) {
            val title = "${saved.riskLevel.label}: Image Threat Scanner"
            val body = "${saved.fileName} (${saved.sourceMode.badge}) — ${saved.summary}"
            NotificationHelper.showImageThreatAlert(
                context = context,
                notificationId = (saved.id.toInt() + 50000),
                title = title,
                body = body,
                reportId = saved.id
            )
        }
        return saved
    }

    private suspend fun insertHistoryRow(
        report: ImageThreatReport,
        riskCat: RiskCategory,
        action: ProtectionAction,
        indicators: List<String>,
        isQuarantined: Boolean
    ): Long {
        return scanHistoryDao.insert(
            ScanHistoryEntity(
                module = DetectionModule.IMAGE_THREAT.name,
                sourceLabel = "${report.fileName} (${report.sourceMode.badge})",
                analyzedPreview = report.summary,
                predictionLabel = report.riskLevel.label,
                calibratedScore = report.calibratedScore,
                riskCategory = riskCat.name,
                protectionAction = action.name,
                modelVersion = report.modelVersion,
                modelAlgorithm = report.modelAlgorithm,
                indicatorsJoined = indicators.joinToString("||"),
                recommendationsJoined = report.recommendations.joinToString("||"),
                timestampMillis = report.scannedAtMillis,
                isQuarantined = isQuarantined
            )
        )
    }

    private fun readBoundedBytes(stream: InputStream, maxBytes: Int): Pair<ByteArray, Boolean> {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16384)
        var total = 0
        var truncated = false
        while (true) {
            val read = stream.read(buf)
            if (read <= 0) break
            val remaining = maxBytes - total
            if (remaining <= 0) {
                truncated = true
                break
            }
            val toWrite = minOf(read, remaining)
            out.write(buf, 0, toWrite)
            total += toWrite
            if (toWrite < read) {
                truncated = true
                break
            }
        }
        return out.toByteArray() to truncated
    }

    /**
     * Safely decodes a heavily downsampled pixel strip purely for statistical LSB sampling.
     * Never fails scan if decoder rejects malformed/non-image bytes.
     */
    private fun extractSafePixelSample(bytes: ByteArray): ByteArray? = runCatching {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, minOf(bytes.size, 4 * 1024 * 1024), bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val maxDim = maxOf(bounds.outWidth, bounds.outHeight)
        var sampleSize = 1
        while (maxDim / sampleSize > 128) sampleSize *= 2
        val opts = BitmapFactory.Options().apply { inSampleSize = sampleSize }
        val bmp = BitmapFactory.decodeByteArray(bytes, 0, minOf(bytes.size, 4 * 1024 * 1024), opts)
            ?: return null
        val pixels = IntArray(minOf(bmp.width * bmp.height, 1400))
        val out = ByteArray(pixels.size * 3)
        var outIdx = 0
        var count = 0
        outer@ for (y in 0 until bmp.height) {
            for (x in 0 until bmp.width) {
                if (count >= pixels.size) break@outer
                val c = bmp.getPixel(x, y)
                out[outIdx++] = ((c shr 16) and 0xFF).toByte()
                out[outIdx++] = ((c shr 8) and 0xFF).toByte()
                out[outIdx++] = (c and 0xFF).toByte()
                count++
            }
        }
        bmp.recycle()
        out.copyOf(outIdx)
    }.getOrNull()

    private fun queryDisplayName(uri: Uri): String? = runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }.getOrNull()

    private fun guessMimeFromName(name: String): String {
        val lower = name.lowercase()
        return when {
            lower.endsWith(".png") -> "image/png"
            lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> "image/jpeg"
            lower.endsWith(".gif") -> "image/gif"
            lower.endsWith(".webp") -> "image/webp"
            lower.endsWith(".bmp") -> "image/bmp"
            else -> "application/octet-stream"
        }
    }

    private fun ImageThreatReport.toEntity(
        id: Long,
        scanHistoryId: Long,
        isQuarantined: Boolean,
        warningAcknowledged: Boolean,
        quarantineReason: String?
    ): ImageThreatReportEntity {
        val arr = JSONArray()
        for (f in findings) {
            arr.put(
                JSONObject()
                    .put("stageIndex", f.stageIndex)
                    .put("stageName", f.stageName)
                    .put("severity", f.severity.name)
                    .put("summary", f.summary)
                    .put("evidenceDetail", f.evidenceDetail)
            )
        }
        return ImageThreatReportEntity(
            id = id,
            sha256Hash = sha256Hash,
            contentUri = contentUri,
            fileName = fileName,
            declaredMime = declaredMime,
            detectedMagicMime = detectedMagicMime,
            sizeBytes = sizeBytes,
            sourceMode = sourceMode.name,
            riskLevel = riskLevel.name,
            calibratedScore = calibratedScore,
            mlProbability = mlProbability,
            modelVersion = modelVersion,
            modelAlgorithm = modelAlgorithm,
            summary = summary,
            recommendationsJoined = recommendations.joinToString("\n"),
            findingsJson = arr.toString(),
            globalEntropyBits = metrics.globalEntropyBits,
            tailEntropyBits = metrics.tailEntropyBits,
            trailingBytes = metrics.trailingBytes,
            trailingRatio = metrics.trailingRatio,
            lsbChiSquareScore = metrics.lsbChiSquareScore,
            lsbOneRatio = metrics.lsbOneRatio,
            metadataAnomalyScore = metrics.metadataAnomalyScore,
            embeddedPayloadHits = metrics.embeddedPayloadHits,
            signatureMatch = metrics.signatureMatch,
            isQuarantined = isQuarantined,
            warningAcknowledged = warningAcknowledged,
            quarantineReason = quarantineReason,
            scannedAtMillis = scannedAtMillis,
            scanHistoryId = scanHistoryId
        )
    }

    private fun ImageThreatReportEntity.toDomain(): ImageThreatReport {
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
            id = id,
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
            calibratedScore = calibratedScore,
            mlProbability = mlProbability,
            modelVersion = modelVersion,
            modelAlgorithm = modelAlgorithm,
            summary = summary,
            recommendations = recommendationsJoined.lines().filter { it.isNotBlank() },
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
