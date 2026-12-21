package com.example.imagethreat

import android.content.ContentValues
import android.content.Context
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import com.example.data.remote.CloudSyncRepository
import com.example.data.repository.ShieldGuardRepository
import com.example.domain.model.AssessmentResult
import com.example.domain.model.CloudIdGenerator
import com.example.domain.model.DetectionModule
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.services.NotificationHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream

/**
 * Firestore-backed repository for Module 5 (Image Threat & Steganography Scanner).
 * Stores ONLY forensic metrics, hashes, and classification metadata in Cloud Firestore —
 * never uploads raw personal image bytes.
 */
class ImageThreatRepository(
    private val context: Context,
    private val engine: ImageThreatAnalysisEngine,
    private val shieldGuardRepository: ShieldGuardRepository? = null,
    private val cloudSyncProvider: () -> CloudSyncRepository? = { null }
) {
    private val _reports = MutableStateFlow<List<ImageThreatReport>>(emptyList())
    val reportsFlow: Flow<List<ImageThreatReport>> = _reports.asStateFlow()

    val quarantinedFlow: Flow<List<ImageThreatReport>> = _reports.map { rows ->
        rows.filter { it.isQuarantined }
    }

    fun applyRemoteReports(remote: List<ImageThreatReport>) {
        _reports.value = remote.sortedByDescending { it.scannedAtMillis }
    }

    fun resetOnSignOut() {
        _reports.value = emptyList()
    }

    suspend fun getReportById(id: Long): ImageThreatReport? = withContext(Dispatchers.IO) {
        _reports.value.firstOrNull { it.id == id }
    }

    suspend fun restoreByScanHistoryId(scanHistoryId: Long) {
        val affected = _reports.value.filter { it.scanHistoryId == scanHistoryId }
        _reports.update { list ->
            list.map {
                if (it.scanHistoryId == scanHistoryId) it.copy(isQuarantined = false, quarantineReason = null)
                else it
            }
        }
        affected.forEach { report ->
            syncIfSignedIn {
                saveImageThreatReport(report.copy(isQuarantined = false, quarantineReason = null))
            }
        }
    }

    suspend fun deleteByScanHistoryId(scanHistoryId: Long) {
        val removed = _reports.value.filter { it.scanHistoryId == scanHistoryId }
        _reports.update { list -> list.filterNot { it.scanHistoryId == scanHistoryId } }
        removed.forEach { r -> syncIfSignedIn { deleteImageThreatReport(r.id) } }
    }

    suspend fun clearAll() {
        val existing = _reports.value
        _reports.value = emptyList()
        existing.forEach { r -> syncIfSignedIn { deleteImageThreatReport(r.id) } }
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
            val existing = _reports.value.firstOrNull { it.id == reportId } ?: return@withContext
            val effectiveReason = if (quarantined) {
                reason ?: "Quarantined for review (${existing.riskLevel.label})"
            } else null
            val updated = existing.copy(isQuarantined = quarantined, quarantineReason = effectiveReason)
            _reports.update { list -> list.map { if (it.id == reportId) updated else it } }
            syncIfSignedIn { saveImageThreatReport(updated) }

            val repo = shieldGuardRepository
            if (repo != null && existing.scanHistoryId > 0L) {
                val history = repo.getAssessmentById(existing.scanHistoryId)
                if (history != null) {
                    repo.upsertSharedHistory(
                        history.copy(
                            isQuarantined = quarantined,
                            protectionAction = if (quarantined) ProtectionAction.QUARANTINED else ProtectionAction.ALLOWED,
                            userFeedback = if (quarantined) "Quarantined by user" else "Restored from quarantine"
                        )
                    )
                }
            }
        }

    suspend fun acknowledgeWarning(reportId: Long) = withContext(Dispatchers.IO) {
        val existing = _reports.value.firstOrNull { it.id == reportId } ?: return@withContext
        val updated = existing.copy(warningAcknowledged = true)
        _reports.update { list -> list.map { if (it.id == reportId) updated else it } }
        syncIfSignedIn { saveImageThreatReport(updated) }
    }

    suspend fun deleteReportOnly(reportId: Long) = withContext(Dispatchers.IO) {
        val existing = _reports.value.firstOrNull { it.id == reportId } ?: return@withContext
        _reports.update { list -> list.filterNot { it.id == reportId } }
        syncIfSignedIn { deleteImageThreatReport(reportId) }
        if (existing.scanHistoryId > 0L) {
            shieldGuardRepository?.deleteSharedHistoryById(existing.scanHistoryId)
        }
    }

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
        val existing = _reports.value.firstOrNull { it.sha256Hash == report.sha256Hash }
        val riskCat = when (report.riskLevel) {
            ImageRiskLevel.LOW_RISK -> RiskCategory.LOWER_RISK
            ImageRiskLevel.INCONCLUSIVE -> RiskCategory.UNCERTAIN
            ImageRiskLevel.MEDIUM_RISK -> RiskCategory.UNCERTAIN
            ImageRiskLevel.HIGH_RISK -> RiskCategory.HIGH_RISK
        }
        val isQuarantined = existing?.isQuarantined ?: report.isQuarantined
        val action = when {
            isQuarantined -> ProtectionAction.QUARANTINED
            report.riskLevel != ImageRiskLevel.LOW_RISK -> ProtectionAction.WARNED
            else -> ProtectionAction.ALLOWED
        }

        val indicators = report.findings
            .filter { it.severity != ImageCheckSeverity.PASS }
            .map { "${it.stageName}: ${it.summary}" }
            .ifEmpty { listOf("All implemented checks completed with no suspicious indicators.") }

        val historyId = shieldGuardRepository?.upsertSharedHistory(
            AssessmentResult(
                id = existing?.scanHistoryId ?: 0L,
                module = DetectionModule.IMAGE_THREAT,
                sourceLabel = "${report.fileName} (${report.sourceMode.badge})",
                analyzedPreview = report.summary,
                predictionLabel = report.riskLevel.label,
                calibratedScore = report.calibratedScore,
                riskCategory = riskCat,
                protectionAction = action,
                modelVersion = report.modelVersion,
                modelAlgorithm = report.modelAlgorithm,
                indicators = indicators,
                recommendations = report.recommendations,
                timestampMillis = report.scannedAtMillis,
                isQuarantined = isQuarantined
            )
        ) ?: 0L

        val saved = report.copy(
            id = existing?.id ?: CloudIdGenerator.nextId(),
            scanHistoryId = historyId,
            isQuarantined = isQuarantined,
            warningAcknowledged = existing?.warningAcknowledged ?: report.warningAcknowledged,
            quarantineReason = existing?.quarantineReason ?: report.quarantineReason
        )
        _reports.update { list ->
            (list.filterNot { it.id == saved.id } + saved)
                .sortedByDescending { it.scannedAtMillis }
        }
        syncIfSignedIn { saveImageThreatReport(saved) }

        if (notifyIfRisky && saved.riskLevel != ImageRiskLevel.LOW_RISK && existing == null) {
            NotificationHelper.showImageThreatAlert(
                context = context,
                notificationId = ((saved.id % 10000L).toInt() + 50000),
                title = "${saved.riskLevel.label}: Image Threat Scanner",
                body = "${saved.fileName} (${saved.sourceMode.badge}) — ${saved.summary}",
                reportId = saved.id
            )
        }
        return saved
    }

    private suspend fun syncIfSignedIn(action: suspend CloudSyncRepository.() -> Result<Unit>) {
        val sync = cloudSyncProvider() ?: return
        if (!sync.isSignedIn()) return
        sync.action()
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
}
