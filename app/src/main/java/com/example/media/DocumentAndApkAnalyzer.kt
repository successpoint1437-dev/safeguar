package com.example.media

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.os.Build
import com.example.domain.model.ApkStaticReport
import com.example.domain.model.QrFinding
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

data class PdfAnalysisResult(
    val extractedText: String,
    val pageCount: Int,
    val qrFindings: List<QrFinding>,
    val errorMessage: String? = null
)

class DocumentAndApkAnalyzer(
    private val context: Context,
    private val ocrEngine: MediaOcrEngine,
    private val qrEngine: MediaQrEngine
) {
    private val highRiskPermissionSet = setOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.READ_CONTACTS",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.READ_PHONE_STATE"
    )

    /**
     * Renders up to the first [maxPages] pages of a PDF via Android's built-in PdfRenderer,
     * feeds rendered bitmaps into the shared ML Kit OCR and QR engines, and supplements with
     * bounded raw stream text scanning for selectable URLs/text.
     */
    suspend fun analyzePdf(uri: Uri, maxPages: Int = 4): PdfAnalysisResult {
        val textParts = mutableListOf<String>()
        val qrFindings = mutableListOf<QrFinding>()
        var pageCount = 0

        try {
            context.contentResolver.openFileDescriptor(uri, "r")?.use { pfd ->
                PdfRenderer(pfd).use { renderer ->
                    pageCount = renderer.pageCount
                    val pagesToScan = minOf(pageCount, maxPages)
                    for (i in 0 until pagesToScan) {
                        renderer.openPage(i).use { page ->
                            val scale = minOf(2.0f, 1400f / maxOf(page.width, page.height).coerceAtLeast(1))
                            val width = (page.width * scale).toInt().coerceIn(300, 1400)
                            val height = (page.height * scale).toInt().coerceIn(300, 1400)
                            val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
                            try {
                                bitmap.eraseColor(android.graphics.Color.WHITE)
                                page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                                val ocr = ocrEngine.extractFromBitmap(bitmap)
                                if (ocr.fullText.isNotBlank()) textParts.add(ocr.fullText)
                                qrFindings.addAll(qrEngine.scanBitmap(bitmap))
                            } finally {
                                bitmap.recycle()
                            }
                        }
                    }
                }
            }
        } catch (e: Exception) {
            // Fall through to raw text extraction if PdfRenderer rejects a malformed or encrypted PDF
            val fallback = extractPrintableStringsFromDocument(uri, maxBytes = 256 * 1024)
            return PdfAnalysisResult(
                extractedText = fallback,
                pageCount = pageCount,
                qrFindings = qrFindings,
                errorMessage = e.localizedMessage ?: "PDF could not be rendered (possibly encrypted or corrupted)"
            )
        }

        // Supplement with raw URL/URI annotations in PDF objects (e.g. clickable /URI links)
        val rawUrls = extractPdfEmbeddedUrls(uri)
        if (rawUrls.isNotEmpty()) {
            textParts.add("Embedded PDF Links:\n" + rawUrls.joinToString("\n"))
        }

        return PdfAnalysisResult(
            extractedText = textParts.joinToString("\n\n").trim(),
            pageCount = pageCount,
            qrFindings = qrFindings.distinctBy { it.rawValue }
        )
    }

    fun analyzePlainTextDocument(uri: Uri, maxBytes: Int = 128 * 1024): String {
        return extractPrintableStringsFromDocument(uri, maxBytes)
    }

    /**
     * Static APK inspection ONLY — never executes or installs the package.
     * Copies stream to a temporary cache file, inspects metadata, permissions, signatures,
     * and ZIP entries, and always deletes the temp file in `finally`.
     */
    fun analyzeApkStatic(uri: Uri, maxBytes: Long = 80L * 1024L * 1024L): ApkStaticReport? {
        val tempFile = File(context.cacheDir, "static_inspect_${System.nanoTime()}.apk")
        return try {
            var copied = 0L
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { output ->
                    val buf = ByteArray(16 * 1024)
                    while (copied < maxBytes) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        output.write(buf, 0, read)
                        copied += read
                    }
                }
            } ?: return null

            if (copied < 100L) return null

            val pm = context.packageManager
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                @Suppress("DEPRECATION")
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
            }
            val pkgInfo = pm.getPackageArchiveInfo(tempFile.absolutePath, flags)
            val perms = pkgInfo?.requestedPermissions?.toList().orEmpty()
            val highRisk = perms.filter { it in highRiskPermissionSet }

            var dexCount = 0
            var hasNativeLibs = false
            val suspiciousEntries = mutableListOf<String>()
            runCatching {
                ZipFile(tempFile).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val name = entries.nextElement().name
                        if (name.matches(Regex("""classes\d*\.dex"""))) dexCount++
                        if (name.startsWith("lib/")) hasNativeLibs = true
                        if (name.endsWith(".apk", true) || name.contains("payload", true) || name.contains("dropper", true)) {
                            suspiciousEntries.add(name.take(80))
                        }
                    }
                }
            }

            val sigSummary = extractSignatureSummary(pkgInfo)
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo?.longVersionCode ?: 0L
            } else {
                @Suppress("DEPRECATION")
                (pkgInfo?.versionCode ?: 0).toLong()
            }

            ApkStaticReport(
                packageName = pkgInfo?.packageName ?: "Unreadable Manifest",
                versionName = pkgInfo?.versionName ?: "unknown",
                versionCode = versionCode,
                minSdk = pkgInfo?.applicationInfo?.minSdkVersion ?: 0,
                targetSdk = pkgInfo?.applicationInfo?.targetSdkVersion ?: 0,
                requestedPermissions = perms,
                highRiskPermissions = highRisk,
                dexCount = dexCount,
                hasNativeLibs = hasNativeLibs,
                suspiciousEntries = suspiciousEntries.take(8),
                signatureSummary = sigSummary
            )
        } catch (_: Exception) {
            null
        } finally {
            runCatching { if (tempFile.exists()) tempFile.delete() }
        }
    }

    private fun extractSignatureSummary(pkgInfo: android.content.pm.PackageInfo?): String {
        if (pkgInfo == null) return "Unable to verify"
        return try {
            val sigBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.signatures?.firstOrNull()?.toByteArray()
            } ?: return "Unsigned / missing signature"
            val sha = MessageDigest.getInstance("SHA-256").digest(sigBytes)
                .take(6).joinToString(":") { "%02X".format(it) }
            "Signed (SHA-256 $sha…)"
        } catch (_: Exception) {
            "Unverified"
        }
    }

    private fun extractPdfEmbeddedUrls(uri: Uri): List<String> {
        val raw = extractPrintableStringsFromDocument(uri, maxBytes = 256 * 1024)
        val urlRegex = Regex("""https?://[^\s<>"'\)\]]+""", RegexOption.IGNORE_CASE)
        return urlRegex.findAll(raw).map { it.value.trimEnd(')', ']', '>', '.', ',') }.distinct().take(15).toList()
    }

    private fun extractPrintableStringsFromDocument(uri: Uri, maxBytes: Int): String {
        return runCatching {
            val bytes = context.contentResolver.openInputStream(uri)?.use { stream ->
                val out = ByteArray(maxBytes)
                var total = 0
                while (total < maxBytes) {
                    val read = stream.read(out, total, maxBytes - total)
                    if (read <= 0) break
                    total += read
                }
                out.copyOf(total)
            } ?: return ""
            val decoded = String(bytes, Charsets.UTF_8)
            decoded.replace(Regex("""[^\x09\x0A\x0D\x20-\x7E]"""), " ")
                .replace(Regex("""[ ]{2,}"""), " ")
                .take(12_000)
                .trim()
        }.getOrDefault("")
    }
}
