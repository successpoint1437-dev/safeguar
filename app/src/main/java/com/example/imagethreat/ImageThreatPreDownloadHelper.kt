package com.example.imagethreat

import android.content.Context
import android.webkit.URLUtil
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.TimeUnit

/**
 * Isolated pre-download fetcher used strictly by ShieldGuard's own Secure In-App Browser
 * WebView DownloadListener. Downloads into private app cache up to MAX_SCAN_BYTES so the
 * 8-stage Image Threat Scanner inspects the bytes BEFORE any file is written to public storage.
 */
object ImageThreatPreDownloadHelper {
    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    data class StagedDownload(
        val tempFile: File,
        val fileName: String,
        val mimeType: String,
        val truncated: Boolean
    )

    suspend fun downloadToIsolatedCache(
        context: Context,
        url: String,
        contentDisposition: String?,
        mimeType: String?
    ): Result<StagedDownload> = withContext(Dispatchers.IO) {
        runCatching {
            require(url.startsWith("https://", ignoreCase = true) || url.startsWith("http://", ignoreCase = true)) {
                "Unsupported download scheme"
            }
            val safeDir = File(context.cacheDir, "image_threat_tmp").apply { mkdirs() }
            val guessedName = URLUtil.guessFileName(url, contentDisposition, mimeType)
                .replace(Regex("[^a-zA-Z0-9._-]"), "_")
                .ifBlank { "download_${System.currentTimeMillis()}.bin" }
            val tempFile = File(safeDir, "${System.currentTimeMillis()}_$guessedName")

            val req = Request.Builder().url(url).get().build()
            var truncated = false
            var resolvedMime = mimeType ?: "application/octet-stream"

            httpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) error("Download failed (HTTP ${resp.code})")
                resp.header("Content-Type")?.substringBefore(';')?.trim()?.takeIf { it.isNotBlank() }?.let {
                    resolvedMime = it
                }
                val body = resp.body ?: error("Empty download response")
                body.byteStream().use { input ->
                    FileOutputStream(tempFile).use { out ->
                        val buf = ByteArray(16384)
                        var total = 0
                        while (true) {
                            val read = input.read(buf)
                            if (read <= 0) break
                            val remaining = ImageThreatAnalysisEngine.MAX_SCAN_BYTES - total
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
                    }
                }
            }
            StagedDownload(tempFile, guessedName, resolvedMime, truncated)
        }
    }
}
