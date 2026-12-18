package com.example.media

import android.content.ContentResolver
import android.graphics.Bitmap
import android.net.Uri
import com.example.domain.model.QrFinding
import com.example.engine.ProtectionEngine
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import kotlinx.coroutines.tasks.await
import java.io.Closeable

class MediaQrEngine(
    private val protectionEngine: ProtectionEngine
) : Closeable {

    private val scanner by lazy {
        val options = BarcodeScannerOptions.Builder()
            .setBarcodeFormats(
                Barcode.FORMAT_QR_CODE,
                Barcode.FORMAT_DATA_MATRIX,
                Barcode.FORMAT_AZTEC,
                Barcode.FORMAT_PDF417
            )
            .build()
        BarcodeScanning.getClient(options)
    }

    suspend fun scanBitmap(bitmap: Bitmap): List<QrFinding> {
        return try {
            val image = InputImage.fromBitmap(bitmap, 0)
            val barcodes = scanner.process(image).await()
            barcodes.mapNotNull { barcode ->
                val raw = barcode.rawValue?.trim()?.takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                analyzeRawQrPayload(raw, barcodeTypeLabel(barcode.valueType), protectionEngine)
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    suspend fun scanUri(contentResolver: ContentResolver, uri: Uri): List<QrFinding> {
        val bitmap = MediaOcrEngine.decodeSampledBitmap(contentResolver, uri, maxDimension = 1600)
            ?: return emptyList()
        return try {
            scanBitmap(bitmap)
        } finally {
            bitmap.recycle()
        }
    }

    override fun close() {
        runCatching { scanner.close() }
    }

    companion object {
        private val suspiciousUpiNoteRegex = Regex(
            """(?i)\b(refund|cashback|receive|prize|lottery|reward|kyc|unlock|verify|bonus|claim)\b"""
        )
        private val shortenedHostSet = setOf(
            "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "shorturl.at", "is.gd", "ow.ly"
        )

        fun analyzeRawQrPayload(
            rawValue: String,
            valueTypeLabel: String,
            protectionEngine: ProtectionEngine
        ): QrFinding {
            val trimmed = rawValue.trim()
            val isUpi = trimmed.startsWith("upi://", ignoreCase = true)
            val isUrl = trimmed.startsWith("http://", ignoreCase = true) ||
                trimmed.startsWith("https://", ignoreCase = true) ||
                trimmed.startsWith("www.", ignoreCase = true)

            if (isUpi) {
                val parsed = runCatching { Uri.parse(trimmed) }.getOrNull()
                val pa = parsed?.getQueryParameter("pa")
                val pn = parsed?.getQueryParameter("pn")
                val am = parsed?.getQueryParameter("am")
                val tn = parsed?.getQueryParameter("tn").orEmpty()
                val mc = parsed?.getQueryParameter("mc")

                var risk = 0.25
                val warnings = mutableListOf<String>()
                if (pa.isNullOrBlank()) {
                    risk += 0.35
                    warnings.add("Missing payee UPI ID (pa)")
                }
                if (suspiciousUpiNoteRegex.containsMatchIn(tn) || suspiciousUpiNoteRegex.containsMatchIn(pn.orEmpty())) {
                    risk += 0.45
                    warnings.add("Payment QR mentions cashback/refund/claim — scanning a UPI QR sends money, it never receives funds")
                }
                if (!am.isNullOrBlank()) {
                    risk += 0.15
                    warnings.add("Pre-filled payment amount: $am")
                }
                if (mc.isNullOrBlank()) {
                    risk += 0.10
                    warnings.add("Unverified personal payee (no merchant code)")
                }
                if (warnings.isEmpty()) {
                    warnings.add("UPI payment QR detected — verify payee identity before approving any PIN entry")
                }

                return QrFinding(
                    rawValue = trimmed.take(400),
                    valueType = "UPI_PAYMENT",
                    isUpi = true,
                    isUrl = false,
                    upiPayeeVpa = pa,
                    upiPayeeName = pn,
                    upiAmount = am,
                    riskScore = risk.coerceIn(0.0, 1.0),
                    warning = warnings.joinToString("; ")
                )
            }

            if (isUrl) {
                val assessment = protectionEngine.assessUrl(trimmed)
                val host = assessment.sourceLabel.lowercase()
                val isShortened = shortenedHostSet.any { host == it || host.endsWith(".$it") }
                val score = (assessment.calibratedScore + if (isShortened) 0.18 else 0.0).coerceIn(0.0, 1.0)
                val warn = buildString {
                    append(assessment.predictionLabel)
                    if (isShortened) append(" • Shortened URL hides true destination")
                    else if (score >= 0.5) append(" • Do not open blindly")
                    else append(" • Verify domain before opening manually")
                }
                return QrFinding(
                    rawValue = trimmed.take(400),
                    valueType = "URL",
                    isUpi = false,
                    isUrl = true,
                    riskScore = score,
                    warning = warn
                )
            }

            return QrFinding(
                rawValue = trimmed.take(400),
                valueType = valueTypeLabel,
                isUpi = false,
                isUrl = false,
                riskScore = 0.05,
                warning = "Non-URL QR payload detected"
            )
        }

        private fun barcodeTypeLabel(valueType: Int): String = when (valueType) {
            Barcode.TYPE_URL -> "URL"
            Barcode.TYPE_PHONE -> "PHONE"
            Barcode.TYPE_SMS -> "SMS"
            Barcode.TYPE_EMAIL -> "EMAIL"
            Barcode.TYPE_WIFI -> "WIFI"
            Barcode.TYPE_CONTACT_INFO -> "CONTACT"
            else -> "TEXT"
        }
    }
}
