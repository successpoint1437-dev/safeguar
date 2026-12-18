package com.example.media

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import kotlinx.coroutines.tasks.await
import java.io.Closeable

data class OcrExtractionResult(
    val fullText: String,
    val urls: List<String>,
    val phoneNumbers: List<String>,
    val upiIds: List<String>,
    val hasBankImpersonation: Boolean,
    val hasSensitiveInfoAsk: Boolean,
    val errorMessage: String? = null
)

class MediaOcrEngine : Closeable {
    private val recognizer by lazy {
        TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
    }

    suspend fun extractFromBitmap(bitmap: Bitmap): OcrExtractionResult {
        return try {
            val image = InputImage.fromBitmap(bitmap, 0)
            val visionText = recognizer.process(image).await()
            analyzeExtractedText(visionText.text)
        } catch (e: Exception) {
            OcrExtractionResult(
                fullText = "",
                urls = emptyList(),
                phoneNumbers = emptyList(),
                upiIds = emptyList(),
                hasBankImpersonation = false,
                hasSensitiveInfoAsk = false,
                errorMessage = e.localizedMessage ?: "OCR failed"
            )
        }
    }

    suspend fun extractFromUri(contentResolver: ContentResolver, uri: Uri): OcrExtractionResult {
        val bitmap = decodeSampledBitmap(contentResolver, uri, maxDimension = 1600)
            ?: return OcrExtractionResult(
                fullText = "",
                urls = emptyList(),
                phoneNumbers = emptyList(),
                upiIds = emptyList(),
                hasBankImpersonation = false,
                hasSensitiveInfoAsk = false,
                errorMessage = "Unable to decode image bitmap"
            )
        return try {
            extractFromBitmap(bitmap)
        } finally {
            bitmap.recycle()
        }
    }

    override fun close() {
        runCatching { recognizer.close() }
    }

    companion object {
        private val urlRegex = Regex(
            """(?:https?://|www\.)[^\s<>"'\)\]]+""",
            RegexOption.IGNORE_CASE
        )
        private val bareDomainRegex = Regex(
            """\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:xyz|top|icu|shop|online|click|link|cc|info|biz|in|com|org|net|co)\b(?:/[^\s<>"']*)?""",
            RegexOption.IGNORE_CASE
        )
        private val phoneRegex = Regex(
            """(?<!\d)(?:\+?91[\s-]?|\+?\d{1,3}[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)|(?<!\d)(?:\+?1[\s-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"""
        )
        private val upiIdRegex = Regex(
            """\b[a-zA-Z0-9._-]{2,64}@(?:ybl|ibl|axl|okicici|okhdfcbank|oksbi|okaxis|paytm|apl|upi|sbi|icici|hdfcbank|axisbank|kotak|fbl|jupiteraxis|sliceaxis|postbank|airtel|jio)\b""",
            RegexOption.IGNORE_CASE
        )
        private val bankImpersonationRegex = Regex(
            """(?i)\b(sbi|hdfc|icici|axis bank|kotak|pnb|bank of baroda|canara|paytm|phonepe|gpay|google pay|bhim|paypal|chase|wells fargo|rbi|npci|irs|income tax)\b"""
        )
        private val sensitiveAskRegex = Regex(
            """(?i)\b(otp|one time password|upi pin|mpin|pin|cvv|atm pin|passcode|password|ssn|aadhaar|pan number|kyc update|card number|seed phrase|remote access|anydesk|teamviewer)\b"""
        )

        fun analyzeExtractedText(rawText: String): OcrExtractionResult {
            val text = rawText.trim()
            if (text.isEmpty()) {
                return OcrExtractionResult(
                    fullText = "",
                    urls = emptyList(),
                    phoneNumbers = emptyList(),
                    upiIds = emptyList(),
                    hasBankImpersonation = false,
                    hasSensitiveInfoAsk = false
                )
            }

            val explicitUrls = urlRegex.findAll(text).map { it.value.trimEnd('.', ',', ';', ')') }.toList()
            val candidateDomains = if (explicitUrls.isEmpty()) {
                bareDomainRegex.findAll(text)
                    .map { it.value.trimEnd('.', ',', ';', ')') }
                    .filterNot { '@' in it || it.endsWith(".png", true) || it.endsWith(".jpg", true) }
                    .toList()
            } else {
                emptyList()
            }
            val urls = (explicitUrls + candidateDomains)
                .filterNot { text.contains(".$it") }
                .distinct()
                .take(12)

            val phones = phoneRegex.findAll(text)
                .map { it.value.trim() }
                .distinct()
                .take(10)
                .toList()

            val upiIds = upiIdRegex.findAll(text)
                .map { it.value.lowercase() }
                .distinct()
                .take(10)
                .toList()

            return OcrExtractionResult(
                fullText = text,
                urls = urls,
                phoneNumbers = phones,
                upiIds = upiIds,
                hasBankImpersonation = bankImpersonationRegex.containsMatchIn(text),
                hasSensitiveInfoAsk = sensitiveAskRegex.containsMatchIn(text)
            )
        }

        fun decodeSampledBitmap(
            contentResolver: ContentResolver,
            uri: Uri,
            maxDimension: Int = 1600
        ): Bitmap? {
            return runCatching {
                val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                contentResolver.openInputStream(uri)?.use { stream ->
                    BitmapFactory.decodeStream(stream, null, boundsOpts)
                }
                if (boundsOpts.outWidth <= 0 || boundsOpts.outHeight <= 0) return null

                var sampleSize = 1
                while (boundsOpts.outWidth / sampleSize > maxDimension || boundsOpts.outHeight / sampleSize > maxDimension) {
                    sampleSize *= 2
                }
                val decodeOpts = BitmapFactory.Options().apply {
                    inSampleSize = sampleSize
                    inPreferredConfig = Bitmap.Config.ARGB_8888
                }
                contentResolver.openInputStream(uri)?.use { stream ->
                    BitmapFactory.decodeStream(stream, null, decodeOpts)
                }
            }.getOrNull()
        }
    }
}
