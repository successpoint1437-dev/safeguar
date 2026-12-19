package com.example.imagethreat

import java.security.MessageDigest
import java.util.Locale
import java.util.zip.CRC32
import kotlin.math.abs
import kotlin.math.ln

/**
 * Modular, non-executing 8-stage image threat & steganography indicator analysis engine.
 * Every analyzer operates strictly on bounded byte arrays in memory and NEVER invokes
 * native execution or extracts embedded payloads.
 */
object MagicByteInspector {
    fun detectMime(bytes: ByteArray): String {
        if (bytes.size >= 8 &&
            bytes[0] == 0x89.toByte() && bytes[1] == 0x50.toByte() &&
            bytes[2] == 0x4E.toByte() && bytes[3] == 0x47.toByte() &&
            bytes[4] == 0x0D.toByte() && bytes[5] == 0x0A.toByte() &&
            bytes[6] == 0x1A.toByte() && bytes[7] == 0x0A.toByte()
        ) return "image/png"

        if (bytes.size >= 3 &&
            bytes[0] == 0xFF.toByte() && bytes[1] == 0xD8.toByte() && bytes[2] == 0xFF.toByte()
        ) return "image/jpeg"

        if (bytes.size >= 6) {
            val head6 = bytes.copyOfRange(0, 6).toString(Charsets.ISO_8859_1)
            if (head6 == "GIF87a" || head6 == "GIF89a") return "image/gif"
        }

        if (bytes.size >= 12) {
            val riff = bytes.copyOfRange(0, 4).toString(Charsets.ISO_8859_1)
            val webp = bytes.copyOfRange(8, 12).toString(Charsets.ISO_8859_1)
            if (riff == "RIFF" && webp == "WEBP") return "image/webp"
        }

        if (bytes.size >= 2 && bytes[0] == 0x42.toByte() && bytes[1] == 0x4D.toByte()) {
            return "image/bmp"
        }

        val prefix = bytes.copyOfRange(0, minOf(bytes.size, 32)).toString(Charsets.ISO_8859_1)
        return when {
            prefix.startsWith("%PDF") -> "application/pdf"
            bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte() &&
                bytes[2] == 0x03.toByte() && bytes[3] == 0x04.toByte() -> "application/zip"
            prefix.startsWith("Rar!") -> "application/x-rar-compressed"
            bytes.size >= 4 && bytes[0] == 0x7F.toByte() && bytes[1] == 0x45.toByte() &&
                bytes[2] == 0x4C.toByte() && bytes[3] == 0x46.toByte() -> "application/x-elf"
            prefix.startsWith("MZ") -> "application/x-dosexec"
            prefix.startsWith("dex\n") -> "application/x-dex"
            prefix.trimStart().startsWith("<!DOCTYPE html", ignoreCase = true) ||
                prefix.trimStart().startsWith("<html", ignoreCase = true) ||
                prefix.trimStart().startsWith("<script", ignoreCase = true) -> "text/html"
            prefix.startsWith("#!/") -> "text/x-shellscript"
            else -> "application/octet-stream"
        }
    }

    fun inspect(bytes: ByteArray, declaredMime: String): Pair<String, ImageCheckFinding> {
        val detected = detectMime(bytes)
        val isImageMagic = detected.startsWith("image/")
        val normalizedDeclared = declaredMime.lowercase(Locale.ROOT).replace("image/jpg", "image/jpeg")
        val severity = when {
            bytes.isEmpty() -> ImageCheckSeverity.INCONCLUSIVE
            !isImageMagic -> ImageCheckSeverity.CRITICAL
            normalizedDeclared.startsWith("image/") && normalizedDeclared != detected -> ImageCheckSeverity.WARNING
            else -> ImageCheckSeverity.PASS
        }
        val summary = when (severity) {
            ImageCheckSeverity.PASS -> "Header magic bytes match valid $detected format."
            ImageCheckSeverity.WARNING -> "Declared MIME ($declaredMime) differs from header signature ($detected)."
            ImageCheckSeverity.CRITICAL -> "File header is $detected, NOT a valid image format."
            ImageCheckSeverity.INCONCLUSIVE -> "Empty or unreadable header bytes."
            ImageCheckSeverity.INFO -> "Header inspected."
        }
        val hexPreview = bytes.take(8).joinToString(" ") { "%02X".format(it) }
        return detected to ImageCheckFinding(
            stageIndex = 3,
            stageName = "File Signature (Magic Bytes)",
            severity = severity,
            summary = summary,
            evidenceDetail = "Leading bytes: $hexPreview • Detected: $detected"
        )
    }
}

object FileTypeMimeValidator {
    private val suspiciousExts = setOf(
        ".exe", ".apk", ".dex", ".sh", ".bat", ".cmd", ".ps1",
        ".js", ".vbs", ".html", ".htm", ".php", ".py", ".jar"
    )
    private val imageExts = setOf(".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".heic", ".heif")
    private val bidiChars = setOf('\u202E', '\u202D', '\u202A', '\u202B', '\u200E', '\u200F')

    data class Result(
        val mimeExtMismatch: Boolean,
        val doubleOrSuspiciousExt: Boolean,
        val finding: ImageCheckFinding
    )

    fun validate(fileName: String, declaredMime: String, detectedMagicMime: String): Result {
        val lower = fileName.lowercase(Locale.ROOT)
        val dotParts = lower.split('.').filter { it.isNotEmpty() }
        val ext = if (lower.contains('.')) ".${lower.substringAfterLast('.')}" else ""

        val hasBidi = fileName.any { it in bidiChars }
        var doubleOrSuspicious = hasBidi
        if (dotParts.size >= 3) {
            val inner = ".${dotParts[dotParts.size - 2]}"
            val outer = ".${dotParts.last()}"
            if (outer in suspiciousExts || (outer in imageExts && inner in suspiciousExts)) {
                doubleOrSuspicious = true
            }
        } else if (ext in suspiciousExts) {
            doubleOrSuspicious = true
        }

        val normDeclared = declaredMime.lowercase(Locale.ROOT).replace("image/jpg", "image/jpeg")
        val mismatch = when {
            !detectedMagicMime.startsWith("image/") -> true
            normDeclared.startsWith("image/") && normDeclared != detectedMagicMime -> true
            (ext == ".jpg" || ext == ".jpeg") && detectedMagicMime != "image/jpeg" -> true
            ext == ".png" && detectedMagicMime != "image/png" -> true
            ext == ".gif" && detectedMagicMime != "image/gif" -> true
            ext == ".webp" && detectedMagicMime != "image/webp" -> true
            ext == ".bmp" && detectedMagicMime != "image/bmp" -> true
            else -> false
        }

        val severity = when {
            doubleOrSuspicious && mismatch -> ImageCheckSeverity.CRITICAL
            doubleOrSuspicious || (!detectedMagicMime.startsWith("image/")) -> ImageCheckSeverity.CRITICAL
            mismatch -> ImageCheckSeverity.WARNING
            else -> ImageCheckSeverity.PASS
        }
        val notes = buildList {
            if (hasBidi) add("Hidden Unicode direction-override character detected in filename.")
            if (doubleOrSuspicious && !hasBidi) add("Suspicious or double file extension detected ('$fileName').")
            if (mismatch) add("Extension/MIME ('$ext' / '$declaredMime') does not match detected magic type ('$detectedMagicMime').")
            if (isEmpty()) add("Extension '$ext' and MIME '$declaredMime' align with image header.")
        }
        return Result(
            mimeExtMismatch = mismatch,
            doubleOrSuspiciousExt = doubleOrSuspicious,
            finding = ImageCheckFinding(
                stageIndex = 1,
                stageName = "File Type & MIME Validation",
                severity = severity,
                summary = notes.first(),
                evidenceDetail = notes.joinToString(" ")
            )
        )
    }
}

object FileStructureValidator {
    data class Result(
        val isInvalid: Boolean,
        val trailingBytes: Int,
        val metadataBytes: ByteArray,
        val oversizedMetadata: Boolean,
        val crcError: Boolean,
        val finding: ImageCheckFinding
    )

    fun validate(bytes: ByteArray, magicMime: String): Result {
        if (bytes.size < 12) {
            return Result(
                isInvalid = true,
                trailingBytes = 0,
                metadataBytes = ByteArray(0),
                oversizedMetadata = false,
                crcError = false,
                finding = ImageCheckFinding(
                    stageIndex = 2,
                    stageName = "File Structure Validation",
                    severity = ImageCheckSeverity.INCONCLUSIVE,
                    summary = "File is too small (${bytes.size} bytes) to contain a valid image structure.",
                    evidenceDetail = "Minimum header size not met."
                )
            )
        }

        return when (magicMime) {
            "image/png" -> validatePng(bytes)
            "image/jpeg" -> validateJpeg(bytes)
            "image/gif" -> validateGif(bytes)
            "image/webp" -> validateWebp(bytes)
            "image/bmp" -> validateBmp(bytes)
            else -> Result(
                isInvalid = true,
                trailingBytes = 0,
                metadataBytes = ByteArray(0),
                oversizedMetadata = false,
                crcError = false,
                finding = ImageCheckFinding(
                    stageIndex = 2,
                    stageName = "File Structure Validation",
                    severity = ImageCheckSeverity.WARNING,
                    summary = "Unrecognized or non-image container structure ($magicMime).",
                    evidenceDetail = "Size: ${bytes.size} bytes."
                )
            )
        }
    }

    private fun validatePng(bytes: ByteArray): Result {
        var pos = 8
        var sawIhdr = false
        var crcBad = false
        var oversized = false
        val meta = ArrayList<Byte>()

        while (pos + 8 <= bytes.size) {
            val length = readUInt32BE(bytes, pos)
            if (length < 0) {
                return invalidResult("Negative/overflow PNG chunk length at offset $pos.", meta, oversized, crcBad)
            }
            val type = bytes.copyOfRange(pos + 4, pos + 8).toString(Charsets.ISO_8859_1)
            val dataStart = pos + 8
            val dataEnd = dataStart + length
            val endPos = dataEnd + 4
            if (dataEnd < 0 || endPos < 0 || endPos > bytes.size) {
                return invalidResult("Truncated PNG chunk '$type' at offset $pos.", meta, oversized, crcBad)
            }
            val expectedCrc = readUInt32BE(bytes, dataEnd).toLong() and 0xFFFFFFFFL
            val crc = CRC32().apply {
                update(bytes, pos + 4, 4 + length)
            }.value
            if (crc != expectedCrc) {
                crcBad = true
            }
            when (type) {
                "IHDR" -> sawIhdr = true
                "tEXt", "zTXt", "iTXt" -> {
                    if (length > 4096) oversized = true
                    val copyLen = minOf(length, 4096)
                    if (meta.size < 16384) {
                        for (k in dataStart until dataStart + copyLen) meta.add(bytes[k])
                    }
                }
                "IEND" -> {
                    val trailing = (bytes.size - endPos).coerceAtLeast(0)
                    val invalid = !sawIhdr || crcBad
                    val severity = when {
                        crcBad -> ImageCheckSeverity.WARNING
                        !sawIhdr -> ImageCheckSeverity.WARNING
                        trailing > 64 -> ImageCheckSeverity.WARNING
                        trailing > 12 -> ImageCheckSeverity.INFO
                        else -> ImageCheckSeverity.PASS
                    }
                    val summary = when {
                        crcBad -> "PNG chunk CRC-32 mismatch detected (possible tampering or corruption)."
                        !sawIhdr -> "PNG missing required IHDR chunk."
                        trailing > 64 -> "PNG has $trailing unexpected trailing bytes appended after IEND."
                        trailing > 12 -> "PNG has $trailing minor trailing bytes after IEND."
                        else -> "Valid PNG chunk structure ending cleanly at IEND."
                    }
                    return Result(
                        isInvalid = invalid,
                        trailingBytes = trailing,
                        metadataBytes = meta.toByteArray(),
                        oversizedMetadata = oversized,
                        crcError = crcBad,
                        finding = ImageCheckFinding(
                            stageIndex = 2,
                            stageName = "File Structure Validation",
                            severity = severity,
                            summary = summary,
                            evidenceDetail = "CRC valid: ${!crcBad} • Trailing bytes after IEND: $trailing • File size: ${bytes.size} B"
                        )
                    )
                }
            }
            pos = endPos
        }
        return invalidResult("PNG missing terminating IEND chunk (truncated or malformed).", meta, oversized, crcBad)
    }

    private fun validateJpeg(bytes: ByteArray): Result {
        var pos = 2
        var oversized = false
        val meta = ArrayList<Byte>()
        while (pos + 4 <= bytes.size) {
            if (bytes[pos] != 0xFF.toByte()) break
            val marker = bytes[pos + 1].toInt() and 0xFF
            if (marker == 0xDA) { // Start of Scan
                val eoiIdx = lastIndexOf(bytes, byteArrayOf(0xFF.toByte(), 0xD9.toByte()))
                if (eoiIdx < pos) {
                    return invalidResult("JPEG missing terminating EOI marker (FF D9).", meta, oversized, false)
                }
                val trailing = (bytes.size - (eoiIdx + 2)).coerceAtLeast(0)
                val severity = when {
                    trailing > 64 -> ImageCheckSeverity.WARNING
                    trailing > 12 -> ImageCheckSeverity.INFO
                    else -> ImageCheckSeverity.PASS
                }
                val summary = when {
                    trailing > 64 -> "JPEG has $trailing unexpected trailing bytes after EOI marker."
                    trailing > 12 -> "JPEG has $trailing minor trailing bytes after EOI."
                    else -> "Valid JPEG structure ending at EOI marker."
                }
                return Result(
                    isInvalid = false,
                    trailingBytes = trailing,
                    metadataBytes = meta.toByteArray(),
                    oversizedMetadata = oversized,
                    crcError = false,
                    finding = ImageCheckFinding(
                        stageIndex = 2,
                        stageName = "File Structure Validation",
                        severity = severity,
                        summary = summary,
                        evidenceDetail = "EOI offset: $eoiIdx • Trailing bytes: $trailing • File size: ${bytes.size} B"
                    )
                )
            }
            if (marker == 0xD9) {
                val trailing = (bytes.size - (pos + 2)).coerceAtLeast(0)
                return Result(
                    isInvalid = false,
                    trailingBytes = trailing,
                    metadataBytes = meta.toByteArray(),
                    oversizedMetadata = oversized,
                    crcError = false,
                    finding = ImageCheckFinding(
                        stageIndex = 2,
                        stageName = "File Structure Validation",
                        severity = if (trailing > 64) ImageCheckSeverity.WARNING else ImageCheckSeverity.PASS,
                        summary = if (trailing > 64) "JPEG has $trailing trailing bytes after EOI." else "Valid JPEG structure.",
                        evidenceDetail = "Trailing bytes: $trailing"
                    )
                )
            }
            val segLen = readUInt16BE(bytes, pos + 2)
            if (segLen < 2 || pos + 2 + segLen > bytes.size) {
                return invalidResult("Malformed JPEG segment length at offset $pos.", meta, oversized, false)
            }
            if (marker == 0xE1 || marker == 0xE2 || marker == 0xFE) {
                if (segLen > 4096) oversized = true
                val end = minOf(pos + 2 + segLen, pos + 4096)
                if (meta.size < 16384) {
                    for (k in pos + 4 until end) meta.add(bytes[k])
                }
            }
            pos += 2 + segLen
        }
        val fallbackEoi = lastIndexOf(bytes, byteArrayOf(0xFF.toByte(), 0xD9.toByte()))
        if (fallbackEoi < 2) {
            return invalidResult("JPEG appears truncated or missing EOI marker.", meta, oversized, false)
        }
        val trailing = (bytes.size - (fallbackEoi + 2)).coerceAtLeast(0)
        return Result(
            isInvalid = false,
            trailingBytes = trailing,
            metadataBytes = meta.toByteArray(),
            oversizedMetadata = oversized,
            crcError = false,
            finding = ImageCheckFinding(
                stageIndex = 2,
                stageName = "File Structure Validation",
                severity = if (trailing > 64) ImageCheckSeverity.WARNING else ImageCheckSeverity.INFO,
                summary = if (trailing > 64) "JPEG contains $trailing trailing bytes after EOI." else "JPEG EOI found via fallback scan.",
                evidenceDetail = "Trailing bytes: $trailing"
            )
        )
    }

    private fun validateGif(bytes: ByteArray): Result {
        val trailerIdx = bytes.indexOfLast { it == 0x3B.toByte() }
        if (trailerIdx < 10) {
            return invalidResult("GIF missing terminating trailer byte (0x3B).", emptyList(), false, false)
        }
        val trailing = (bytes.size - (trailerIdx + 1)).coerceAtLeast(0)
        val meta = bytes.copyOfRange(6, minOf(bytes.size, 512))
        return Result(
            isInvalid = false,
            trailingBytes = trailing,
            metadataBytes = meta,
            oversizedMetadata = false,
            crcError = false,
            finding = ImageCheckFinding(
                stageIndex = 2,
                stageName = "File Structure Validation",
                severity = if (trailing > 64) ImageCheckSeverity.WARNING else ImageCheckSeverity.PASS,
                summary = if (trailing > 64) "GIF has $trailing trailing bytes after trailer." else "Valid GIF structure ending at 0x3B.",
                evidenceDetail = "Trailing bytes: $trailing"
            )
        )
    }

    private fun validateWebp(bytes: ByteArray): Result {
        val declared = readUInt32LE(bytes, 4).toLong() and 0xFFFFFFFFL
        val expectedTotal = declared + 8L
        if (expectedTotal > bytes.size.toLong()) {
            return invalidResult("Truncated WebP RIFF container (expected $expectedTotal B, got ${bytes.size} B).", emptyList(), false, false)
        }
        val trailing = (bytes.size.toLong() - expectedTotal).coerceAtLeast(0L).toInt()
        return Result(
            isInvalid = false,
            trailingBytes = trailing,
            metadataBytes = ByteArray(0),
            oversizedMetadata = false,
            crcError = false,
            finding = ImageCheckFinding(
                stageIndex = 2,
                stageName = "File Structure Validation",
                severity = if (trailing > 64) ImageCheckSeverity.WARNING else ImageCheckSeverity.PASS,
                summary = if (trailing > 64) "WebP has $trailing trailing bytes past RIFF size." else "Valid WebP RIFF container.",
                evidenceDetail = "Declared: $expectedTotal B • Actual: ${bytes.size} B • Trailing: $trailing B"
            )
        )
    }

    private fun validateBmp(bytes: ByteArray): Result {
        val declared = readUInt32LE(bytes, 2).toLong() and 0xFFFFFFFFL
        if (declared < 14L || declared > bytes.size.toLong()) {
            return invalidResult("BMP declared file size ($declared B) inconsistent with actual size (${bytes.size} B).", emptyList(), false, false)
        }
        val trailing = (bytes.size.toLong() - declared).coerceAtLeast(0L).toInt()
        return Result(
            isInvalid = false,
            trailingBytes = trailing,
            metadataBytes = ByteArray(0),
            oversizedMetadata = false,
            crcError = false,
            finding = ImageCheckFinding(
                stageIndex = 2,
                stageName = "File Structure Validation",
                severity = if (trailing > 64) ImageCheckSeverity.WARNING else ImageCheckSeverity.PASS,
                summary = if (trailing > 64) "BMP has $trailing trailing bytes after declared size." else "Valid BMP header size.",
                evidenceDetail = "Declared: $declared B • Trailing: $trailing B"
            )
        )
    }

    private fun invalidResult(msg: String, meta: List<Byte>, oversized: Boolean, crcBad: Boolean): Result = Result(
        isInvalid = true,
        trailingBytes = 0,
        metadataBytes = meta.toByteArray(),
        oversizedMetadata = oversized,
        crcError = crcBad,
        finding = ImageCheckFinding(
            stageIndex = 2,
            stageName = "File Structure Validation",
            severity = ImageCheckSeverity.WARNING,
            summary = msg,
            evidenceDetail = "Invalid or incomplete image structure should be reviewed before opening."
        )
    )

    private fun readUInt16BE(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    private fun readUInt32BE(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or
            ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or
            (b[o + 3].toInt() and 0xFF)

    private fun readUInt32LE(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xFF) or
            ((b[o + 1].toInt() and 0xFF) shl 8) or
            ((b[o + 2].toInt() and 0xFF) shl 16) or
            ((b[o + 3].toInt() and 0xFF) shl 24)

    private fun lastIndexOf(haystack: ByteArray, needle: ByteArray): Int {
        for (i in haystack.size - needle.size downTo 0) {
            var match = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    match = false
                    break
                }
            }
            if (match) return i
        }
        return -1
    }
}

object MetadataAnalyzer {
    private val weightedKeywords = listOf(
        "<script" to 0.55,
        "javascript:" to 0.55,
        "powershell" to 0.55,
        "cmd.exe" to 0.55,
        "base64," to 0.40,
        "eval(" to 0.45,
        "wget " to 0.45,
        "curl " to 0.45,
        "http://" to 0.25,
        "https://" to 0.15
    )

    data class Result(val score: Double, val hits: List<String>, val finding: ImageCheckFinding)

    fun analyze(metadataBytes: ByteArray, oversizedMetadata: Boolean): Result {
        val text = metadataBytes.toString(Charsets.ISO_8859_1).lowercase(Locale.ROOT)
        var score = 0.0
        val hits = ArrayList<String>()
        for ((kw, weight) in weightedKeywords) {
            if (text.contains(kw)) {
                score += weight
                hits.add(kw.trim())
            }
        }
        if (oversizedMetadata) {
            score += 0.35
            hits.add("oversized metadata chunk (>4 KB)")
        }
        val capped = score.coerceIn(0.0, 1.0)
        val severity = when {
            capped >= 0.55 -> ImageCheckSeverity.CRITICAL
            capped >= 0.25 -> ImageCheckSeverity.WARNING
            hits.isNotEmpty() -> ImageCheckSeverity.INFO
            else -> ImageCheckSeverity.PASS
        }
        val summary = when {
            hits.isEmpty() -> "No suspicious scripts, commands, or oversized metadata chunks found."
            capped >= 0.55 -> "Suspicious executable/script markers detected in image metadata."
            else -> "Metadata contains items worth reviewing: ${hits.take(3).joinToString(", ")}."
        }
        return Result(
            score = capped,
            hits = hits,
            finding = ImageCheckFinding(
                stageIndex = 4,
                stageName = "Metadata & Chunk Analysis",
                severity = severity,
                summary = summary,
                evidenceDetail = "Inspected ${metadataBytes.size} metadata bytes • Anomaly score: ${"%.2f".format(capped)}"
            )
        )
    }
}

object SteganographyIndicatorDetector {
    data class Result(
        val globalEntropyBits: Double,
        val tailEntropyBits: Double,
        val lsbChiSquareScore: Double,
        val lsbOneRatio: Double,
        val finding: ImageCheckFinding
    )

    fun analyze(bytes: ByteArray, trailingBytes: Int, pixelSample: ByteArray? = null): Result {
        val globalSample = bytes.copyOfRange(0, minOf(bytes.size, 16384))
        val globalEnt = shannonEntropy(globalSample)
        val tailEnt = if (trailingBytes > 0) {
            val start = (bytes.size - trailingBytes).coerceAtLeast(0)
            shannonEntropy(bytes.copyOfRange(start, bytes.size))
        } else {
            0.0
        }

        val lsbSource = when {
            pixelSample != null && pixelSample.size >= 128 -> pixelSample.copyOfRange(0, minOf(pixelSample.size, 4096))
            bytes.size > 160 -> bytes.copyOfRange(32, minOf(bytes.size, 4128))
            else -> bytes
        }
        val (lsbScore, oneRatio) = lsbUniformityScore(lsbSource)

        val severity = when {
            trailingBytes > 64 && (tailEnt >= 6.8 || lsbScore >= 0.55) -> ImageCheckSeverity.WARNING
            trailingBytes > 64 || lsbScore >= 0.72 -> ImageCheckSeverity.WARNING
            lsbScore >= 0.55 || tailEnt >= 7.6 -> ImageCheckSeverity.INFO
            else -> ImageCheckSeverity.PASS
        }
        val summary = when {
            trailingBytes > 64 && tailEnt >= 6.8 ->
                "High-entropy trailing data ($trailingBytes B, ${"%.2f".format(tailEnt)} bits/byte) may indicate hidden payload."
            lsbScore >= 0.72 ->
                "Elevated LSB histogram uniformity (${"%.2f".format(lsbScore)}) — statistical indicator only; compressed/noisy photos can also score high."
            trailingBytes > 64 ->
                "Unexpected trailing bytes ($trailingBytes B) after image end marker require review."
            else ->
                "No strong steganography indicators in implemented entropy/LSB/trailing checks."
        }

        return Result(
            globalEntropyBits = globalEnt,
            tailEntropyBits = tailEnt,
            lsbChiSquareScore = lsbScore,
            lsbOneRatio = oneRatio,
            finding = ImageCheckFinding(
                stageIndex = 5,
                stageName = "Steganography Indicators",
                severity = severity,
                summary = summary,
                evidenceDetail = "Global entropy: ${"%.2f".format(globalEnt)}/8.0 • Tail entropy: ${"%.2f".format(tailEnt)}/8.0 • LSB score: ${"%.2f".format(lsbScore)} (1s=${"%.1f".format(oneRatio * 100)}%)"
            )
        )
    }

    fun shannonEntropy(data: ByteArray): Double {
        if (data.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (b in data) counts[b.toInt() and 0xFF]++
        val n = data.size.toDouble()
        var ent = 0.0
        for (c in counts) {
            if (c > 0) {
                val p = c / n
                ent -= p * (ln(p) / ln(2.0))
            }
        }
        return ent
    }

    fun lsbUniformityScore(sample: ByteArray): Pair<Double, Double> {
        if (sample.size < 128) return 0.0 to 0.0
        var ones = 0
        val freq = IntArray(256)
        for (b in sample) {
            val v = b.toInt() and 0xFF
            freq[v]++
            if ((v and 1) == 1) ones++
        }
        val p1 = ones.toDouble() / sample.size
        val balanceScore = (1.0 - abs(p1 - 0.5) * 20.0).coerceAtLeast(0.0)
        var chiSq = 0.0
        var activePairs = 0
        var k = 0
        while (k < 256) {
            val c0 = freq[k]
            val c1 = freq[k + 1]
            val total = c0 + c1
            if (total >= 6) {
                val expected = total / 2.0
                chiSq += ((c0 - expected) * (c0 - expected) + (c1 - expected) * (c1 - expected)) / expected
                activePairs++
            }
            k += 2
        }
        if (activePairs < 6) return 0.0 to p1
        val avgChi = chiSq / activePairs
        val povScore = ((2.2 - avgChi) / 2.2).coerceIn(0.0, 1.0)
        return (balanceScore * 0.4 + povScore * 0.6).coerceIn(0.0, 1.0) to p1
    }
}

object EmbeddedPayloadIdentifier {
    private val signatures = listOf(
        "ZIP Archive" to byteArrayOf(0x50, 0x4B, 0x03, 0x04),
        "RAR Archive" to byteArrayOf(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07),
        "7-Zip Archive" to byteArrayOf(0x37, 0x7A, 0xBC.toByte(), 0xAF.toByte(), 0x27, 0x1C),
        "Linux ELF Binary" to byteArrayOf(0x7F, 0x45, 0x4C, 0x46),
        "Windows PE/MZ Executable" to byteArrayOf(0x4D, 0x5A, 0x90.toByte(), 0x00),
        "Android DEX Bytecode" to "dex\n".toByteArray(Charsets.ISO_8859_1),
        "Embedded PDF Document" to "%PDF-".toByteArray(Charsets.ISO_8859_1),
        "HTML/JavaScript Tag" to "<script".toByteArray(Charsets.ISO_8859_1),
        "Shell Script Shebang" to "#!/bin/".toByteArray(Charsets.ISO_8859_1)
    )

    data class Result(val hits: List<String>, val finding: ImageCheckFinding)

    fun scan(bytes: ByteArray): Result {
        if (bytes.size <= 16) {
            return Result(
                emptyList(),
                ImageCheckFinding(
                    stageIndex = 6,
                    stageName = "Embedded Payload Scan",
                    severity = ImageCheckSeverity.PASS,
                    summary = "File too small for appended payloads."
                )
            )
        }
        val hits = ArrayList<String>()
        val scanStart = 16
        val scanEnd = minOf(bytes.size, 2 * 1024 * 1024) // bounded safe window
        for ((label, sig) in signatures) {
            if (containsBytes(bytes, sig, scanStart, scanEnd)) {
                hits.add(label)
            }
        }
        val severity = when {
            hits.any { it.contains("Executable") || it.contains("ELF") || it.contains("DEX") || it.contains("Shell") } ->
                ImageCheckSeverity.CRITICAL
            hits.isNotEmpty() -> ImageCheckSeverity.WARNING
            else -> ImageCheckSeverity.PASS
        }
        val summary = if (hits.isEmpty()) {
            "No embedded archive, executable, or script signatures detected."
        } else {
            "Detected ${hits.size} embedded payload signature(s): ${hits.joinToString(", ")}."
        }
        return Result(
            hits = hits,
            finding = ImageCheckFinding(
                stageIndex = 6,
                stageName = "Embedded Payload Scan",
                severity = severity,
                summary = summary,
                evidenceDetail = "Scanned safely without extracting or executing content."
            )
        )
    }

    private fun containsBytes(haystack: ByteArray, needle: ByteArray, start: Int, end: Int): Boolean {
        val limit = end - needle.size
        if (limit < start) return false
        for (i in start..limit) {
            var ok = true
            for (j in needle.indices) {
                val h = haystack[i + j]
                val n = needle[j]
                if (h != n) {
                    // Case-insensitive only for ASCII letters in <script
                    if (needle.size == 7 && (h.toInt() or 0x20) == (n.toInt() or 0x20) &&
                        n.toInt() in 65..122
                    ) continue
                    ok = false
                    break
                }
            }
            if (ok) return true
        }
        return false
    }
}

object MalwareSignatureChecker {
    // Standard harmless EICAR anti-malware test file string (strictly benign research marker).
    const val EICAR_TEST_STRING =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"

    // Harmless test SHA-256 hashes (EICAR exact file hash)
    private val knownTestHashes = mapOf(
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" to "EICAR Standard Harmless Test File",
        "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267" to "EICAR Standard Harmless Test File (CRLF)"
    )

    data class Result(val matched: Boolean, val matchName: String?, val finding: ImageCheckFinding)

    fun check(bytes: ByteArray, sha256Hex: String): Result {
        val hashHit = knownTestHashes[sha256Hex.lowercase(Locale.ROOT)]
        if (hashHit != null) {
            return Result(
                matched = true,
                matchName = hashHit,
                finding = ImageCheckFinding(
                    stageIndex = 7,
                    stageName = "Known Signature Check",
                    severity = ImageCheckSeverity.CRITICAL,
                    summary = "Exact SHA-256 match for $hashHit.",
                    evidenceDetail = "SHA-256: ${sha256Hex.take(16)}… (local harmless signature database)"
                )
            )
        }
        val contentAscii = bytes.copyOfRange(0, minOf(bytes.size, 2 * 1024 * 1024)).toString(Charsets.ISO_8859_1)
        if (contentAscii.contains(EICAR_TEST_STRING)) {
            return Result(
                matched = true,
                matchName = "Embedded EICAR Test Marker",
                finding = ImageCheckFinding(
                    stageIndex = 7,
                    stageName = "Known Signature Check",
                    severity = ImageCheckSeverity.CRITICAL,
                    summary = "Embedded harmless EICAR test signature detected inside image bytes.",
                    evidenceDetail = "Safe verification marker triggered signature alert."
                )
            )
        }
        return Result(
            matched = false,
            matchName = null,
            finding = ImageCheckFinding(
                stageIndex = 7,
                stageName = "Known Signature Check",
                severity = ImageCheckSeverity.PASS,
                summary = "No match in local test signature database.",
                evidenceDetail = "SHA-256: ${sha256Hex.take(16)}… • Note: Local hash DB cannot detect unknown zero-day threats."
            )
        )
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }
}

class ImageThreatAnalysisEngine(
    private val mlModel: ImageThreatMlModel
) {
    companion object {
        const val MAX_SCAN_BYTES = 15 * 1024 * 1024 // 15 MB bounded safe memory cap
    }

    fun analyzeBytes(
        bytes: ByteArray,
        fileName: String,
        declaredMime: String,
        contentUri: String,
        sourceMode: ImageScanSourceMode,
        pixelSample: ByteArray? = null,
        onProgress: ((ImageScanProgress) -> Unit)? = null
    ): ImageThreatReport {
        val sha256 = MalwareSignatureChecker.sha256Hex(bytes)

        if (bytes.isEmpty()) {
            return ImageThreatReport(
                sha256Hash = sha256,
                contentUri = contentUri,
                fileName = sanitizeFileName(fileName),
                declaredMime = declaredMime,
                detectedMagicMime = "unknown",
                sizeBytes = 0L,
                sourceMode = sourceMode,
                riskLevel = ImageRiskLevel.INCONCLUSIVE,
                calibratedScore = 0.50,
                mlProbability = 0.50,
                modelVersion = mlModel.modelVersion,
                modelAlgorithm = mlModel.algorithm,
                summary = "Scan inconclusive: file is empty or unreadable.",
                recommendations = listOf(
                    "Do not assume this file is safe — unreadable files remain unverified.",
                    "Verify the file source before attempting to open it."
                ),
                findings = listOf(
                    ImageCheckFinding(
                        stageIndex = 1,
                        stageName = "Stream Read",
                        severity = ImageCheckSeverity.INCONCLUSIVE,
                        summary = "No bytes available to inspect."
                    )
                ),
                metrics = ImageThreatMetrics(0.0, 0.0, 0, 0.0, 0.0, 0.0, 0.0, 0, false)
            )
        }

        // Stage 3 magic bytes first internally so Stage 1 & 2 can compare accurately
        onProgress?.invoke(ImageScanProgress(1, 8, "Validating file type & MIME", 0.125f))
        val (magicMime, magicFinding) = MagicByteInspector.inspect(bytes, declaredMime)
        val typeRes = FileTypeMimeValidator.validate(fileName, declaredMime, magicMime)

        onProgress?.invoke(ImageScanProgress(2, 8, "Inspecting image container structure", 0.25f))
        val structRes = FileStructureValidator.validate(bytes, magicMime)

        onProgress?.invoke(ImageScanProgress(3, 8, "Checking magic-byte signature", 0.375f))
        // magicFinding already computed

        onProgress?.invoke(ImageScanProgress(4, 8, "Analyzing EXIF & text metadata", 0.50f))
        val metaRes = MetadataAnalyzer.analyze(structRes.metadataBytes, structRes.oversizedMetadata)

        onProgress?.invoke(ImageScanProgress(5, 8, "Detecting steganography indicators", 0.625f))
        val stegoRes = SteganographyIndicatorDetector.analyze(bytes, structRes.trailingBytes, pixelSample)

        onProgress?.invoke(ImageScanProgress(6, 8, "Scanning for embedded payloads", 0.75f))
        val payloadRes = EmbeddedPayloadIdentifier.scan(bytes)

        onProgress?.invoke(ImageScanProgress(7, 8, "Checking known test signatures", 0.875f))
        val sigRes = MalwareSignatureChecker.check(bytes, sha256)

        onProgress?.invoke(ImageScanProgress(8, 8, "Running ML risk classification", 1.0f))
        val trailingRatio = (structRes.trailingBytes.toDouble() / bytes.size.coerceAtLeast(1)).coerceIn(0.0, 1.0)
        val features = doubleArrayOf(
            if (typeRes.mimeExtMismatch) 1.0 else 0.0,
            if (typeRes.doubleOrSuspiciousExt) 1.0 else 0.0,
            if (structRes.isInvalid) 1.0 else 0.0,
            trailingRatio,
            if (structRes.trailingBytes > 64) 1.0 else 0.0,
            (stegoRes.globalEntropyBits / 8.0).coerceIn(0.0, 1.0),
            (stegoRes.tailEntropyBits / 8.0).coerceIn(0.0, 1.0),
            stegoRes.lsbChiSquareScore.coerceIn(0.0, 1.0),
            metaRes.score.coerceIn(0.0, 1.0),
            (payloadRes.hits.size / 3.0).coerceIn(0.0, 1.0),
            if (sigRes.matched) 1.0 else 0.0,
            if (structRes.oversizedMetadata) 1.0 else 0.0
        )
        val mlProb = mlModel.predictProbability(features)

        val findingsOrdered = listOf(
            typeRes.finding,
            structRes.finding,
            magicFinding,
            metaRes.finding,
            stegoRes.finding,
            payloadRes.finding,
            sigRes.finding
        )

        val criticalCount = findingsOrdered.count { it.severity == ImageCheckSeverity.CRITICAL }
        val warningCount = findingsOrdered.count { it.severity == ImageCheckSeverity.WARNING }
        val inconclusiveCount = findingsOrdered.count { it.severity == ImageCheckSeverity.INCONCLUSIVE }

        val riskLevel = when {
            sigRes.matched -> ImageRiskLevel.HIGH_RISK
            criticalCount >= 1 && (payloadRes.hits.isNotEmpty() || !magicMime.startsWith("image/") || typeRes.doubleOrSuspiciousExt) ->
                ImageRiskLevel.HIGH_RISK
            criticalCount >= 2 -> ImageRiskLevel.HIGH_RISK
            warningCount >= 2 || criticalCount == 1 -> ImageRiskLevel.MEDIUM_RISK
            mlProb >= 0.72 && (structRes.trailingBytes > 12 || metaRes.hits.isNotEmpty() || structRes.isInvalid) ->
                ImageRiskLevel.MEDIUM_RISK
            warningCount == 1 -> ImageRiskLevel.MEDIUM_RISK
            inconclusiveCount > 0 -> ImageRiskLevel.INCONCLUSIVE
            structRes.isInvalid -> ImageRiskLevel.INCONCLUSIVE
            mlModel.isInUncertaintyBand(mlProb) -> ImageRiskLevel.INCONCLUSIVE
            mlProb >= 0.58 -> ImageRiskLevel.MEDIUM_RISK
            else -> ImageRiskLevel.LOW_RISK
        }

        val calibratedScore = when (riskLevel) {
            ImageRiskLevel.HIGH_RISK -> maxOf(mlProb, 0.85)
            ImageRiskLevel.MEDIUM_RISK -> mlProb.coerceIn(0.45, 0.82)
            ImageRiskLevel.INCONCLUSIVE -> mlProb.coerceIn(0.35, 0.58)
            ImageRiskLevel.LOW_RISK -> minOf(mlProb, 0.34)
        }

        val mlSeverity = when (riskLevel) {
            ImageRiskLevel.HIGH_RISK -> ImageCheckSeverity.CRITICAL
            ImageRiskLevel.MEDIUM_RISK -> ImageCheckSeverity.WARNING
            ImageRiskLevel.INCONCLUSIVE -> ImageCheckSeverity.INCONCLUSIVE
            ImageRiskLevel.LOW_RISK -> ImageCheckSeverity.PASS
        }
        val mlFinding = ImageCheckFinding(
            stageIndex = 8,
            stageName = "ML Risk Classification",
            severity = mlSeverity,
            summary = "ML risk probability: ${(mlProb * 100).toInt()}% (${mlModel.modelVersion}). " + when (riskLevel) {
                ImageRiskLevel.INCONCLUSIVE -> "Uncertain band — marked unverified rather than safe."
                ImageRiskLevel.HIGH_RISK -> "Strong combined evidence of dangerous or spoofed content."
                ImageRiskLevel.MEDIUM_RISK -> "Unusual indicators detected; review before opening."
                ImageRiskLevel.LOW_RISK -> "No suspicious indicators found in implemented checks."
            },
            evidenceDetail = "Model: ${mlModel.algorithm} • Benchmark corpus only; never guarantees 100% safety."
        )

        val summary = when (riskLevel) {
            ImageRiskLevel.HIGH_RISK ->
                "High-risk content detected (${criticalCount} critical finding${if (criticalCount == 1) "" else "s"}). Do NOT open until reviewed."
            ImageRiskLevel.MEDIUM_RISK ->
                "Suspicious or unusual indicators detected ($warningCount warning${if (warningCount == 1) "" else "s"}). Review details carefully."
            ImageRiskLevel.INCONCLUSIVE ->
                "Inconclusive scan — file could not be verified safely. Treat as unverified rather than safe."
            ImageRiskLevel.LOW_RISK ->
                "No suspicious indicators found in the implemented checks. (Automated scans cannot prove any file 100% safe.)"
        }

        val recommendations = when (riskLevel) {
            ImageRiskLevel.HIGH_RISK -> listOf(
                "Do NOT open, execute, or forward this file.",
                "Quarantine this record inside ShieldGuard for safe review.",
                "Use Safe Delete only if you recognize this file is unwanted."
            )
            ImageRiskLevel.MEDIUM_RISK -> listOf(
                "Avoid opening this file in external viewers until you verify the sender.",
                "Inspect the Metadata, Structure, and Steganography findings below.",
                "Note: Heuristics and LSB scores can occasionally flag heavily compressed photos."
            )
            ImageRiskLevel.INCONCLUSIVE -> listOf(
                "Do not assume this file is safe — incomplete or ambiguous signals require caution.",
                "Confirm the sender through a separate trusted channel."
            )
            ImageRiskLevel.LOW_RISK -> listOf(
                "No suspicious indicators were found in the implemented checks.",
                "Remain cautious with unexpected files from unknown senders."
            )
        }

        return ImageThreatReport(
            sha256Hash = sha256,
            contentUri = contentUri,
            fileName = sanitizeFileName(fileName),
            declaredMime = declaredMime,
            detectedMagicMime = magicMime,
            sizeBytes = bytes.size.toLong(),
            sourceMode = sourceMode,
            riskLevel = riskLevel,
            calibratedScore = calibratedScore,
            mlProbability = mlProb,
            modelVersion = mlModel.modelVersion,
            modelAlgorithm = mlModel.algorithm,
            summary = summary,
            recommendations = recommendations,
            findings = findingsOrdered + mlFinding,
            metrics = ImageThreatMetrics(
                globalEntropyBits = stegoRes.globalEntropyBits,
                tailEntropyBits = stegoRes.tailEntropyBits,
                trailingBytes = structRes.trailingBytes,
                trailingRatio = trailingRatio,
                lsbChiSquareScore = stegoRes.lsbChiSquareScore,
                lsbOneRatio = stegoRes.lsbOneRatio,
                metadataAnomalyScore = metaRes.score,
                embeddedPayloadHits = payloadRes.hits.size,
                signatureMatch = sigRes.matched
            )
        )
    }

    private fun sanitizeFileName(raw: String): String {
        val cleaned = raw.replace(Regex("[\r\n\t\u202E\u202D\u202A\u202B\u200E\u200F]"), " ").trim()
        return cleaned.ifBlank { "unnamed_image" }.take(80)
    }
}
