package com.example.imagethreat

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.Random
import java.util.zip.CRC32
import java.util.zip.Deflater

/**
 * Robolectric JVM verification suite for Module 5:
 * AI-Powered Real-Time Image Threat Detection & Steganography Scanner.
 *
 * Strictly malware-free: uses synthesized PNG/JPEG fixtures and harmless test markers (EICAR).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ImageThreatScannerTest {

    private lateinit var context: Context
    private lateinit var model: ImageThreatMlModel
    private lateinit var engine: ImageThreatAnalysisEngine

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        model = ImageThreatMlModel.fromAssets(context)
        engine = ImageThreatAnalysisEngine(model)
    }

    @Test
    fun `normal valid PNG is classified LOW RISK with zero payload hits`() {
        val rgb = ByteArray(16 * 16 * 3) { idx ->
            // Smooth quantized gradient with natural low-variance LSB distribution
            ((idx * 4) and 0xFE).toByte()
        }
        val png = buildValidPng(16, 16, rgb)
        val report = engine.analyzeBytes(
            bytes = png,
            fileName = "family_photo.png",
            declaredMime = "image/png",
            contentUri = "content://test/normal.png",
            sourceMode = ImageScanSourceMode.MANUAL_DEEP_SCAN,
            pixelSample = rgb
        )

        assertEquals("image/png", report.detectedMagicMime)
        assertEquals(0, report.metrics.embeddedPayloadHits)
        assertEquals(0, report.metrics.trailingBytes)
        assertFalse(report.metrics.signatureMatch)
        assertTrue(
            "Expected LOW_RISK or INCONCLUSIVE, got ${report.riskLevel} (ml=${report.mlProbability})",
            report.riskLevel == ImageRiskLevel.LOW_RISK
        )
        assertTrue(report.summary.contains("cannot prove", ignoreCase = true))
    }

    @Test
    fun `invalid corrupted and truncated image is never labeled LOW RISK`() {
        // Truncated JPEG missing EOI marker
        val truncatedJpeg = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(),
            0x00, 0x10, 'J'.code.toByte(), 'F'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(),
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00
        )
        val report = engine.analyzeBytes(
            bytes = truncatedJpeg,
            fileName = "broken.jpg",
            declaredMime = "image/jpeg",
            contentUri = "content://test/broken.jpg",
            sourceMode = ImageScanSourceMode.MANUAL_DEEP_SCAN
        )
        assertTrue(
            "Corrupted image must never be LOW_RISK, got ${report.riskLevel}",
            report.riskLevel != ImageRiskLevel.LOW_RISK
        )

        // Empty file must be INCONCLUSIVE
        val emptyReport = engine.analyzeBytes(
            bytes = ByteArray(0),
            fileName = "empty.png",
            declaredMime = "image/png",
            contentUri = "content://test/empty.png",
            sourceMode = ImageScanSourceMode.MANUAL_DEEP_SCAN
        )
        assertEquals(ImageRiskLevel.INCONCLUSIVE, emptyReport.riskLevel)
    }

    @Test
    fun `unusual double extension and spoofed magic header trigger HIGH RISK`() {
        val fakeExeBytes = "MZ\u0090\u0000\u0003\u0000\u0000\u0000harmless-test-header".toByteArray(Charsets.ISO_8859_1)
        val report = engine.analyzeBytes(
            bytes = fakeExeBytes,
            fileName = "receipt.jpg.exe",
            declaredMime = "image/jpeg",
            contentUri = "content://test/receipt.jpg.exe",
            sourceMode = ImageScanSourceMode.MANUAL_DEEP_SCAN
        )
        assertEquals("application/x-dosexec", report.detectedMagicMime)
        assertEquals(ImageRiskLevel.HIGH_RISK, report.riskLevel)
        assertTrue(report.isHighRiskGated)
        assertTrue(
            report.findings.any { it.stageIndex == 1 && it.severity == ImageCheckSeverity.CRITICAL }
        )
    }

    @Test
    fun `test steganography PNG with synthetic LSB noise and trailing data triggers indicators`() {
        val rng = Random(7)
        val rgb = ByteArray(32 * 32 * 3) { idx ->
            val base = (idx * 2) and 0xFE
            (base or rng.nextInt(2)).toByte()
        }
        val trailing = ByteArray(256) { rng.nextInt(256).toByte() }
        val stegoPng = buildValidPng(32, 32, rgb, trailing = trailing)

        val report = engine.analyzeBytes(
            bytes = stegoPng,
            fileName = "stego_sample.png",
            declaredMime = "image/png",
            contentUri = "content://test/stego.png",
            sourceMode = ImageScanSourceMode.SHARE_INTENT,
            pixelSample = rgb
        )
        assertEquals(256, report.metrics.trailingBytes)
        assertTrue("LSB uniformity should be elevated", report.metrics.lsbChiSquareScore > 0.45)
        assertTrue(
            "Stego test sample must not be labeled LOW_RISK (got ${report.riskLevel})",
            report.riskLevel != ImageRiskLevel.LOW_RISK
        )
    }

    @Test
    fun `safe embedded non-executable ZIP header and script comment are detected without execution`() {
        val rgb = ByteArray(16 * 16 * 3) { idx -> ((idx * 4) and 0xFE).toByte() }
        val benignZipTail = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00) +
            "harmless-non-executable-test-archive-data".repeat(3).toByteArray(Charsets.ISO_8859_1)
        val commentChunk = "Comment\u0000<script>console.log('harmless-test')</script>".toByteArray(Charsets.ISO_8859_1)
        val png = buildValidPng(16, 16, rgb, extraChunk = "tEXt" to commentChunk, trailing = benignZipTail)

        val report = engine.analyzeBytes(
            bytes = png,
            fileName = "polyglot_test.png",
            declaredMime = "image/png",
            contentUri = "content://test/polyglot.png",
            sourceMode = ImageScanSourceMode.IN_APP_BROWSER_PRE_DOWNLOAD,
            pixelSample = rgb
        )
        assertTrue("Expected embedded payload hit", report.metrics.embeddedPayloadHits >= 1)
        assertTrue("Expected metadata anomaly score > 0", report.metrics.metadataAnomalyScore >= 0.5)
        assertTrue(report.riskLevel == ImageRiskLevel.MEDIUM_RISK || report.riskLevel == ImageRiskLevel.HIGH_RISK)
    }

    @Test
    fun `harmless EICAR test signature triggers HIGH RISK and quarantine gate`() {
        val rgb = ByteArray(16 * 16 * 3) { idx -> ((idx * 4) and 0xFE).toByte() }
        val eicar = MalwareSignatureChecker.EICAR_TEST_STRING.toByteArray(Charsets.ISO_8859_1)
        val png = buildValidPng(16, 16, rgb, trailing = eicar)

        val report = engine.analyzeBytes(
            bytes = png,
            fileName = "eicar_harmless_test.png",
            declaredMime = "image/png",
            contentUri = "content://test/eicar.png",
            sourceMode = ImageScanSourceMode.MEDIASTORE_POST_DOWNLOAD,
            pixelSample = rgb
        )
        assertTrue(report.metrics.signatureMatch)
        assertEquals(ImageRiskLevel.HIGH_RISK, report.riskLevel)
        assertTrue(report.isHighRiskGated)
        assertNotNull(report.findings.firstOrNull { it.stageIndex == 7 && it.severity == ImageCheckSeverity.CRITICAL })
    }

    @Test
    fun `evaluation report asset loads all 5 ML models including image_threat`() {
        val engineText = com.example.ml.OnDeviceMlEngine.fromAssets(context)
        val keys = engineText.evaluationSnapshots.map { it.moduleKey }.toSet()
        assertTrue("Expected sms model", "sms" in keys)
        assertTrue("Expected url model", "url" in keys)
        assertTrue("Expected email model", "email" in keys)
        assertTrue("Expected call_transcript model", "call_transcript" in keys)
        assertTrue("Expected image_threat model", "image_threat" in keys)
        val imgMetrics = engineText.evaluationSnapshots.first { it.moduleKey == "image_threat" }
        assertTrue(imgMetrics.testSamples >= 100)
        assertTrue(imgMetrics.f1Score > 0.7)
    }

    @Test
    fun `camera capture scan mode preserves source metadata during analysis`() {
        val rgb = ByteArray(16 * 16 * 3) { idx -> ((idx * 4) and 0xFE).toByte() }
        val png = buildValidPng(16, 16, rgb)
        val report = engine.analyzeBytes(
            bytes = png,
            fileName = "camera_capture.png",
            declaredMime = "image/png",
            contentUri = "content://test/camera_capture.png",
            sourceMode = ImageScanSourceMode.CAMERA_CAPTURE,
            pixelSample = rgb
        )
        assertEquals(ImageScanSourceMode.CAMERA_CAPTURE, report.sourceMode)
        assertEquals("Camera Scan", report.sourceMode.badge)
        assertEquals("image/png", report.detectedMagicMime)
    }

    private fun buildValidPng(
        width: Int,
        height: Int,
        rgb: ByteArray,
        extraChunk: Pair<String, ByteArray>? = null,
        trailing: ByteArray = ByteArray(0)
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A))

        val ihdr = ByteBuffer.allocate(13)
            .putInt(width)
            .putInt(height)
            .put(8.toByte())
            .put(2.toByte()) // RGB
            .put(0.toByte())
            .put(0.toByte())
            .put(0.toByte())
            .array()
        writePngChunk(out, "IHDR", ihdr)

        if (extraChunk != null) {
            writePngChunk(out, extraChunk.first, extraChunk.second)
        }

        val rawRows = ByteArrayOutputStream()
        val stride = width * 3
        for (y in 0 until height) {
            rawRows.write(0)
            rawRows.write(rgb, y * stride, stride)
        }
        val deflater = Deflater()
        deflater.setInput(rawRows.toByteArray())
        deflater.finish()
        val compBuf = ByteArray(rawRows.size() + 256)
        val compLen = deflater.deflate(compBuf)
        deflater.end()
        writePngChunk(out, "IDAT", compBuf.copyOfRange(0, compLen))

        writePngChunk(out, "IEND", ByteArray(0))
        if (trailing.isNotEmpty()) out.write(trailing)
        return out.toByteArray()
    }

    private fun writePngChunk(out: ByteArrayOutputStream, type: String, data: ByteArray) {
        val typeBytes = type.toByteArray(Charsets.ISO_8859_1)
        out.write(ByteBuffer.allocate(4).putInt(data.size).array())
        out.write(typeBytes)
        out.write(data)
        val crc = CRC32().apply {
            update(typeBytes)
            update(data)
        }.value
        out.write(ByteBuffer.allocate(4).putInt(crc.toInt()).array())
    }
}
