package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.MediaFindingEntity
import com.example.data.local.MediaScanQueueEntity
import com.example.data.local.ShieldGuardDatabase
import com.example.domain.model.ApkStaticReport
import com.example.domain.model.MediaDetectionCategory
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.SensitivityMode
import com.example.engine.ProtectionEngine
import com.example.media.CryptoRedactionHelper
import com.example.media.MediaOcrEngine
import com.example.media.MediaQrEngine
import com.example.media.ThreatIntelligenceAndClassifier
import com.example.ml.OnDeviceMlEngine
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class MediaSecurityTest {

    @Test
    fun ocrAnalysisExtractsUrlsPhonesUpiBankAndSensitiveKeywords() {
        val sample = """
            SBI Bank Alert: Your KYC update is pending!
            Call +91 9876543210 or pay Rs 10 to fraudcheck@ybl immediately.
            Visit https://fake-sbi-kyc.xyz/verify and enter your OTP and UPI PIN.
        """.trimIndent()

        val result = MediaOcrEngine.analyzeExtractedText(sample)
        assertTrue(result.urls.any { it.contains("fake-sbi-kyc.xyz") })
        assertTrue(result.phoneNumbers.isNotEmpty())
        assertTrue(result.upiIds.contains("fraudcheck@ybl"))
        assertTrue(result.hasBankImpersonation)
        assertTrue(result.hasSensitiveInfoAsk)
    }

    @Test
    fun ocrEmptyInputReturnsEmptySignals() {
        val result = MediaOcrEngine.analyzeExtractedText("   ")
        assertTrue(result.fullText.isEmpty())
        assertTrue(result.urls.isEmpty())
        assertTrue(result.upiIds.isEmpty())
        assertFalse(result.hasBankImpersonation)
        assertFalse(result.hasSensitiveInfoAsk)
    }

    @Test
    fun qrAnalysisFlagsSuspiciousCashbackUpiAndShortenedUrl() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val engine = ProtectionEngine(OnDeviceMlEngine.fromAssets(context))

        val upiQr = MediaQrEngine.analyzeRawQrPayload(
            rawValue = "upi://pay?pa=scammer@ybl&pn=Cashback%20Refund&am=4999&tn=Claim%20refund%20now",
            valueTypeLabel = "UPI_PAYMENT",
            protectionEngine = engine
        )
        assertTrue(upiQr.isUpi)
        assertEquals("scammer@ybl", upiQr.upiPayeeVpa)
        assertTrue("Expected elevated risk for cashback refund UPI QR", upiQr.riskScore >= 0.70)
        assertTrue(upiQr.warning.contains("sends money", ignoreCase = true))

        val urlQr = MediaQrEngine.analyzeRawQrPayload(
            rawValue = "https://bit.ly/free-reward-claim",
            valueTypeLabel = "URL",
            protectionEngine = engine
        )
        assertTrue(urlQr.isUrl)
        assertTrue(urlQr.warning.contains("Shortened", ignoreCase = true))
    }

    @Test
    fun classifierDetectsFakePaymentKycApkAndUnknownStates() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val ml = OnDeviceMlEngine.fromAssets(context)
        val protection = ProtectionEngine(ml)
        val classifier = ThreatIntelligenceAndClassifier(ml, protection)

        // Empty content must be UNKNOWN, never guaranteed safe
        val emptyEval = classifier.evaluateTextAndQr(
            MediaOcrEngine.analyzeExtractedText(""),
            emptyList(),
            SensitivityMode.BALANCED
        )
        assertEquals(MediaRiskClassification.UNKNOWN, emptyEval.classification)

        // Fake payment receipt with receive-money social engineering
        val fakeReceiptOcr = MediaOcrEngine.analyzeExtractedText(
            "Payment Successful! Rs 5000 sent to your account. Scan to receive cashback and approve PIN."
        )
        val fakeReceiptEval = classifier.evaluateTextAndQr(fakeReceiptOcr, emptyList(), SensitivityMode.BALANCED)
        assertEquals(MediaRiskClassification.DANGEROUS, fakeReceiptEval.classification)
        assertEquals(MediaDetectionCategory.FAKE_PAYMENT_RECEIPT, fakeReceiptEval.category)

        // Fraudulent KYC
        val kycOcr = MediaOcrEngine.analyzeExtractedText(
            "Urgent: Your PAN card KYC update required today or account blocked. Visit https://kyc-update.xyz/now"
        )
        val kycEval = classifier.evaluateTextAndQr(kycOcr, emptyList(), SensitivityMode.BALANCED)
        assertEquals(MediaRiskClassification.DANGEROUS, kycEval.classification)
        assertEquals(MediaDetectionCategory.FRAUDULENT_KYC, kycEval.category)

        // Static APK with banking-trojan permissions
        val badApk = ApkStaticReport(
            packageName = "com.fake.bank.kyc.support",
            versionName = "1.0",
            versionCode = 1L,
            minSdk = 24,
            targetSdk = 34,
            requestedPermissions = listOf("android.permission.RECEIVE_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE"),
            highRiskPermissions = listOf("android.permission.RECEIVE_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE"),
            dexCount = 2,
            hasNativeLibs = true,
            suspiciousEntries = listOf("assets/payload.dex"),
            signatureSummary = "Unsigned / unverified"
        )
        val apkEval = classifier.evaluateApk(badApk)
        assertEquals(MediaRiskClassification.DANGEROUS, apkEval.classification)
        assertEquals(MediaDetectionCategory.SUSPICIOUS_APK, apkEval.category)

        // Unreadable APK returns UNKNOWN
        val nullApkEval = classifier.evaluateApk(null)
        assertEquals(MediaRiskClassification.UNKNOWN, nullApkEval.classification)

        // Benign text is SAFE but reminds user no scanner guarantees 100% safety
        val benignEval = classifier.evaluateTextAndQr(
            MediaOcrEngine.analyzeExtractedText("Family picnic photo from Sunday afternoon at the park."),
            emptyList(),
            SensitivityMode.BALANCED
        )
        assertEquals(MediaRiskClassification.SAFE, benignEval.classification)
        assertTrue(benignEval.explanation.contains("no automated scanner can guarantee", ignoreCase = true))
    }

    @Test
    fun cryptoAndRedactionWorkCorrectly() {
        val hashA = CryptoRedactionHelper.sha256Hex("hello".toByteArray())
        val hashB = CryptoRedactionHelper.sha256Hex("hello".toByteArray())
        assertEquals(64, hashA.length)
        assertEquals(hashA, hashB)

        val secret = "Extracted OTP 918273 for john.doe@okicici phone 9876543210"
        val encrypted = CryptoRedactionHelper.encryptAtRest(secret)
        assertTrue(encrypted.isNotEmpty())
        val decrypted = CryptoRedactionHelper.decryptAtRest(encrypted)
        assertEquals(secret, decrypted)

        val redacted = CryptoRedactionHelper.redactForExternalAnalysis(secret)
        assertFalse(redacted.contains("9876543210"))
        assertFalse(redacted.contains("john.doe@"))
    }

    @Test
    fun roomMediaFindingDaoAndQueueRecoveryWork() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, ShieldGuardDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val findingDao = db.mediaFindingDao()
            val queueDao = db.mediaScanQueueDao()

            val id = findingDao.upsert(
                MediaFindingEntity(
                    sha256Hash = "abc123",
                    contentUri = "content://media/external/images/media/1",
                    fileName = "Screenshot_1.png",
                    mimeType = "image/png",
                    sourceType = "SCREENSHOT",
                    isScreenshot = true,
                    classification = MediaRiskClassification.SUSPICIOUS.name,
                    category = MediaDetectionCategory.FAKE_CASHBACK_AD.name,
                    riskScore = 0.68,
                    encryptedExtractedText = "raw:v1:dGVzdA==",
                    redactedPreview = "test",
                    detectedUrlsJoined = "",
                    detectedPhoneNumbersJoined = "",
                    detectedUpiIdsJoined = "",
                    qrSummariesJoined = "",
                    indicatorsJoined = "Indicator 1",
                    explanation = "Test explanation",
                    recommendedAction = "Verify manually",
                    reviewStatus = MediaReviewStatus.PENDING_REVIEW.name,
                    sizeBytes = 1024L,
                    scannedAtMillis = 123456L,
                    scanHistoryId = 0L,
                    apkSummary = null
                )
            )
            assertTrue(id > 0L)
            assertNotNull(findingDao.findByHash("abc123"))

            findingDao.updateReviewStatus(id, MediaReviewStatus.REVIEWED.name)
            assertEquals(MediaReviewStatus.REVIEWED.name, findingDao.getById(id)?.reviewStatus)

            queueDao.enqueueAll(
                listOf(
                    MediaScanQueueEntity(
                        contentUri = "content://media/external/images/media/99",
                        fileName = "stuck.jpg",
                        mimeType = "image/jpeg",
                        sourceType = "GALLERY",
                        isScreenshot = false,
                        sha256Hash = null,
                        status = "IN_PROGRESS",
                        enqueuedAtMillis = 100L,
                        attempts = 1
                    )
                )
            )
            queueDao.resetInProgressToQueued()
            val pending = queueDao.getPending(limit = 10)
            assertEquals(1, pending.size)
            assertEquals("QUEUED", pending.first().status)

            findingDao.deleteById(id)
            assertEquals(null, findingDao.getById(id))
        } finally {
            db.close()
        }
    }
}
