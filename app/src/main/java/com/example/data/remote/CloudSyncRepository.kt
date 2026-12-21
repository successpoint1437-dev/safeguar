package com.example.data.remote

import android.content.Context
import com.example.R
import com.example.domain.model.AssessmentResult
import com.example.domain.model.CallerRiskRecord
import com.example.domain.model.MediaAssessmentResult
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.ProtectionAction
import com.example.domain.model.SmsMessageRecord
import com.example.domain.model.UserProtectionSettings
import com.example.imagethreat.ImageThreatReport
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.DocumentSnapshot
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.FirebaseFirestoreException
import com.google.firebase.firestore.Query
import com.google.firebase.firestore.snapshots
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.tasks.await
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

class CloudSyncRepository(
    private val db: FirebaseFirestore,
    private val auth: FirebaseAuth = Firebase.auth
) {
    constructor(context: Context) : this(
        FirebaseFirestore.getInstance(
            context.applicationContext.getString(R.string.firestore_database_id)
        )
    )

    fun isSignedIn(): Boolean = runCatching { !auth.currentUser?.uid.isNullOrBlank() }.getOrDefault(false)

    private fun requireUserId(): String {
        return auth.currentUser?.uid?.takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("User must be signed in with Google before accessing Firestore.")
    }

    fun scanDocumentId(localScanId: Long): String = "scan_${localScanId.coerceAtLeast(0L)}"
    fun smsDocumentId(recordId: Long): String = "sms_${recordId.coerceAtLeast(0L)}"
    fun mediaDocumentId(recordId: Long): String = "media_${recordId.coerceAtLeast(0L)}"
    fun imageThreatDocumentId(recordId: Long): String = "img_${recordId.coerceAtLeast(0L)}"

    fun callerDocumentId(phoneNumber: String): String {
        val sanitized = phoneNumber.trim().replace(Regex("[^a-zA-Z0-9_-]"), "_")
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(phoneNumber.trim().toByteArray(Charsets.UTF_8))
            .take(6)
            .joinToString("") { "%02x".format(it) }
        val prefix = sanitized.take(40).ifBlank { "unknown" }
        return "num_${prefix}_$digest".take(120)
    }

    // --- Real-time Observers ---

    fun observeUserProfile(userId: String): Flow<CloudUserProfile?> = flow {
        require(userId.isNotBlank()) { "userId must not be blank" }
        val docRef = db.collection("users").document(userId)
        val path = docRef.path
        emitAll(
            docRef.snapshots()
                .map { snapshot ->
                    if (!snapshot.exists()) null
                    else snapshot.toObject(CloudUserProfile::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                }
                .catch { error -> handleStreamError(error, OperationType.GET, path, userId) }
        )
    }

    fun observeScans(userId: String): Flow<List<CloudScanRecord>> = flow {
        require(userId.isNotBlank()) { "userId must not be blank" }
        val colRef = db.collection("users").document(userId).collection("scans")
        val path = colRef.path
        emitAll(
            colRef.orderBy("clientTimestampMillis", Query.Direction.DESCENDING)
                .snapshots()
                .map { snapshot ->
                    snapshot.toObjects(CloudScanRecord::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                }
                .catch { error -> handleStreamError(error, OperationType.LIST, path, userId) }
        )
    }

    fun observeCallers(userId: String): Flow<List<CloudCallerRule>> = flow {
        require(userId.isNotBlank()) { "userId must not be blank" }
        val colRef = db.collection("users").document(userId).collection("callers")
        val path = colRef.path
        emitAll(
            colRef.snapshots()
                .map { snapshot ->
                    snapshot.toObjects(CloudCallerRule::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                }
                .catch { error -> handleStreamError(error, OperationType.LIST, path, userId) }
        )
    }

    fun observeSmsMessages(userId: String): Flow<List<CloudSmsMessage>> = flow {
        require(userId.isNotBlank()) { "userId must not be blank" }
        val colRef = db.collection("users").document(userId).collection("smsMessages")
        val path = colRef.path
        emitAll(
            colRef.orderBy("receivedAtMillis", Query.Direction.DESCENDING)
                .snapshots()
                .map { snapshot ->
                    snapshot.toObjects(CloudSmsMessage::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                }
                .catch { error -> handleStreamError(error, OperationType.LIST, path, userId) }
        )
    }

    fun observeMediaFindings(userId: String): Flow<List<CloudMediaFinding>> = flow {
        require(userId.isNotBlank()) { "userId must not be blank" }
        val colRef = db.collection("users").document(userId).collection("mediaFindings")
        val path = colRef.path
        emitAll(
            colRef.orderBy("scannedAtMillis", Query.Direction.DESCENDING)
                .snapshots()
                .map { snapshot ->
                    snapshot.toObjects(CloudMediaFinding::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                }
                .catch { error -> handleStreamError(error, OperationType.LIST, path, userId) }
        )
    }

    fun observeImageThreatReports(userId: String): Flow<List<CloudImageThreatReport>> = flow {
        require(userId.isNotBlank()) { "userId must not be blank" }
        val colRef = db.collection("users").document(userId).collection("imageThreatReports")
        val path = colRef.path
        emitAll(
            colRef.orderBy("scannedAtMillis", Query.Direction.DESCENDING)
                .snapshots()
                .map { snapshot ->
                    snapshot.toObjects(CloudImageThreatReport::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                }
                .catch { error -> handleStreamError(error, OperationType.LIST, path, userId) }
        )
    }

    private fun handleStreamError(error: Throwable, op: OperationType, path: String, userId: String) {
        val firestoreError = generateSequence(error) { it.cause }
            .filterIsInstance<FirebaseFirestoreException>()
            .firstOrNull()
        if (firestoreError == null && error is CancellationException) throw error
        val exceptionToLog = firestoreError ?: (error as? Exception)
        if (exceptionToLog != null && auth.currentUser?.uid == userId) {
            handleFirestoreError(exceptionToLog, op, path)
        }
        throw error
    }

    // --- User Profile & Settings ---

    suspend fun syncUserProfile(settings: UserProtectionSettings): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}"
        return try {
            val uid = requireUserId()
            val user = auth.currentUser
            val docRef = db.collection("users").document(uid)
            docPath = docRef.path

            val safeName = (user?.displayName?.trim()?.takeIf { it.isNotBlank() } ?: "ShieldGuard User").take(80)
            val safeEmail = user?.email?.trim()?.take(160)?.takeIf { it.isNotBlank() }
            val safeGmail = settings.gmailAccountEmail.trim().take(160)

            db.runTransaction { tx ->
                val existing = tx.get(docRef)
                val commonFields = mapOf(
                    "displayName" to safeName,
                    "email" to safeEmail,
                    "sensitivityMode" to settings.sensitivityMode.name,
                    "autoQuarantineEnabled" to settings.autoQuarantineEnabled,
                    "autoBlockConfirmedCalls" to settings.autoBlockConfirmedCalls,
                    "redactSensitiveHistory" to settings.redactSensitiveHistory,
                    "onboardingCompleted" to settings.onboardingCompleted,
                    "darkThemeEnabled" to settings.darkThemeEnabled,
                    "smsGuardEnabled" to settings.smsGuardEnabled,
                    "urlGuardEnabled" to settings.urlGuardEnabled,
                    "emailGuardEnabled" to settings.emailGuardEnabled,
                    "callGuardEnabled" to settings.callGuardEnabled,
                    "autoMediaScanEnabled" to settings.autoMediaScanEnabled,
                    "autoImageThreatScanEnabled" to settings.autoImageThreatScanEnabled,
                    "externalAiMediaConsent" to settings.externalAiMediaConsent,
                    "lastGalleryScanMillis" to settings.lastGalleryScanMillis.coerceAtLeast(0L),
                    "gmailAccountEmail" to safeGmail,
                    "updatedAt" to FieldValue.serverTimestamp()
                ).filterValues { it != null } as Map<String, Any>

                if (!existing.exists()) {
                    val createPayload = HashMap<String, Any>(commonFields).apply {
                        put("userId", uid)
                        put("createdAt", FieldValue.serverTimestamp())
                    }
                    tx.set(docRef, createPayload)
                } else {
                    tx.update(docRef, commonFields)
                }
            }.await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, docPath)
            Result.failure(e)
        }
    }

    // --- Scans ---

    suspend fun saveScanRecord(result: AssessmentResult): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans"
        return try {
            val uid = requireUserId()
            val docId = scanDocumentId(result.id)
            val docRef = db.collection("users").document(uid).collection("scans").document(docId)
            docPath = docRef.path

            val safeFeedback = result.userFeedback?.trim()?.take(120)?.takeIf { it.isNotBlank() }
            val commonFields = mapOf(
                "sourceLabel" to result.sourceLabel.trim().ifBlank { "Unknown Source" }.take(160),
                "analyzedPreview" to result.analyzedPreview.take(600),
                "predictionLabel" to result.predictionLabel.trim().ifBlank { "Unknown" }.take(80),
                "calibratedScore" to result.calibratedScore.coerceIn(0.0, 1.0),
                "riskCategory" to result.riskCategory.name,
                "protectionAction" to result.protectionAction.name,
                "indicators" to result.indicators.take(12).map { it.take(300) },
                "recommendations" to result.recommendations.take(12).map { it.take(300) },
                "quarantined" to result.isQuarantined,
                "userFeedback" to safeFeedback,
                "clientTimestampMillis" to result.timestampMillis.coerceAtLeast(0L),
                "updatedAt" to FieldValue.serverTimestamp()
            ).filterValues { it != null } as Map<String, Any>

            db.runTransaction { tx ->
                val existing = tx.get(docRef)
                if (!existing.exists()) {
                    val createPayload = HashMap<String, Any>(commonFields).apply {
                        put("userId", uid)
                        put("localScanId", result.id.coerceAtLeast(0L))
                        put("module", result.module.name)
                        put("modelVersion", result.modelVersion.trim().ifBlank { "v1.0" }.take(60))
                        put("modelAlgorithm", result.modelAlgorithm.trim().ifBlank { "On-Device ML" }.take(100))
                        put("createdAt", FieldValue.serverTimestamp())
                    }
                    tx.set(docRef, createPayload)
                } else {
                    tx.update(docRef, commonFields)
                }
            }.await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, docPath)
            Result.failure(e)
        }
    }

    suspend fun restoreQuarantinedScan(localScanId: Long): Result<Unit> =
        updateScanFields(
            localScanId = localScanId,
            fields = mapOf(
                "quarantined" to false,
                "protectionAction" to ProtectionAction.ALLOWED.name,
                "userFeedback" to "Marked legitimate by user",
                "updatedAt" to FieldValue.serverTimestamp()
            )
        )

    suspend fun updateScanFeedback(localScanId: Long, feedback: String): Result<Unit> {
        val cleanFeedback = feedback.trim().take(120)
        if (cleanFeedback.isBlank()) return Result.failure(IllegalArgumentException("Feedback cannot be blank"))
        return updateScanFields(
            localScanId = localScanId,
            fields = mapOf(
                "userFeedback" to cleanFeedback,
                "updatedAt" to FieldValue.serverTimestamp()
            )
        )
    }

    private suspend fun updateScanFields(localScanId: Long, fields: Map<String, Any>): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("scans").document(scanDocumentId(localScanId))
            docPath = docRef.path
            docRef.update(fields).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, docPath)
            Result.failure(e)
        }
    }

    suspend fun deleteScanRecord(localScanId: Long): Result<Unit> =
        deleteDoc("scans", scanDocumentId(localScanId))

    suspend fun clearAllUserScans(): Result<Unit> {
        val results = listOf(
            clearCollection("scans"),
            clearCollection("smsMessages"),
            clearCollection("imageThreatReports")
        )
        return results.firstOrNull { it.isFailure } ?: Result.success(Unit)
    }

    // --- SMS Messages ---

    suspend fun saveSmsMessage(record: SmsMessageRecord): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/smsMessages"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("smsMessages").document(smsDocumentId(record.id))
            docPath = docRef.path
            val payload = mapOf(
                "userId" to uid,
                "recordId" to record.id.coerceAtLeast(0L),
                "sender" to record.sender.trim().ifBlank { "Unknown" }.take(120),
                "redactedBody" to record.redactedBody.take(1000),
                "riskCategory" to record.riskCategory,
                "calibratedScore" to record.calibratedScore.coerceIn(0.0, 1.0),
                "protectionAction" to record.protectionAction,
                "indicators" to record.indicatorsJoined.split("||").filter { it.isNotBlank() }.take(12).map { it.take(300) },
                "quarantined" to record.isQuarantined,
                "receivedAtMillis" to record.receivedAtMillis.coerceAtLeast(0L),
                "scanHistoryId" to record.scanHistoryId.coerceAtLeast(0L),
                "createdAt" to FieldValue.serverTimestamp(),
                "updatedAt" to FieldValue.serverTimestamp()
            )
            docRef.set(payload).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, docPath)
            Result.failure(e)
        }
    }

    suspend fun restoreSmsMessage(recordId: Long): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/smsMessages"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("smsMessages").document(smsDocumentId(recordId))
            docPath = docRef.path
            docRef.update(
                mapOf(
                    "quarantined" to false,
                    "protectionAction" to ProtectionAction.ALLOWED.name,
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, docPath)
            Result.failure(e)
        }
    }

    suspend fun deleteSmsMessage(recordId: Long): Result<Unit> =
        deleteDoc("smsMessages", smsDocumentId(recordId))

    // --- Caller Rules ---

    suspend fun upsertCallerRule(entity: CallerRiskRecord): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/callers"
        return try {
            val uid = requireUserId()
            val docId = callerDocumentId(entity.phoneNumber)
            val docRef = db.collection("users").document(uid).collection("callers").document(docId)
            docPath = docRef.path

            val safePhone = entity.phoneNumber.trim().ifBlank { "Unknown" }.take(40)
            val safeScore = entity.lastScore.coerceIn(0.0, 1.0)
            val safeStir = entity.stirShakenStatus.coerceIn(-1, 1)
            val safeReports = entity.reportCount.coerceAtLeast(0)
            val safeReason = entity.lastReason.take(200)

            db.runTransaction { tx ->
                val existing = tx.get(docRef)
                if (!existing.exists()) {
                    tx.set(
                        docRef,
                        mapOf(
                            "userId" to uid,
                            "phoneNumber" to safePhone,
                            "riskCategory" to entity.riskCategory,
                            "lastScore" to safeScore,
                            "lastAction" to entity.lastAction,
                            "stirShakenStatus" to safeStir,
                            "reportCount" to safeReports,
                            "whitelisted" to entity.isWhitelisted,
                            "blacklisted" to entity.isBlacklisted,
                            "lastReason" to safeReason,
                            "createdAt" to FieldValue.serverTimestamp(),
                            "updatedAt" to FieldValue.serverTimestamp()
                        )
                    )
                } else {
                    tx.update(
                        docRef,
                        mapOf(
                            "riskCategory" to entity.riskCategory,
                            "lastScore" to safeScore,
                            "lastAction" to entity.lastAction,
                            "stirShakenStatus" to safeStir,
                            "reportCount" to safeReports,
                            "whitelisted" to entity.isWhitelisted,
                            "blacklisted" to entity.isBlacklisted,
                            "lastReason" to safeReason,
                            "updatedAt" to FieldValue.serverTimestamp()
                        )
                    )
                }
            }.await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, docPath)
            Result.failure(e)
        }
    }

    suspend fun deleteCallerRule(phoneNumber: String): Result<Unit> =
        deleteDoc("callers", callerDocumentId(phoneNumber))

    // --- Media Findings (metadata only — never raw image bytes) ---

    suspend fun saveMediaFinding(result: MediaAssessmentResult, scanHistoryId: Long = 0L): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/mediaFindings"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("mediaFindings").document(mediaDocumentId(result.id))
            docPath = docRef.path

            val safeApk = result.apkSummary?.take(1200)?.takeIf { it.isNotBlank() }
            val commonFields = mapOf(
                "contentUri" to result.contentUri.take(512),
                "classification" to result.classification.name,
                "category" to result.category.name,
                "riskScore" to result.riskScore.coerceIn(0.0, 1.0),
                "redactedPreview" to result.redactedPreview.take(1000),
                "detectedUrls" to result.detectedUrls.take(20).map { it.take(300) },
                "detectedPhoneNumbers" to result.detectedPhoneNumbers.take(20).map { it.take(60) },
                "detectedUpiIds" to result.detectedUpiIds.take(20).map { it.take(120) },
                "qrSummaryLines" to result.qrSummaryLines.take(20).map { it.take(300) },
                "indicators" to result.indicators.take(20).map { it.take(300) },
                "explanation" to result.explanation.take(1000),
                "recommendedAction" to result.recommendedAction.take(600),
                "reviewStatus" to result.reviewStatus.name,
                "scannedAtMillis" to result.scannedAtMillis.coerceAtLeast(0L),
                "scanHistoryId" to scanHistoryId.coerceAtLeast(0L),
                "apkSummary" to safeApk,
                "updatedAt" to FieldValue.serverTimestamp()
            ).filterValues { it != null } as Map<String, Any>

            db.runTransaction { tx ->
                val existing = tx.get(docRef)
                if (!existing.exists()) {
                    val createPayload = HashMap<String, Any>(commonFields).apply {
                        put("userId", uid)
                        put("recordId", result.id.coerceAtLeast(0L))
                        put("sha256Hash", result.sha256Hash.ifBlank { "unknown" }.take(128))
                        put("fileName", result.fileName.ifBlank { "media_item" }.take(200))
                        put("mimeType", result.mimeType.take(120))
                        put("sourceType", result.sourceType.name)
                        put("isScreenshot", result.isScreenshot)
                        put("sizeBytes", result.sizeBytes.coerceAtLeast(0L))
                        put("createdAt", FieldValue.serverTimestamp())
                    }
                    tx.set(docRef, createPayload)
                } else {
                    tx.update(docRef, commonFields)
                }
            }.await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, docPath)
            Result.failure(e)
        }
    }

    suspend fun updateMediaReviewStatus(recordId: Long, status: MediaReviewStatus): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/mediaFindings"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("mediaFindings").document(mediaDocumentId(recordId))
            docPath = docRef.path
            docRef.update(
                mapOf(
                    "reviewStatus" to status.name,
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, docPath)
            Result.failure(e)
        }
    }

    suspend fun deleteMediaFinding(recordId: Long): Result<Unit> =
        deleteDoc("mediaFindings", mediaDocumentId(recordId))

    suspend fun clearAllMediaFindings(): Result<Unit> = clearCollection("mediaFindings")

    // --- Image Threat Reports (metadata & forensic metrics only — never raw image bytes) ---

    suspend fun saveImageThreatReport(report: ImageThreatReport): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/imageThreatReports"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("imageThreatReports").document(imageThreatDocumentId(report.id))
            docPath = docRef.path

            val arr = JSONArray()
            report.findings.forEach { f ->
                arr.put(
                    JSONObject()
                        .put("stageIndex", f.stageIndex)
                        .put("stageName", f.stageName)
                        .put("severity", f.severity.name)
                        .put("summary", f.summary)
                        .put("evidenceDetail", f.evidenceDetail)
                )
            }
            val findingsJson = arr.toString().take(12000)
            val safeReason = report.quarantineReason?.take(600)?.takeIf { it.isNotBlank() }

            val commonFields = mapOf(
                "contentUri" to report.contentUri.take(512),
                "riskLevel" to report.riskLevel.name,
                "calibratedScore" to report.calibratedScore.coerceIn(0.0, 1.0),
                "mlProbability" to report.mlProbability.coerceIn(0.0, 1.0),
                "summary" to report.summary.take(600),
                "recommendations" to report.recommendations.take(12).map { it.take(300) },
                "findingsJson" to findingsJson,
                "isQuarantined" to report.isQuarantined,
                "warningAcknowledged" to report.warningAcknowledged,
                "quarantineReason" to safeReason,
                "scannedAtMillis" to report.scannedAtMillis.coerceAtLeast(0L),
                "scanHistoryId" to report.scanHistoryId.coerceAtLeast(0L),
                "updatedAt" to FieldValue.serverTimestamp()
            ).filterValues { it != null } as Map<String, Any>

            db.runTransaction { tx ->
                val existing = tx.get(docRef)
                if (!existing.exists()) {
                    val createPayload = HashMap<String, Any>(commonFields).apply {
                        put("userId", uid)
                        put("recordId", report.id.coerceAtLeast(0L))
                        put("sha256Hash", report.sha256Hash.ifBlank { "unknown" }.take(128))
                        put("fileName", report.fileName.ifBlank { "image_scan" }.take(200))
                        put("declaredMime", report.declaredMime.take(120))
                        put("detectedMagicMime", report.detectedMagicMime.take(120))
                        put("sizeBytes", report.sizeBytes.coerceAtLeast(0L))
                        put("sourceMode", report.sourceMode.name)
                        put("modelVersion", report.modelVersion.take(60))
                        put("modelAlgorithm", report.modelAlgorithm.take(120))
                        put("globalEntropyBits", report.metrics.globalEntropyBits)
                        put("tailEntropyBits", report.metrics.tailEntropyBits)
                        put("trailingBytes", report.metrics.trailingBytes.coerceAtLeast(0))
                        put("trailingRatio", report.metrics.trailingRatio)
                        put("lsbChiSquareScore", report.metrics.lsbChiSquareScore)
                        put("lsbOneRatio", report.metrics.lsbOneRatio)
                        put("metadataAnomalyScore", report.metrics.metadataAnomalyScore)
                        put("embeddedPayloadHits", report.metrics.embeddedPayloadHits.coerceAtLeast(0))
                        put("signatureMatch", report.metrics.signatureMatch)
                        put("createdAt", FieldValue.serverTimestamp())
                    }
                    tx.set(docRef, createPayload)
                } else {
                    tx.update(docRef, commonFields)
                }
            }.await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, docPath)
            Result.failure(e)
        }
    }

    suspend fun deleteImageThreatReport(recordId: Long): Result<Unit> =
        deleteDoc("imageThreatReports", imageThreatDocumentId(recordId))

    // --- Shared helpers ---

    private suspend fun deleteDoc(subcollection: String, docId: String): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/$subcollection/$docId"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid).collection(subcollection).document(docId)
            docPath = docRef.path
            docRef.delete().await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, docPath)
            Result.failure(e)
        }
    }

    private suspend fun clearCollection(subcollection: String): Result<Unit> {
        var colPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/$subcollection"
        return try {
            val uid = requireUserId()
            val colRef = db.collection("users").document(uid).collection(subcollection)
            colPath = colRef.path
            val docs = colRef.get().await().documents
            docs.chunked(400).forEach { chunk ->
                val batch = db.batch()
                chunk.forEach { batch.delete(it.reference) }
                batch.commit().await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, colPath)
            Result.failure(e)
        }
    }
}
