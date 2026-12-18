package com.example.data.remote

import android.content.Context
import com.example.R
import com.example.data.local.CallerRiskEntity
import com.example.data.local.UserProtectionSettings
import com.example.domain.model.AssessmentResult
import com.example.domain.model.ProtectionAction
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

    private fun requireUserId(): String {
        return auth.currentUser?.uid?.takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("User must be signed in with Google before accessing Firestore.")
    }

    fun scanDocumentId(localScanId: Long): String {
        val safeId = localScanId.coerceAtLeast(0L)
        return "scan_$safeId"
    }

    fun callerDocumentId(phoneNumber: String): String {
        val sanitized = phoneNumber.trim().replace(Regex("[^a-zA-Z0-9_-]"), "_")
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(phoneNumber.trim().toByteArray(Charsets.UTF_8))
            .take(6)
            .joinToString("") { "%02x".format(it) }
        val prefix = sanitized.take(40).ifBlank { "unknown" }
        return "num_${prefix}_$digest".take(120)
    }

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
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    val exceptionToLog = firestoreError ?: (error as? Exception)
                    if (exceptionToLog != null && auth.currentUser?.uid == userId) {
                        handleFirestoreError(exceptionToLog, OperationType.GET, path)
                    }
                    throw error
                }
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
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    val exceptionToLog = firestoreError ?: (error as? Exception)
                    if (exceptionToLog != null && auth.currentUser?.uid == userId) {
                        handleFirestoreError(exceptionToLog, OperationType.LIST, path)
                    }
                    throw error
                }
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
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    val exceptionToLog = firestoreError ?: (error as? Exception)
                    if (exceptionToLog != null && auth.currentUser?.uid == userId) {
                        handleFirestoreError(exceptionToLog, OperationType.LIST, path)
                    }
                    throw error
                }
        )
    }

    suspend fun syncUserProfile(settings: UserProtectionSettings): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}"
        return try {
            val uid = requireUserId()
            val user = auth.currentUser
            val docRef = db.collection("users").document(uid)
            docPath = docRef.path

            val safeName = (user?.displayName?.trim()?.takeIf { it.isNotBlank() } ?: "ShieldGuard User").take(80)
            val safeEmail = user?.email?.trim()?.take(160)?.takeIf { it.isNotBlank() }

            db.runTransaction { tx ->
                val existing = tx.get(docRef)
                if (!existing.exists()) {
                    val createPayload = mapOf(
                        "userId" to uid,
                        "displayName" to safeName,
                        "email" to safeEmail,
                        "sensitivityMode" to settings.sensitivityMode.name,
                        "autoQuarantineEnabled" to settings.autoQuarantineEnabled,
                        "autoBlockConfirmedCalls" to settings.autoBlockConfirmedCalls,
                        "redactSensitiveHistory" to settings.redactSensitiveHistory,
                        "createdAt" to FieldValue.serverTimestamp(),
                        "updatedAt" to FieldValue.serverTimestamp()
                    ).filterValues { it != null } as Map<String, Any>
                    tx.set(docRef, createPayload)
                } else {
                    val updatePayload = mapOf(
                        "displayName" to safeName,
                        "email" to safeEmail,
                        "sensitivityMode" to settings.sensitivityMode.name,
                        "autoQuarantineEnabled" to settings.autoQuarantineEnabled,
                        "autoBlockConfirmedCalls" to settings.autoBlockConfirmedCalls,
                        "redactSensitiveHistory" to settings.redactSensitiveHistory,
                        "updatedAt" to FieldValue.serverTimestamp()
                    ).filterValues { it != null } as Map<String, Any>
                    tx.update(docRef, updatePayload)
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

    suspend fun saveScanRecord(result: AssessmentResult): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans"
        return try {
            val uid = requireUserId()
            val docId = scanDocumentId(result.id)
            val docRef = db.collection("users").document(uid).collection("scans").document(docId)
            docPath = docRef.path

            val safeSource = result.sourceLabel.trim().ifBlank { "Unknown Source" }.take(160)
            val safePreview = result.analyzedPreview.take(600)
            val safePrediction = result.predictionLabel.trim().ifBlank { "Unknown" }.take(80)
            val safeScore = result.calibratedScore.coerceIn(0.0, 1.0)
            val safeModelVersion = result.modelVersion.trim().ifBlank { "v1.0" }.take(60)
            val safeModelAlg = result.modelAlgorithm.trim().ifBlank { "On-Device ML" }.take(80)
            val safeIndicators = result.indicators.take(10).map { it.take(200) }
            val safeRecommendations = result.recommendations.take(10).map { it.take(200) }
            val safeFeedback = result.userFeedback?.trim()?.take(120)?.takeIf { it.isNotBlank() }
            val safeClientTs = result.timestampMillis.coerceAtLeast(0L)

            val payload = mapOf(
                "userId" to uid,
                "localScanId" to result.id.coerceAtLeast(0L),
                "module" to result.module.name,
                "sourceLabel" to safeSource,
                "analyzedPreview" to safePreview,
                "predictionLabel" to safePrediction,
                "calibratedScore" to safeScore,
                "riskCategory" to result.riskCategory.name,
                "protectionAction" to result.protectionAction.name,
                "modelVersion" to safeModelVersion,
                "modelAlgorithm" to safeModelAlg,
                "indicators" to safeIndicators,
                "recommendations" to safeRecommendations,
                "quarantined" to result.isQuarantined,
                "userFeedback" to safeFeedback,
                "clientTimestampMillis" to safeClientTs,
                "createdAt" to FieldValue.serverTimestamp(),
                "updatedAt" to FieldValue.serverTimestamp()
            ).filterValues { it != null } as Map<String, Any>

            docRef.set(payload).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, docPath)
            Result.failure(e)
        }
    }

    suspend fun restoreQuarantinedScan(localScanId: Long): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("scans").document(scanDocumentId(localScanId))
            docPath = docRef.path
            docRef.update(
                mapOf(
                    "quarantined" to false,
                    "protectionAction" to ProtectionAction.ALLOWED.name,
                    "userFeedback" to "Marked legitimate by user",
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

    suspend fun updateScanFeedback(localScanId: Long, feedback: String): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans"
        return try {
            val uid = requireUserId()
            val cleanFeedback = feedback.trim().take(120)
            require(cleanFeedback.isNotBlank()) { "Feedback cannot be blank" }
            val docRef = db.collection("users").document(uid)
                .collection("scans").document(scanDocumentId(localScanId))
            docPath = docRef.path
            docRef.update(
                mapOf(
                    "userFeedback" to cleanFeedback,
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

    suspend fun deleteScanRecord(localScanId: Long): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("scans").document(scanDocumentId(localScanId))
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

    suspend fun clearAllUserScans(): Result<Unit> {
        var colPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scans"
        return try {
            val uid = requireUserId()
            val colRef = db.collection("users").document(uid).collection("scans")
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

    suspend fun upsertCallerRule(entity: CallerRiskEntity): Result<Unit> {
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

    suspend fun deleteCallerRule(phoneNumber: String): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/callers"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("callers").document(callerDocumentId(phoneNumber))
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
}
