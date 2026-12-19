package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanHistoryDao {
    @Query("SELECT * FROM scan_history ORDER BY timestampMillis DESC")
    fun observeAll(): Flow<List<ScanHistoryEntity>>

    @Query("SELECT * FROM scan_history WHERE isQuarantined = 1 ORDER BY timestampMillis DESC")
    fun observeQuarantined(): Flow<List<ScanHistoryEntity>>

    @Query("SELECT * FROM scan_history WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): ScanHistoryEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: ScanHistoryEntity): Long

    @Query("UPDATE scan_history SET isQuarantined = 0, protectionAction = :newAction, userFeedback = :feedback WHERE id = :id")
    suspend fun restoreFromQuarantine(id: Long, newAction: String, feedback: String)

    @Query("UPDATE scan_history SET userFeedback = :feedback WHERE id = :id")
    suspend fun updateFeedback(id: Long, feedback: String)

    @Query("DELETE FROM scan_history WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM scan_history")
    suspend fun clearAll()
}

@Dao
interface SmsMessageDao {
    @Query("SELECT * FROM sms_messages ORDER BY receivedAtMillis DESC")
    fun observeAll(): Flow<List<SmsMessageEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: SmsMessageEntity): Long

    @Query("UPDATE sms_messages SET isQuarantined = 0, protectionAction = 'ALLOWED' WHERE scanHistoryId = :scanHistoryId")
    suspend fun restoreByScanId(scanHistoryId: Long)

    @Query("DELETE FROM sms_messages WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM sms_messages WHERE scanHistoryId = :scanHistoryId")
    suspend fun deleteByScanId(scanHistoryId: Long)

    @Query("DELETE FROM sms_messages")
    suspend fun clearAll()
}

@Dao
interface CallerRiskDao {
    @Query("SELECT * FROM caller_risks ORDER BY updatedAtMillis DESC")
    fun observeAll(): Flow<List<CallerRiskEntity>>

    @Query("SELECT * FROM caller_risks WHERE phoneNumber = :number LIMIT 1")
    suspend fun getByNumber(number: String): CallerRiskEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: CallerRiskEntity)

    @Query("DELETE FROM caller_risks WHERE phoneNumber = :number")
    suspend fun deleteByNumber(number: String)
}

@Dao
interface MediaFindingDao {
    @Query("SELECT * FROM media_findings ORDER BY scannedAtMillis DESC")
    fun observeAll(): Flow<List<MediaFindingEntity>>

    @Query("SELECT * FROM media_findings WHERE isScreenshot = 1 ORDER BY scannedAtMillis DESC")
    fun observeScreenshots(): Flow<List<MediaFindingEntity>>

    @Query("SELECT * FROM media_findings WHERE sha256Hash = :hash LIMIT 1")
    suspend fun findByHash(hash: String): MediaFindingEntity?

    @Query("SELECT * FROM media_findings WHERE contentUri = :uri LIMIT 1")
    suspend fun findByUri(uri: String): MediaFindingEntity?

    @Query("SELECT * FROM media_findings WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): MediaFindingEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: MediaFindingEntity): Long

    @Query("UPDATE media_findings SET reviewStatus = :status WHERE id = :id")
    suspend fun updateReviewStatus(id: Long, status: String)

    @Query("DELETE FROM media_findings WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM media_findings WHERE contentUri = :uri")
    suspend fun deleteByUri(uri: String)

    @Query("DELETE FROM media_findings")
    suspend fun clearAll()
}

@Dao
interface MediaScanQueueDao {
    @Query("SELECT * FROM media_scan_queue WHERE status IN ('QUEUED', 'IN_PROGRESS') ORDER BY enqueuedAtMillis ASC LIMIT :limit")
    suspend fun getPending(limit: Int = 50): List<MediaScanQueueEntity>

    @Query("UPDATE media_scan_queue SET status = 'QUEUED' WHERE status = 'IN_PROGRESS'")
    suspend fun resetInProgressToQueued()

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun enqueueAll(items: List<MediaScanQueueEntity>)

    @Query("UPDATE media_scan_queue SET status = :status, attempts = attempts + :attemptDelta, sha256Hash = COALESCE(:hash, sha256Hash) WHERE contentUri = :uri")
    suspend fun updateStatus(uri: String, status: String, attemptDelta: Int = 0, hash: String? = null)

    @Query("DELETE FROM media_scan_queue WHERE status = 'DONE'")
    suspend fun clearCompleted()

    @Query("DELETE FROM media_scan_queue")
    suspend fun clearAll()

    @Query("SELECT COUNT(*) FROM media_scan_queue WHERE status IN ('QUEUED', 'IN_PROGRESS')")
    fun observePendingCount(): Flow<Int>
}

@Dao
interface ImageThreatReportDao {
    @Query("SELECT * FROM image_threat_reports ORDER BY scannedAtMillis DESC")
    fun observeAll(): Flow<List<ImageThreatReportEntity>>

    @Query("SELECT * FROM image_threat_reports WHERE isQuarantined = 1 ORDER BY scannedAtMillis DESC")
    fun observeQuarantined(): Flow<List<ImageThreatReportEntity>>

    @Query("SELECT * FROM image_threat_reports WHERE sha256Hash = :hash LIMIT 1")
    suspend fun findByHash(hash: String): ImageThreatReportEntity?

    @Query("SELECT * FROM image_threat_reports WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): ImageThreatReportEntity?

    @Query("SELECT * FROM image_threat_reports WHERE scanHistoryId = :scanHistoryId LIMIT 1")
    suspend fun findByScanHistoryId(scanHistoryId: Long): ImageThreatReportEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: ImageThreatReportEntity): Long

    @Query("UPDATE image_threat_reports SET isQuarantined = :quarantined, quarantineReason = :reason WHERE id = :id")
    suspend fun setQuarantined(id: Long, quarantined: Boolean, reason: String?)

    @Query("UPDATE image_threat_reports SET isQuarantined = 0, quarantineReason = NULL WHERE scanHistoryId = :scanHistoryId")
    suspend fun restoreByScanHistoryId(scanHistoryId: Long)

    @Query("UPDATE image_threat_reports SET warningAcknowledged = 1 WHERE id = :id")
    suspend fun acknowledgeWarning(id: Long)

    @Query("DELETE FROM image_threat_reports WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM image_threat_reports WHERE scanHistoryId = :scanHistoryId")
    suspend fun deleteByScanHistoryId(scanHistoryId: Long)

    @Query("DELETE FROM image_threat_reports")
    suspend fun clearAll()
}
