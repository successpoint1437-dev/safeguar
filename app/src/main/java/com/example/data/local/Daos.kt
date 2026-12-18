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
