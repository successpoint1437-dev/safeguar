package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        ScanHistoryEntity::class,
        SmsMessageEntity::class,
        CallerRiskEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class ShieldGuardDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun smsMessageDao(): SmsMessageDao
    abstract fun callerRiskDao(): CallerRiskDao

    companion object {
        @Volatile
        private var INSTANCE: ShieldGuardDatabase? = null

        fun getInstance(context: Context): ShieldGuardDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    ShieldGuardDatabase::class.java,
                    "shieldguard_db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}
