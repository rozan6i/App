package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters

@Database(
    entities = [
        ProjectEntity::class,
        ScanRunEntity::class,
        ScanCheckResultEntity::class,
        WorkflowStageEntity::class,
        ManualChecklistItemEntity::class,
        FindingEntity::class,
        EvidenceEntity::class,
        ReportHistoryEntity::class,
        AuditLogEntity::class
    ],
    version = 1,
    exportSchema = false
)
@TypeConverters(Converters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun projectDao(): ProjectDao
    abstract fun scanDao(): ScanDao
    abstract fun workflowDao(): WorkflowDao
    abstract fun findingDao(): FindingDao
    abstract fun evidenceDao(): EvidenceDao
    abstract fun reportHistoryDao(): ReportHistoryDao
    abstract fun auditLogDao(): AuditLogDao

    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null

        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "secauditor.db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}
