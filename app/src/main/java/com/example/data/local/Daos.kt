package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface ProjectDao {
    @Query("SELECT * FROM projects ORDER BY updatedAt DESC")
    fun observeAll(): Flow<List<ProjectEntity>>

    @Query("SELECT * FROM projects ORDER BY updatedAt DESC")
    suspend fun getAllOnce(): List<ProjectEntity>

    @Query("SELECT * FROM projects WHERE id = :id LIMIT 1")
    suspend fun getById(id: String): ProjectEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(project: ProjectEntity)

    @Query("DELETE FROM projects WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface ScanDao {
    @Query("SELECT * FROM scan_runs WHERE projectId = :projectId ORDER BY completedAt DESC")
    fun observeRuns(projectId: String): Flow<List<ScanRunEntity>>

    @Query("SELECT * FROM scan_runs")
    suspend fun getAllRunsOnce(): List<ScanRunEntity>

    @Query("SELECT * FROM scan_check_results WHERE projectId = :projectId ORDER BY checkedAt DESC")
    fun observeChecks(projectId: String): Flow<List<ScanCheckResultEntity>>

    @Query("SELECT * FROM scan_check_results WHERE projectId = :projectId ORDER BY checkedAt DESC")
    suspend fun getChecksForProjectOnce(projectId: String): List<ScanCheckResultEntity>

    @Query("SELECT * FROM scan_check_results")
    suspend fun getAllChecksOnce(): List<ScanCheckResultEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertRun(run: ScanRunEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertChecks(checks: List<ScanCheckResultEntity>)

    @Query("DELETE FROM scan_check_results WHERE projectId = :projectId AND module = :module")
    suspend fun deleteChecksForModule(projectId: String, module: String)
}

@Dao
interface WorkflowDao {
    @Query("SELECT * FROM workflow_stages WHERE projectId = :projectId ORDER BY stageNumber ASC")
    fun observeStages(projectId: String): Flow<List<WorkflowStageEntity>>

    @Query("SELECT * FROM workflow_stages")
    suspend fun getAllStagesOnce(): List<WorkflowStageEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertStages(stages: List<WorkflowStageEntity>)

    @Update
    suspend fun updateStage(stage: WorkflowStageEntity)

    @Query("SELECT * FROM manual_checklist_items WHERE projectId = :projectId ORDER BY standard ASC, controlId ASC")
    fun observeChecklist(projectId: String): Flow<List<ManualChecklistItemEntity>>

    @Query("SELECT * FROM manual_checklist_items")
    suspend fun getAllChecklistOnce(): List<ManualChecklistItemEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertChecklist(items: List<ManualChecklistItemEntity>)

    @Update
    suspend fun updateChecklistItem(item: ManualChecklistItemEntity)
}

@Dao
interface FindingDao {
    @Query("SELECT * FROM findings ORDER BY discoveredAt DESC")
    fun observeAllFindings(): Flow<List<FindingEntity>>

    @Query("SELECT * FROM findings WHERE projectId = :projectId ORDER BY discoveredAt DESC")
    fun observeFindingsForProject(projectId: String): Flow<List<FindingEntity>>

    @Query("SELECT * FROM findings WHERE projectId = :projectId ORDER BY discoveredAt DESC")
    suspend fun getFindingsForProjectOnce(projectId: String): List<FindingEntity>

    @Query("SELECT * FROM findings")
    suspend fun getAllFindingsOnce(): List<FindingEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(finding: FindingEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(findings: List<FindingEntity>)

    @Query("DELETE FROM findings WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface EvidenceDao {
    @Query("SELECT * FROM evidence WHERE projectId = :projectId ORDER BY createdAt DESC")
    fun observeEvidenceForProject(projectId: String): Flow<List<EvidenceEntity>>

    @Query("SELECT * FROM evidence WHERE projectId = :projectId ORDER BY createdAt DESC")
    suspend fun getEvidenceForProjectOnce(projectId: String): List<EvidenceEntity>

    @Query("SELECT * FROM evidence")
    suspend fun getAllEvidenceOnce(): List<EvidenceEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(evidence: EvidenceEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(items: List<EvidenceEntity>)

    @Query("DELETE FROM evidence WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface ReportHistoryDao {
    @Query("SELECT * FROM report_history ORDER BY generatedAt DESC")
    fun observeAllReports(): Flow<List<ReportHistoryEntity>>

    @Query("SELECT * FROM report_history")
    suspend fun getAllReportsOnce(): List<ReportHistoryEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(report: ReportHistoryEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(reports: List<ReportHistoryEntity>)

    @Query("DELETE FROM report_history WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface AuditLogDao {
    @Query("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 100")
    fun observeRecentLogs(): Flow<List<AuditLogEntity>>

    @Query("SELECT * FROM audit_logs ORDER BY timestamp DESC")
    suspend fun getAllLogsOnce(): List<AuditLogEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(log: AuditLogEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(logs: List<AuditLogEntity>)
}
