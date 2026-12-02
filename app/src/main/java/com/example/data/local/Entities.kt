package com.example.data.local

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey
import com.example.domain.model.AssessmentType
import com.example.domain.model.AssetCriticality
import com.example.domain.model.CheckClassification
import com.example.domain.model.EvidenceType
import com.example.domain.model.ReportFormat
import com.example.domain.model.ScanMode
import com.example.domain.model.Severity
import com.example.domain.model.WorkflowStatus

@Entity(tableName = "projects")
data class ProjectEntity(
    @PrimaryKey val id: String,
    val name: String,
    val clientOrg: String,
    val assessmentType: AssessmentType,
    val assetCriticality: AssetCriticality = AssetCriticality.MEDIUM,
    val targetDomain: String,
    val targetAppName: String,
    val apiBaseUrl: String,
    val apkFileName: String,
    val apkSha256: String,
    val apkSummaryJson: String = "",
    val description: String,
    val authorizationConfirmed: Boolean,
    val authorizedBy: String,
    val testingScope: String,
    val excludedTargets: String,
    val startDate: String,
    val deadline: String,
    val currentStage: Int = 1,
    val createdAt: Long = System.currentTimeMillis(),
    val updatedAt: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "scan_runs",
    foreignKeys = [
        ForeignKey(
            entity = ProjectEntity::class,
            parentColumns = ["id"],
            childColumns = ["projectId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("projectId")]
)
data class ScanRunEntity(
    @PrimaryKey val id: String,
    val projectId: String,
    val scanMode: ScanMode,
    val engineName: String,
    val target: String,
    val requestsExecuted: Int,
    val startedAt: Long,
    val completedAt: Long,
    val status: String
)

@Entity(
    tableName = "scan_check_results",
    foreignKeys = [
        ForeignKey(
            entity = ProjectEntity::class,
            parentColumns = ["id"],
            childColumns = ["projectId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("projectId"), Index("scanRunId")]
)
data class ScanCheckResultEntity(
    @PrimaryKey val id: String,
    val scanRunId: String,
    val projectId: String,
    val module: String,
    val category: String,
    val checkCode: String,
    val title: String,
    val classification: CheckClassification,
    val detail: String,
    val evidenceExcerpt: String,
    val limitationNote: String,
    val requiresEnvironment: String,
    val suggestedFindingJson: String = "",
    val checkedAt: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "workflow_stages",
    foreignKeys = [
        ForeignKey(
            entity = ProjectEntity::class,
            parentColumns = ["id"],
            childColumns = ["projectId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("projectId")]
)
data class WorkflowStageEntity(
    @PrimaryKey val id: String,
    val projectId: String,
    val stageNumber: Int,
    val stageTitle: String,
    val status: WorkflowStatus,
    val notes: String = "",
    val updatedAt: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "manual_checklist_items",
    foreignKeys = [
        ForeignKey(
            entity = ProjectEntity::class,
            parentColumns = ["id"],
            childColumns = ["projectId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("projectId")]
)
data class ManualChecklistItemEntity(
    @PrimaryKey val id: String,
    val projectId: String,
    val standard: String,
    val controlId: String,
    val title: String,
    val procedureSteps: String,
    val expectedResult: String,
    val status: WorkflowStatus,
    val testerNotes: String = "",
    val updatedAt: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "findings",
    foreignKeys = [
        ForeignKey(
            entity = ProjectEntity::class,
            parentColumns = ["id"],
            childColumns = ["projectId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("projectId")]
)
data class FindingEntity(
    @PrimaryKey val id: String,
    val projectId: String,
    val findingCode: String,
    val title: String,
    val affectedAsset: String,
    val affectedComponent: String,
    val category: String,
    val severity: Severity,
    val cvss4Score: Double?,
    val cvss4Vector: String,
    val cweId: String,
    val owaspRef: String,
    val description: String,
    val technicalEvidence: String,
    val reproductionSteps: String,
    val impact: String,
    val likelihood: String,
    val businessRisk: String,
    val remediation: String,
    val verificationStatus: WorkflowStatus,
    val isVerified: Boolean,
    val sourceModule: String,
    val discoveredAt: Long,
    val retestResult: String = "",
    val retestedAt: Long? = null
)

@Entity(
    tableName = "evidence",
    foreignKeys = [
        ForeignKey(
            entity = ProjectEntity::class,
            parentColumns = ["id"],
            childColumns = ["projectId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("projectId"), Index("findingId")]
)
data class EvidenceEntity(
    @PrimaryKey val id: String,
    val projectId: String,
    val findingId: String?,
    val type: EvidenceType,
    val title: String,
    val content: String,
    val attachmentPath: String = "",
    val redactionCount: Int = 0,
    val createdAt: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "report_history",
    foreignKeys = [
        ForeignKey(
            entity = ProjectEntity::class,
            parentColumns = ["id"],
            childColumns = ["projectId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("projectId")]
)
data class ReportHistoryEntity(
    @PrimaryKey val id: String,
    val projectId: String,
    val projectName: String,
    val format: ReportFormat,
    val fileName: String,
    val filePath: String,
    val securityScore: Int?,
    val riskLevel: String,
    val verifiedCount: Int,
    val unverifiedCount: Int,
    val generatedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "audit_logs")
data class AuditLogEntity(
    @PrimaryKey val id: String,
    val projectId: String?,
    val action: String,
    val detail: String,
    val timestamp: Long = System.currentTimeMillis()
)
