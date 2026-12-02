package com.example.data.local

import androidx.room.TypeConverter
import com.example.domain.model.AssessmentType
import com.example.domain.model.AssetCriticality
import com.example.domain.model.CheckClassification
import com.example.domain.model.EvidenceType
import com.example.domain.model.ReportFormat
import com.example.domain.model.ScanMode
import com.example.domain.model.Severity
import com.example.domain.model.WorkflowStatus

class Converters {
    @TypeConverter fun fromAssessmentType(v: AssessmentType): String = v.name
    @TypeConverter fun toAssessmentType(v: String): AssessmentType = AssessmentType.valueOf(v)

    @TypeConverter fun fromAssetCriticality(v: AssetCriticality): String = v.name
    @TypeConverter fun toAssetCriticality(v: String): AssetCriticality = AssetCriticality.valueOf(v)

    @TypeConverter fun fromScanMode(v: ScanMode): String = v.name
    @TypeConverter fun toScanMode(v: String): ScanMode = ScanMode.valueOf(v)

    @TypeConverter fun fromCheckClassification(v: CheckClassification): String = v.name
    @TypeConverter fun toCheckClassification(v: String): CheckClassification = CheckClassification.valueOf(v)

    @TypeConverter fun fromSeverity(v: Severity): String = v.name
    @TypeConverter fun toSeverity(v: String): Severity = Severity.valueOf(v)

    @TypeConverter fun fromWorkflowStatus(v: WorkflowStatus): String = v.name
    @TypeConverter fun toWorkflowStatus(v: String): WorkflowStatus = WorkflowStatus.valueOf(v)

    @TypeConverter fun fromEvidenceType(v: EvidenceType): String = v.name
    @TypeConverter fun toEvidenceType(v: String): EvidenceType = EvidenceType.valueOf(v)

    @TypeConverter fun fromReportFormat(v: ReportFormat): String = v.name
    @TypeConverter fun toReportFormat(v: String): ReportFormat = ReportFormat.valueOf(v)
}
