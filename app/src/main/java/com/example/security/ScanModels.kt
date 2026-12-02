package com.example.security

import com.example.domain.model.CheckClassification
import com.example.domain.model.Severity

data class SuggestedFindingTemplate(
    val title: String,
    val affectedAsset: String,
    val affectedComponent: String,
    val category: String,
    val severity: Severity,
    val cweId: String,
    val owaspRef: String,
    val description: String,
    val technicalEvidence: String,
    val reproductionSteps: String,
    val impact: String,
    val likelihood: String,
    val businessRisk: String,
    val remediation: String,
    val objectivelyVerified: Boolean
)

data class EngineCheckOutput(
    val module: String,
    val category: String,
    val checkCode: String,
    val title: String,
    val classification: CheckClassification,
    val detail: String,
    val evidenceExcerpt: String = "",
    val limitationNote: String = "",
    val requiresEnvironment: String = "",
    val suggestedFinding: SuggestedFindingTemplate? = null
)

data class ApkMetadataSummary(
    val fileName: String,
    val fileSizeBytes: Long,
    val sha256: String,
    val packageName: String,
    val appLabel: String,
    val versionName: String,
    val versionCode: String,
    val minSdk: String,
    val targetSdk: String,
    val debuggable: Boolean?,
    val allowBackup: Boolean?,
    val usesCleartextTraffic: Boolean?,
    val permissions: List<String>,
    val exportedComponents: List<String>,
    val deepLinks: List<String>,
    val signingCertSubject: String,
    val signingCertIssuer: String,
    val signingCertSha256: String,
    val hasV2OrV3SignatureBlock: Boolean,
    val dexCount: Int,
    val nativeArchs: List<String>
)
