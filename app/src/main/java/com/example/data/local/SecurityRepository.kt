package com.example.data.local

import android.content.Context
import android.net.Uri
import com.example.domain.model.AssessmentType
import com.example.domain.model.AssetCriticality
import com.example.domain.model.ReportFormat
import com.example.domain.model.ScanMode
import com.example.domain.model.SecurityScoreBreakdown
import com.example.domain.model.SecurityScoreCalculator
import com.example.domain.model.Severity
import com.example.domain.model.WorkflowStatus
import com.example.security.ApiScanReport
import com.example.security.ApiSecurityAnalyzer
import com.example.security.ApkAnalysisReport
import com.example.security.ApkStaticAnalyzer
import com.example.security.EngineCheckOutput
import com.example.security.MethodologyRepository
import com.example.security.ReportCheckInput
import com.example.security.ReportEvidenceInput
import com.example.security.ReportFindingInput
import com.example.security.ReportGenerator
import com.example.security.ReportProjectInput
import com.example.security.ScopeCheckResult
import com.example.security.ScopeValidator
import com.example.security.SensitiveDataRedactor
import com.example.security.SuggestedFindingTemplate
import com.example.security.TlsAndHttpAnalyzer
import com.example.security.WebScanConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.util.UUID

class SecurityRepository(
    private val context: Context,
    private val db: AppDatabase,
    val settingsStore: SettingsStore
) {
    val allProjects: Flow<List<ProjectEntity>> = db.projectDao().observeAll()
    val allFindings: Flow<List<FindingEntity>> = db.findingDao().observeAllFindings()
    val allReports: Flow<List<ReportHistoryEntity>> = db.reportHistoryDao().observeAllReports()
    val recentAuditLogs: Flow<List<AuditLogEntity>> = db.auditLogDao().observeRecentLogs()
    val settings: Flow<AuditorSettings> = settingsStore.settingsFlow

    fun observeScanRuns(projectId: String): Flow<List<ScanRunEntity>> = db.scanDao().observeRuns(projectId)
    fun observeScanChecks(projectId: String): Flow<List<ScanCheckResultEntity>> = db.scanDao().observeChecks(projectId)
    fun observeStages(projectId: String): Flow<List<WorkflowStageEntity>> = db.workflowDao().observeStages(projectId)
    fun observeChecklist(projectId: String): Flow<List<ManualChecklistItemEntity>> = db.workflowDao().observeChecklist(projectId)
    fun observeFindingsForProject(projectId: String): Flow<List<FindingEntity>> = db.findingDao().observeFindingsForProject(projectId)
    fun observeEvidenceForProject(projectId: String): Flow<List<EvidenceEntity>> = db.evidenceDao().observeEvidenceForProject(projectId)

    suspend fun createOrUpdateProject(
        existingId: String? = null,
        name: String,
        clientOrg: String,
        assessmentType: AssessmentType,
        assetCriticality: AssetCriticality,
        targetDomain: String,
        targetAppName: String,
        apiBaseUrl: String,
        apkFileName: String,
        description: String,
        authorizationConfirmed: Boolean,
        authorizedBy: String,
        testingScope: String,
        excludedTargets: String,
        startDate: String,
        deadline: String
    ): ProjectEntity {
        val id = existingId ?: UUID.randomUUID().toString()
        val existing = if (existingId != null) db.projectDao().getById(existingId) else null
        val now = System.currentTimeMillis()
        val project = ProjectEntity(
            id = id,
            name = name.trim(),
            clientOrg = clientOrg.trim(),
            assessmentType = assessmentType,
            assetCriticality = assetCriticality,
            targetDomain = targetDomain.trim(),
            targetAppName = targetAppName.trim(),
            apiBaseUrl = apiBaseUrl.trim(),
            apkFileName = apkFileName.trim(),
            apkSha256 = existing?.apkSha256 ?: "",
            apkSummaryJson = existing?.apkSummaryJson ?: "",
            description = description.trim(),
            authorizationConfirmed = authorizationConfirmed,
            authorizedBy = authorizedBy.trim(),
            testingScope = testingScope.trim(),
            excludedTargets = excludedTargets.trim(),
            startDate = startDate.trim(),
            deadline = deadline.trim(),
            currentStage = existing?.currentStage ?: 1,
            createdAt = existing?.createdAt ?: now,
            updatedAt = now
        )
        db.projectDao().upsert(project)

        if (existing == null) {
            // Initialize 11-stage workflow & manual OWASP checklist
            val stages = MethodologyRepository.elevenStages.map { st ->
                WorkflowStageEntity(
                    id = "${id}_stage_${st.stageNumber}",
                    projectId = id,
                    stageNumber = st.stageNumber,
                    stageTitle = st.title,
                    status = if (st.stageNumber == 1 && authorizationConfirmed) WorkflowStatus.VERIFIED else WorkflowStatus.NOT_STARTED
                )
            }
            db.workflowDao().upsertStages(stages)

            val procedures = MethodologyRepository.proceduresFor(assessmentType).mapIndexed { idx, proc ->
                ManualChecklistItemEntity(
                    id = "${id}_proc_$idx",
                    projectId = id,
                    standard = proc.standard,
                    controlId = proc.controlId,
                    title = proc.title,
                    procedureSteps = proc.procedureSteps,
                    expectedResult = proc.expectedResult,
                    status = WorkflowStatus.NOT_STARTED
                )
            }
            db.workflowDao().upsertChecklist(procedures)
            settingsStore.setActiveProjectId(id)
            logAudit(id, "PROJECT_CREATED", "Created project '${project.name}' (${project.assessmentType.label}), authConfirmed=$authorizationConfirmed")
        } else {
            logAudit(id, "PROJECT_UPDATED", "Updated project '${project.name}', authConfirmed=$authorizationConfirmed")
        }
        return project
    }

    suspend fun deleteProject(projectId: String) {
        db.projectDao().deleteById(projectId)
        logAudit(null, "PROJECT_DELETED", "Deleted assessment project $projectId")
    }

    suspend fun updateStage(stage: WorkflowStageEntity) {
        db.workflowDao().updateStage(stage.copy(updatedAt = System.currentTimeMillis()))
        val proj = db.projectDao().getById(stage.projectId)
        if (proj != null) {
            db.projectDao().upsert(proj.copy(currentStage = stage.stageNumber, updatedAt = System.currentTimeMillis()))
        }
        logAudit(stage.projectId, "STAGE_UPDATED", "Stage ${stage.stageNumber} (${stage.stageTitle}) -> ${stage.status.label}")
    }

    suspend fun updateChecklistItem(item: ManualChecklistItemEntity) {
        db.workflowDao().updateChecklistItem(item.copy(updatedAt = System.currentTimeMillis()))
        logAudit(item.projectId, "MANUAL_CHECK_UPDATED", "${item.controlId} -> ${item.status.label}")
    }

    suspend fun runWebOrTlsScan(
        project: ProjectEntity,
        targetUrlInput: String,
        mode: ScanMode,
        settings: AuditorSettings,
        onProgress: (String) -> Unit
    ): Result<List<ScanCheckResultEntity>> {
        val scopeCheck = ScopeValidator.validateTargetUrl(
            rawUrl = targetUrlInput,
            authorizationConfirmed = project.authorizationConfirmed,
            authorizedDomain = project.targetDomain,
            authorizedApiBaseUrl = project.apiBaseUrl,
            testingScope = project.testingScope,
            excludedTargets = project.excludedTargets
        )
        if (scopeCheck is ScopeCheckResult.Blocked) {
            logAudit(project.id, "SCAN_BLOCKED_SCOPE", scopeCheck.reason)
            return Result.failure(IllegalStateException(scopeCheck.reason))
        }
        val allowed = scopeCheck as ScopeCheckResult.Allowed
        val startedAt = System.currentTimeMillis()
        val runId = UUID.randomUUID().toString()

        val report = TlsAndHttpAnalyzer.runScan(
            normalizedHttpsUrl = allowed.normalizedUrl,
            host = allowed.host,
            config = WebScanConfig(
                mode = mode,
                timeoutSeconds = settings.requestTimeoutSeconds,
                rateLimitDelayMs = settings.rateLimitDelayMs,
                maxRequests = settings.maxRequestsPerRun,
                enableOsvCveLookup = settings.enableOsvCveLookup
            ),
            onProgress = onProgress
        )

        val entities = persistScanOutputs(
            projectId = project.id,
            runId = runId,
            mode = mode,
            engineName = "Web & TLS Scanner",
            target = allowed.normalizedUrl,
            requestsExecuted = report.requestsExecuted,
            startedAt = startedAt,
            outputs = report.checks,
            autoRedact = settings.autoRedactEvidence
        )
        return Result.success(entities)
    }

    suspend fun runApiScan(
        project: ProjectEntity,
        apiUrlInput: String,
        mode: ScanMode,
        openApiRaw: String?,
        jwtSample: String?,
        settings: AuditorSettings,
        onProgress: (String) -> Unit
    ): Result<ApiScanReport> {
        val target = apiUrlInput.ifBlank { project.apiBaseUrl }
        val scopeCheck = ScopeValidator.validateTargetUrl(
            rawUrl = target,
            authorizationConfirmed = project.authorizationConfirmed,
            authorizedDomain = project.targetDomain,
            authorizedApiBaseUrl = project.apiBaseUrl,
            testingScope = project.testingScope,
            excludedTargets = project.excludedTargets
        )
        if (scopeCheck is ScopeCheckResult.Blocked) {
            logAudit(project.id, "API_SCAN_BLOCKED", scopeCheck.reason)
            return Result.failure(IllegalStateException(scopeCheck.reason))
        }
        val allowed = scopeCheck as ScopeCheckResult.Allowed
        val startedAt = System.currentTimeMillis()
        val runId = UUID.randomUUID().toString()

        val report = ApiSecurityAnalyzer.runApiAssessment(
            normalizedBaseUrl = allowed.normalizedUrl,
            host = allowed.host,
            mode = mode,
            openApiRaw = openApiRaw,
            jwtSample = jwtSample,
            timeoutSeconds = settings.requestTimeoutSeconds,
            rateLimitDelayMs = settings.rateLimitDelayMs,
            maxRequests = settings.maxRequestsPerRun,
            onProgress = onProgress
        )

        persistScanOutputs(
            projectId = project.id,
            runId = runId,
            mode = mode,
            engineName = "API Security Analyzer",
            target = allowed.normalizedUrl,
            requestsExecuted = report.requestsExecuted,
            startedAt = startedAt,
            outputs = report.checks,
            autoRedact = settings.autoRedactEvidence
        )
        return Result.success(report)
    }

    suspend fun runApkStaticScan(
        project: ProjectEntity,
        apkUri: Uri,
        displayName: String,
        autoRedact: Boolean
    ): Result<ApkAnalysisReport> = withContext(Dispatchers.IO) {
        val result = ApkStaticAnalyzer.analyzeFromUri(context, apkUri, displayName)
        result.onSuccess { report ->
            val startedAt = System.currentTimeMillis()
            val runId = UUID.randomUUID().toString()
            val summaryJson = JSONObject().apply {
                put("fileName", report.metadata.fileName)
                put("packageName", report.metadata.packageName)
                put("versionName", report.metadata.versionName)
                put("versionCode", report.metadata.versionCode)
                put("minSdk", report.metadata.minSdk)
                put("targetSdk", report.metadata.targetSdk)
                put("fileSizeBytes", report.metadata.fileSizeBytes)
                put("sha256", report.metadata.sha256)
                put("signingCertSubject", report.metadata.signingCertSubject)
                put("signingCertSha256", report.metadata.signingCertSha256)
                put("permissionsCount", report.metadata.permissions.size)
                put("exportedCount", report.metadata.exportedComponents.size)
                put("dexCount", report.metadata.dexCount)
            }.toString()

            db.projectDao().upsert(
                project.copy(
                    apkFileName = report.metadata.fileName,
                    apkSha256 = report.metadata.sha256,
                    apkSummaryJson = summaryJson,
                    targetAppName = project.targetAppName.ifBlank { report.metadata.packageName },
                    updatedAt = System.currentTimeMillis()
                )
            )
            persistScanOutputs(
                projectId = project.id,
                runId = runId,
                mode = ScanMode.PASSIVE,
                engineName = "APK Static Analyzer",
                target = report.metadata.packageName,
                requestsExecuted = 0,
                startedAt = startedAt,
                outputs = report.checks,
                autoRedact = autoRedact
            )
        }
        result
    }

    private suspend fun persistScanOutputs(
        projectId: String,
        runId: String,
        mode: ScanMode,
        engineName: String,
        target: String,
        requestsExecuted: Int,
        startedAt: Long,
        outputs: List<EngineCheckOutput>,
        autoRedact: Boolean
    ): List<ScanCheckResultEntity> {
        val completedAt = System.currentTimeMillis()
        db.scanDao().insertRun(
            ScanRunEntity(
                id = runId,
                projectId = projectId,
                scanMode = mode,
                engineName = engineName,
                target = target,
                requestsExecuted = requestsExecuted,
                startedAt = startedAt,
                completedAt = completedAt,
                status = "COMPLETED"
            )
        )

        val entities = outputs.mapIndexed { idx, out ->
            val excerpt = if (autoRedact) SensitiveDataRedactor.redact(out.evidenceExcerpt).sanitizedText else out.evidenceExcerpt
            val suggestionJson = out.suggestedFinding?.let { sf ->
                JSONObject().apply {
                    put("title", sf.title)
                    put("affectedAsset", sf.affectedAsset)
                    put("affectedComponent", sf.affectedComponent)
                    put("category", sf.category)
                    put("severity", sf.severity.name)
                    put("cweId", sf.cweId)
                    put("owaspRef", sf.owaspRef)
                    put("description", sf.description)
                    put("technicalEvidence", if (autoRedact) SensitiveDataRedactor.redact(sf.technicalEvidence).sanitizedText else sf.technicalEvidence)
                    put("reproductionSteps", sf.reproductionSteps)
                    put("impact", sf.impact)
                    put("likelihood", sf.likelihood)
                    put("businessRisk", sf.businessRisk)
                    put("remediation", sf.remediation)
                    put("objectivelyVerified", sf.objectivelyVerified)
                }.toString()
            } ?: ""

            ScanCheckResultEntity(
                id = "${runId}_$idx",
                scanRunId = runId,
                projectId = projectId,
                module = out.module,
                category = out.category,
                checkCode = out.checkCode,
                title = out.title,
                classification = out.classification,
                detail = out.detail,
                evidenceExcerpt = excerpt,
                limitationNote = out.limitationNote,
                requiresEnvironment = out.requiresEnvironment,
                suggestedFindingJson = suggestionJson,
                checkedAt = completedAt
            )
        }
        // Replace previous checks from identical modules so latest state is clean while ScanRunEntity keeps run history
        outputs.map { it.module }.distinct().forEach { mod ->
            db.scanDao().deleteChecksForModule(projectId, mod)
        }
        db.scanDao().insertChecks(entities)
        logAudit(projectId, "SCAN_COMPLETED", "$engineName (${mode.label}) on $target -> ${entities.size} checks")
        return entities
    }

    suspend fun promoteCheckToFinding(check: ScanCheckResultEntity): FindingEntity {
        val existing = db.findingDao().getFindingsForProjectOnce(check.projectId)
        val nextCode = "FND-${(existing.size + 1).toString().padStart(3, '0')}"

        val sf: SuggestedFindingTemplate? = if (check.suggestedFindingJson.isNotBlank()) {
            runCatching {
                val o = JSONObject(check.suggestedFindingJson)
                SuggestedFindingTemplate(
                    title = o.getString("title"),
                    affectedAsset = o.getString("affectedAsset"),
                    affectedComponent = o.getString("affectedComponent"),
                    category = o.getString("category"),
                    severity = Severity.valueOf(o.getString("severity")),
                    cweId = o.optString("cweId"),
                    owaspRef = o.optString("owaspRef"),
                    description = o.optString("description"),
                    technicalEvidence = o.optString("technicalEvidence"),
                    reproductionSteps = o.optString("reproductionSteps"),
                    impact = o.optString("impact"),
                    likelihood = o.optString("likelihood"),
                    businessRisk = o.optString("businessRisk"),
                    remediation = o.optString("remediation"),
                    objectivelyVerified = o.optBoolean("objectivelyVerified", false)
                )
            }.getOrNull()
        } else null

        val verified = sf?.objectivelyVerified == true
        val finding = FindingEntity(
            id = UUID.randomUUID().toString(),
            projectId = check.projectId,
            findingCode = nextCode,
            title = sf?.title ?: check.title,
            affectedAsset = sf?.affectedAsset ?: check.module,
            affectedComponent = sf?.affectedComponent ?: check.checkCode,
            category = sf?.category ?: check.category,
            severity = sf?.severity ?: Severity.MEDIUM,
            cvss4Score = null,
            cvss4Vector = "",
            cweId = sf?.cweId ?: "",
            owaspRef = sf?.owaspRef ?: check.checkCode,
            description = sf?.description ?: check.detail,
            technicalEvidence = sf?.technicalEvidence ?: check.evidenceExcerpt,
            reproductionSteps = sf?.reproductionSteps ?: "Reproduce via ${check.module} (${check.checkCode}).",
            impact = sf?.impact ?: "Assess impact in application context.",
            likelihood = sf?.likelihood ?: "Medium",
            businessRisk = sf?.businessRisk ?: "Review business impact.",
            remediation = sf?.remediation ?: "Apply defense-in-depth hardening.",
            verificationStatus = if (verified) WorkflowStatus.VERIFIED else WorkflowStatus.NEEDS_MANUAL_VERIFICATION,
            isVerified = verified,
            sourceModule = check.module,
            discoveredAt = System.currentTimeMillis()
        )
        db.findingDao().upsert(finding)
        logAudit(check.projectId, "FINDING_PROMOTED", "Promoted ${check.checkCode} to ${finding.findingCode}: ${finding.title}")
        return finding
    }

    suspend fun saveFinding(finding: FindingEntity, autoRedact: Boolean): FindingEntity {
        val sanitizedEvidence = if (autoRedact) {
            SensitiveDataRedactor.redact(finding.technicalEvidence).sanitizedText
        } else finding.technicalEvidence
        val clean = finding.copy(
            technicalEvidence = sanitizedEvidence,
            isVerified = finding.verificationStatus == WorkflowStatus.VERIFIED
        )
        db.findingDao().upsert(clean)
        logAudit(clean.projectId, "FINDING_SAVED", "${clean.findingCode} (${clean.severity.label}, ${clean.verificationStatus.label})")
        return clean
    }

    suspend fun deleteFinding(findingId: String, projectId: String) {
        db.findingDao().deleteById(findingId)
        logAudit(projectId, "FINDING_DELETED", "Deleted finding $findingId")
    }

    suspend fun attachEvidence(
        projectId: String,
        findingId: String?,
        type: com.example.domain.model.EvidenceType,
        title: String,
        rawContent: String,
        screenshotUri: Uri?,
        autoRedact: Boolean
    ): EvidenceEntity = withContext(Dispatchers.IO) {
        val redaction = if (autoRedact) SensitiveDataRedactor.redact(rawContent) else null
        val contentToSave = redaction?.sanitizedText ?: rawContent
        val count = redaction?.redactionCount ?: 0

        var savedPath = ""
        if (screenshotUri != null) {
            val evDir = File(context.filesDir, "evidence").apply { mkdirs() }
            val dest = File(evDir, "ev_${System.currentTimeMillis()}.jpg")
            context.contentResolver.openInputStream(screenshotUri)?.use { input ->
                dest.outputStream().use { output -> input.copyTo(output) }
                savedPath = dest.absolutePath
            }
        }

        val entity = EvidenceEntity(
            id = UUID.randomUUID().toString(),
            projectId = projectId,
            findingId = findingId,
            type = type,
            title = title.trim(),
            content = contentToSave,
            attachmentPath = savedPath,
            redactionCount = count,
            createdAt = System.currentTimeMillis()
        )
        db.evidenceDao().upsert(entity)
        logAudit(projectId, "EVIDENCE_ATTACHED", "${type.label}: ${entity.title} (redacted=$count)")
        entity
    }

    suspend fun deleteEvidence(evidence: EvidenceEntity) {
        if (evidence.attachmentPath.isNotBlank()) {
            runCatching { File(evidence.attachmentPath).delete() }
        }
        db.evidenceDao().deleteById(evidence.id)
    }

    suspend fun generateReport(
        project: ProjectEntity,
        format: ReportFormat
    ): Result<ReportHistoryEntity> = withContext(Dispatchers.IO) {
        runCatching {
            val findings = db.findingDao().getFindingsForProjectOnce(project.id)
            val checks = db.scanDao().getChecksForProjectOnce(project.id)
            val evidence = db.evidenceDao().getEvidenceForProjectOnce(project.id)
            val score = SecurityScoreCalculator.calculate(
                findings = findings.map {
                    SecurityScoreCalculator.FindingSummaryInput(it.severity, it.verificationStatus, it.isVerified)
                },
                checks = checks.map { it.classification },
                assetCriticality = project.assetCriticality
            )

            val projInput = ReportProjectInput(
                projectName = project.name,
                clientOrg = project.clientOrg,
                assessmentType = project.assessmentType.label,
                targetDomain = project.targetDomain,
                targetAppName = project.targetAppName,
                apiBaseUrl = project.apiBaseUrl,
                apkFileName = project.apkFileName,
                description = project.description,
                authorizedBy = project.authorizedBy,
                testingScope = project.testingScope,
                excludedTargets = project.excludedTargets,
                startDate = project.startDate,
                deadline = project.deadline
            )
            val findingInputs = findings.map { f ->
                ReportFindingInput(
                    id = f.findingCode,
                    title = f.title,
                    affectedAsset = f.affectedAsset,
                    affectedComponent = f.affectedComponent,
                    category = f.category,
                    severity = f.severity,
                    cvss4Score = f.cvss4Score,
                    cvss4Vector = f.cvss4Vector,
                    cweId = f.cweId,
                    owaspRef = f.owaspRef,
                    description = f.description,
                    technicalEvidence = f.technicalEvidence,
                    reproductionSteps = f.reproductionSteps,
                    impact = f.impact,
                    likelihood = f.likelihood,
                    businessRisk = f.businessRisk,
                    remediation = f.remediation,
                    status = f.verificationStatus,
                    isVerified = f.isVerified,
                    discoveredAt = f.discoveredAt,
                    retestResult = f.retestResult
                )
            }
            val checkInputs = checks.map { c ->
                ReportCheckInput(
                    module = c.module,
                    checkCode = c.checkCode,
                    title = c.title,
                    classification = c.classification,
                    detail = c.detail,
                    limitationNote = c.limitationNote
                )
            }
            val evidenceInputs = evidence.map { ev ->
                ReportEvidenceInput(
                    id = ev.id.take(8),
                    findingId = findings.firstOrNull { it.id == ev.findingId }?.findingCode,
                    type = ev.type.label,
                    title = ev.title,
                    content = ev.content,
                    createdAt = ev.createdAt
                )
            }

            val generated = when (format) {
                ReportFormat.PDF -> ReportGenerator.generatePdfReport(context, projInput, findingInputs, checkInputs, evidenceInputs, score)
                ReportFormat.CSV -> ReportGenerator.generateCsvReport(context, projInput, findingInputs, checkInputs, score)
                ReportFormat.HTML -> ReportGenerator.generateHtmlReport(context, projInput, findingInputs, checkInputs, evidenceInputs, score)
            }

            val verifiedCount = findings.count { it.isVerified || it.verificationStatus == WorkflowStatus.VERIFIED }
            val unverifiedCount = findings.size - verifiedCount
            val record = ReportHistoryEntity(
                id = UUID.randomUUID().toString(),
                projectId = project.id,
                projectName = project.name,
                format = format,
                fileName = generated.fileName,
                filePath = generated.file.absolutePath,
                securityScore = score.score,
                riskLevel = score.riskLevel.label,
                verifiedCount = verifiedCount,
                unverifiedCount = unverifiedCount
            )
            db.reportHistoryDao().insert(record)
            logAudit(project.id, "REPORT_GENERATED", "${format.label} report '${generated.fileName}' generated")
            record
        }
    }

    suspend fun exportBackupJson(): String {
        val json = BackupManager.exportWorkspaceToJson(db)
        logAudit(null, "BACKUP_EXPORTED", "Exported workspace JSON backup (${json.length} chars)")
        return json
    }

    suspend fun importBackupJson(rawJson: String): Result<BackupRestoreSummary> {
        val res = BackupManager.importWorkspaceFromJson(db, rawJson)
        res.onSuccess { summary ->
            logAudit(null, "BACKUP_RESTORED", "Restored ${summary.projectsRestored} projects, ${summary.findingsRestored} findings")
        }
        return res
    }

    suspend fun logAudit(projectId: String?, action: String, detail: String) {
        db.auditLogDao().insert(
            AuditLogEntity(
                id = UUID.randomUUID().toString(),
                projectId = projectId,
                action = action,
                detail = detail
            )
        )
    }
}
