package com.example.ui.viewmodel

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.local.AppDatabase
import com.example.data.local.AuditLogEntity
import com.example.data.local.AuditorSettings
import com.example.data.local.EvidenceEntity
import com.example.data.local.FindingEntity
import com.example.data.local.ManualChecklistItemEntity
import com.example.data.local.ProjectEntity
import com.example.data.local.ReportHistoryEntity
import com.example.data.local.ScanCheckResultEntity
import com.example.data.local.ScanRunEntity
import com.example.data.local.SecurityRepository
import com.example.data.local.SettingsStore
import com.example.data.local.WorkflowStageEntity
import com.example.domain.model.AssessmentType
import com.example.domain.model.AssetCriticality
import com.example.domain.model.EvidenceType
import com.example.domain.model.ReportFormat
import com.example.domain.model.ScanMode
import com.example.domain.model.SecurityScoreBreakdown
import com.example.domain.model.SecurityScoreCalculator
import com.example.domain.model.WorkflowStatus
import com.example.security.ApiSecurityAnalyzer
import com.example.security.ApkMetadataSummary
import com.example.security.ParsedOpenApiSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed class ScanExecutionState {
    data object Idle : ScanExecutionState()
    data class Running(val step: String) : ScanExecutionState()
    data class Completed(val message: String) : ScanExecutionState()
    data class Error(val reason: String) : ScanExecutionState()
}

@OptIn(ExperimentalCoroutinesApi::class)
class AuditorViewModel(application: Application) : AndroidViewModel(application) {

    private val db = AppDatabase.getInstance(application)
    private val settingsStore = SettingsStore(application)
    private val repository = SecurityRepository(application, db, settingsStore)

    val settings: StateFlow<AuditorSettings> = repository.settings
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), AuditorSettings())

    val projects: StateFlow<List<ProjectEntity>> = repository.allProjects
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeProject: StateFlow<ProjectEntity?> = combine(projects, settings) { list, prefs ->
        list.firstOrNull { it.id == prefs.activeProjectId } ?: list.firstOrNull()
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    val activeStages: StateFlow<List<WorkflowStageEntity>> = activeProject.flatMapLatest { p ->
        if (p == null) flowOf(emptyList()) else repository.observeStages(p.id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeChecklist: StateFlow<List<ManualChecklistItemEntity>> = activeProject.flatMapLatest { p ->
        if (p == null) flowOf(emptyList()) else repository.observeChecklist(p.id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeScanRuns: StateFlow<List<ScanRunEntity>> = activeProject.flatMapLatest { p ->
        if (p == null) flowOf(emptyList()) else repository.observeScanRuns(p.id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeScanChecks: StateFlow<List<ScanCheckResultEntity>> = activeProject.flatMapLatest { p ->
        if (p == null) flowOf(emptyList()) else repository.observeScanChecks(p.id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeFindings: StateFlow<List<FindingEntity>> = activeProject.flatMapLatest { p ->
        if (p == null) flowOf(emptyList()) else repository.observeFindingsForProject(p.id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val allFindings: StateFlow<List<FindingEntity>> = repository.allFindings
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeEvidence: StateFlow<List<EvidenceEntity>> = activeProject.flatMapLatest { p ->
        if (p == null) flowOf(emptyList()) else repository.observeEvidenceForProject(p.id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val allReports: StateFlow<List<ReportHistoryEntity>> = repository.allReports
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val auditLogs: StateFlow<List<AuditLogEntity>> = repository.recentAuditLogs
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val scoreBreakdown: StateFlow<SecurityScoreBreakdown> = combine(
        activeProject,
        activeFindings,
        activeScanChecks
    ) { proj, findings, checks ->
        SecurityScoreCalculator.calculate(
            findings = findings.map {
                SecurityScoreCalculator.FindingSummaryInput(
                    severity = it.severity,
                    status = it.verificationStatus,
                    isVerified = it.isVerified
                )
            },
            checks = checks.map { it.classification },
            assetCriticality = proj?.assetCriticality ?: AssetCriticality.MEDIUM
        )
    }.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        SecurityScoreCalculator.calculate(emptyList(), emptyList(), AssetCriticality.MEDIUM)
    )

    private val _scanState = MutableStateFlow<ScanExecutionState>(ScanExecutionState.Idle)
    val scanState: StateFlow<ScanExecutionState> = _scanState.asStateFlow()

    private val _lastApkMetadata = MutableStateFlow<ApkMetadataSummary?>(null)
    val lastApkMetadata: StateFlow<ApkMetadataSummary?> = _lastApkMetadata.asStateFlow()

    private val _lastParsedOpenApi = MutableStateFlow<ParsedOpenApiSpec?>(null)
    val lastParsedOpenApi: StateFlow<ParsedOpenApiSpec?> = _lastParsedOpenApi.asStateFlow()

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

    fun consumeStatusMessage() {
        _statusMessage.value = null
    }

    fun showMessage(msg: String) {
        _statusMessage.value = msg
    }

    fun selectActiveProject(projectId: String) {
        viewModelScope.launch {
            settingsStore.setActiveProjectId(projectId)
            _lastApkMetadata.value = null
            _lastParsedOpenApi.value = null
            _scanState.value = ScanExecutionState.Idle
        }
    }

    fun saveProject(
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
    ) {
        viewModelScope.launch {
            val saved = repository.createOrUpdateProject(
                existingId = existingId,
                name = name,
                clientOrg = clientOrg,
                assessmentType = assessmentType,
                assetCriticality = assetCriticality,
                targetDomain = targetDomain,
                targetAppName = targetAppName,
                apiBaseUrl = apiBaseUrl,
                apkFileName = apkFileName,
                description = description,
                authorizationConfirmed = authorizationConfirmed,
                authorizedBy = authorizedBy,
                testingScope = testingScope,
                excludedTargets = excludedTargets,
                startDate = startDate,
                deadline = deadline
            )
            _statusMessage.value = "Project '${saved.name}' saved."
        }
    }

    fun deleteProject(projectId: String) {
        viewModelScope.launch {
            repository.deleteProject(projectId)
            _statusMessage.value = "Project deleted."
        }
    }

    fun updateStage(stage: WorkflowStageEntity, status: WorkflowStatus, notes: String) {
        viewModelScope.launch {
            repository.updateStage(stage.copy(status = status, notes = notes))
        }
    }

    fun updateChecklistItem(item: ManualChecklistItemEntity, status: WorkflowStatus, notes: String) {
        viewModelScope.launch {
            repository.updateChecklistItem(item.copy(status = status, testerNotes = notes))
            _statusMessage.value = "${item.controlId} updated to ${status.label}."
        }
    }

    fun runWebScan(targetUrl: String, mode: ScanMode) {
        val project = activeProject.value ?: run {
            _statusMessage.value = "Create or select a project first."
            return
        }
        viewModelScope.launch {
            _scanState.value = ScanExecutionState.Running("Validating target scope & authorization...")
            val result = repository.runWebOrTlsScan(
                project = project,
                targetUrlInput = targetUrl.ifBlank { project.targetDomain },
                mode = mode,
                settings = settings.value
            ) { step ->
                _scanState.value = ScanExecutionState.Running(step)
            }
            _scanState.value = result.fold(
                onSuccess = { checks ->
                    ScanExecutionState.Completed("Completed ${checks.size} TLS, Header & Web checks (${mode.label}).")
                },
                onFailure = { err ->
                    ScanExecutionState.Error(err.message ?: "Web scan failed.")
                }
            )
        }
    }

    fun previewOpenApiSpec(rawText: String) {
        ApiSecurityAnalyzer.parseOpenApiSpec(rawText).fold(
            onSuccess = { spec ->
                _lastParsedOpenApi.value = spec
                _statusMessage.value = "Parsed OpenAPI '${spec.title}' (${spec.endpoints.size} endpoints)."
            },
            onFailure = { err ->
                _statusMessage.value = "OpenAPI parse error: ${err.message}"
            }
        )
    }

    fun runApiScan(apiBaseUrl: String, mode: ScanMode, openApiRaw: String?, jwtSample: String?) {
        val project = activeProject.value ?: run {
            _statusMessage.value = "Create or select a project first."
            return
        }
        viewModelScope.launch {
            _scanState.value = ScanExecutionState.Running("Validating API scope & authorization...")
            val result = repository.runApiScan(
                project = project,
                apiUrlInput = apiBaseUrl.ifBlank { project.apiBaseUrl },
                mode = mode,
                openApiRaw = openApiRaw,
                jwtSample = jwtSample,
                settings = settings.value
            ) { step ->
                _scanState.value = ScanExecutionState.Running(step)
            }
            _scanState.value = result.fold(
                onSuccess = { report ->
                    _lastParsedOpenApi.value = report.parsedSpec
                    ScanExecutionState.Completed("Completed ${report.checks.size} API & OpenAPI checks (${report.requestsExecuted} safe requests).")
                },
                onFailure = { err ->
                    ScanExecutionState.Error(err.message ?: "API scan failed.")
                }
            )
        }
    }

    fun runApkScan(apkUri: Uri, displayName: String) {
        val project = activeProject.value ?: run {
            _statusMessage.value = "Create or select a project first."
            return
        }
        viewModelScope.launch {
            _scanState.value = ScanExecutionState.Running("Decoding APK manifest, signing certificate & DEX strings...")
            val result = repository.runApkStaticScan(
                project = project,
                apkUri = apkUri,
                displayName = displayName,
                autoRedact = settings.value.autoRedactEvidence
            )
            _scanState.value = result.fold(
                onSuccess = { report ->
                    _lastApkMetadata.value = report.metadata
                    ScanExecutionState.Completed("APK static analysis complete: ${report.metadata.packageName} (${report.checks.size} checks).")
                },
                onFailure = { err ->
                    ScanExecutionState.Error(err.message ?: "APK analysis failed.")
                }
            )
        }
    }

    fun promoteCheckToFinding(check: ScanCheckResultEntity) {
        viewModelScope.launch {
            val f = repository.promoteCheckToFinding(check)
            _statusMessage.value = "Created finding ${f.findingCode}: ${f.title}"
        }
    }

    fun saveFinding(finding: FindingEntity) {
        viewModelScope.launch {
            val saved = repository.saveFinding(finding, settings.value.autoRedactEvidence)
            _statusMessage.value = "Saved ${saved.findingCode} (${saved.verificationStatus.label})."
        }
    }

    fun deleteFinding(finding: FindingEntity) {
        viewModelScope.launch {
            repository.deleteFinding(finding.id, finding.projectId)
            _statusMessage.value = "Deleted ${finding.findingCode}."
        }
    }

    fun attachEvidence(
        findingId: String?,
        type: EvidenceType,
        title: String,
        rawContent: String,
        screenshotUri: Uri?
    ) {
        val project = activeProject.value ?: return
        viewModelScope.launch {
            val saved = repository.attachEvidence(
                projectId = project.id,
                findingId = findingId,
                type = type,
                title = title,
                rawContent = rawContent,
                screenshotUri = screenshotUri,
                autoRedact = settings.value.autoRedactEvidence
            )
            val redactNote = if (saved.redactionCount > 0) " (${saved.redactionCount} secret/PII item(s) auto-redacted)" else ""
            _statusMessage.value = "Evidence saved$redactNote."
        }
    }

    fun deleteEvidence(evidence: EvidenceEntity) {
        viewModelScope.launch {
            repository.deleteEvidence(evidence)
            _statusMessage.value = "Evidence removed."
        }
    }

    fun generateReport(format: ReportFormat) {
        val project = activeProject.value ?: run {
            _statusMessage.value = "Select an active project first."
            return
        }
        viewModelScope.launch {
            val res = repository.generateReport(project, format)
            _statusMessage.value = res.fold(
                onSuccess = { "Generated ${format.label} report: ${it.fileName}" },
                onFailure = { "Report failed: ${it.message}" }
            )
        }
    }

    fun exportBackupToUri(uri: Uri) {
        viewModelScope.launch {
            runCatching {
                val json = repository.exportBackupJson()
                withContext(Dispatchers.IO) {
                    getApplication<Application>().contentResolver.openOutputStream(uri)?.use { os ->
                        os.write(json.toByteArray(Charsets.UTF_8))
                    }
                }
            }.onSuccess {
                _statusMessage.value = "Workspace JSON backup exported successfully."
            }.onFailure {
                _statusMessage.value = "Backup export failed: ${it.message}"
            }
        }
    }

    fun importBackupFromUri(uri: Uri) {
        viewModelScope.launch {
            runCatching {
                val raw = withContext(Dispatchers.IO) {
                    getApplication<Application>().contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        ?: throw IllegalStateException("Cannot read selected backup file.")
                }
                repository.importBackupJson(raw).getOrThrow()
            }.onSuccess { summary ->
                _statusMessage.value = "Restored ${summary.projectsRestored} project(s), ${summary.findingsRestored} finding(s)."
            }.onFailure {
                _statusMessage.value = "Backup restore failed: ${it.message}"
            }
        }
    }

    // Settings updates
    fun setAmoledDark(enabled: Boolean) = viewModelScope.launch { settingsStore.setAmoledDark(enabled) }
    fun setAutoRedact(enabled: Boolean) = viewModelScope.launch { settingsStore.setAutoRedact(enabled) }
    fun setOsvLookup(enabled: Boolean) = viewModelScope.launch { settingsStore.setOsvLookup(enabled) }
    fun setRateLimitDelay(ms: Long) = viewModelScope.launch { settingsStore.setRateLimitDelay(ms) }
    fun setMaxRequests(max: Int) = viewModelScope.launch { settingsStore.setMaxRequests(max) }
    fun setTimeoutSeconds(sec: Long) = viewModelScope.launch { settingsStore.setTimeoutSeconds(sec) }
    fun setTesterName(name: String) = viewModelScope.launch { settingsStore.setTesterName(name) }
}
