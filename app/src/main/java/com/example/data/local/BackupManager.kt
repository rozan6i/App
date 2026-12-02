package com.example.data.local

import com.example.domain.model.AssessmentType
import com.example.domain.model.AssetCriticality
import com.example.domain.model.CheckClassification
import com.example.domain.model.EvidenceType
import com.example.domain.model.ScanMode
import com.example.domain.model.Severity
import com.example.domain.model.WorkflowStatus
import com.example.security.SensitiveDataRedactor
import org.json.JSONArray
import org.json.JSONObject

data class BackupRestoreSummary(
    val projectsRestored: Int,
    val findingsRestored: Int,
    val evidenceRestored: Int
)

/**
 * Full workspace JSON Export & Import (Backup and Restore).
 * Automatically runs SensitiveDataRedactor on all exported technical evidence.
 */
object BackupManager {

    suspend fun exportWorkspaceToJson(db: AppDatabase): String {
        val projects = db.projectDao().getAllOnce()
        val stages = db.workflowDao().getAllStagesOnce()
        val checklists = db.workflowDao().getAllChecklistOnce()
        val findings = db.findingDao().getAllFindingsOnce()
        val evidence = db.evidenceDao().getAllEvidenceOnce()
        val scanRuns = db.scanDao().getAllRunsOnce()
        val checks = db.scanDao().getAllChecksOnce()

        val root = JSONObject().apply {
            put("schemaVersion", 1)
            put("exportedAt", System.currentTimeMillis())
            put("projects", JSONArray().apply {
                projects.forEach { p ->
                    put(JSONObject().apply {
                        put("id", p.id)
                        put("name", p.name)
                        put("clientOrg", p.clientOrg)
                        put("assessmentType", p.assessmentType.name)
                        put("assetCriticality", p.assetCriticality.name)
                        put("targetDomain", p.targetDomain)
                        put("targetAppName", p.targetAppName)
                        put("apiBaseUrl", p.apiBaseUrl)
                        put("apkFileName", p.apkFileName)
                        put("apkSha256", p.apkSha256)
                        put("description", p.description)
                        put("authorizationConfirmed", p.authorizationConfirmed)
                        put("authorizedBy", p.authorizedBy)
                        put("testingScope", p.testingScope)
                        put("excludedTargets", p.excludedTargets)
                        put("startDate", p.startDate)
                        put("deadline", p.deadline)
                        put("currentStage", p.currentStage)
                        put("createdAt", p.createdAt)
                        put("updatedAt", p.updatedAt)
                    })
                }
            })
            put("stages", JSONArray().apply {
                stages.forEach { s ->
                    put(JSONObject().apply {
                        put("id", s.id)
                        put("projectId", s.projectId)
                        put("stageNumber", s.stageNumber)
                        put("stageTitle", s.stageTitle)
                        put("status", s.status.name)
                        put("notes", s.notes)
                        put("updatedAt", s.updatedAt)
                    })
                }
            })
            put("checklists", JSONArray().apply {
                checklists.forEach { c ->
                    put(JSONObject().apply {
                        put("id", c.id)
                        put("projectId", c.projectId)
                        put("standard", c.standard)
                        put("controlId", c.controlId)
                        put("title", c.title)
                        put("procedureSteps", c.procedureSteps)
                        put("expectedResult", c.expectedResult)
                        put("status", c.status.name)
                        put("testerNotes", c.testerNotes)
                        put("updatedAt", c.updatedAt)
                    })
                }
            })
            put("findings", JSONArray().apply {
                findings.forEach { f ->
                    put(JSONObject().apply {
                        put("id", f.id)
                        put("projectId", f.projectId)
                        put("findingCode", f.findingCode)
                        put("title", f.title)
                        put("affectedAsset", f.affectedAsset)
                        put("affectedComponent", f.affectedComponent)
                        put("category", f.category)
                        put("severity", f.severity.name)
                        if (f.cvss4Score != null) put("cvss4Score", f.cvss4Score)
                        put("cvss4Vector", f.cvss4Vector)
                        put("cweId", f.cweId)
                        put("owaspRef", f.owaspRef)
                        put("description", f.description)
                        put("technicalEvidence", SensitiveDataRedactor.redact(f.technicalEvidence).sanitizedText)
                        put("reproductionSteps", f.reproductionSteps)
                        put("impact", f.impact)
                        put("likelihood", f.likelihood)
                        put("businessRisk", f.businessRisk)
                        put("remediation", f.remediation)
                        put("verificationStatus", f.verificationStatus.name)
                        put("isVerified", f.isVerified)
                        put("sourceModule", f.sourceModule)
                        put("discoveredAt", f.discoveredAt)
                        put("retestResult", f.retestResult)
                        if (f.retestedAt != null) put("retestedAt", f.retestedAt)
                    })
                }
            })
            put("evidence", JSONArray().apply {
                evidence.forEach { ev ->
                    put(JSONObject().apply {
                        put("id", ev.id)
                        put("projectId", ev.projectId)
                        if (ev.findingId != null) put("findingId", ev.findingId)
                        put("type", ev.type.name)
                        put("title", ev.title)
                        put("content", SensitiveDataRedactor.redact(ev.content).sanitizedText)
                        put("redactionCount", ev.redactionCount)
                        put("createdAt", ev.createdAt)
                    })
                }
            })
            put("scanRuns", JSONArray().apply {
                scanRuns.forEach { r ->
                    put(JSONObject().apply {
                        put("id", r.id)
                        put("projectId", r.projectId)
                        put("scanMode", r.scanMode.name)
                        put("engineName", r.engineName)
                        put("target", r.target)
                        put("requestsExecuted", r.requestsExecuted)
                        put("startedAt", r.startedAt)
                        put("completedAt", r.completedAt)
                        put("status", r.status)
                    })
                }
            })
            put("scanChecks", JSONArray().apply {
                checks.forEach { chk ->
                    put(JSONObject().apply {
                        put("id", chk.id)
                        put("scanRunId", chk.scanRunId)
                        put("projectId", chk.projectId)
                        put("module", chk.module)
                        put("category", chk.category)
                        put("checkCode", chk.checkCode)
                        put("title", chk.title)
                        put("classification", chk.classification.name)
                        put("detail", chk.detail)
                        put("evidenceExcerpt", SensitiveDataRedactor.redact(chk.evidenceExcerpt).sanitizedText)
                        put("limitationNote", chk.limitationNote)
                        put("requiresEnvironment", chk.requiresEnvironment)
                        put("checkedAt", chk.checkedAt)
                    })
                }
            })
        }
        return root.toString(2)
    }

    suspend fun importWorkspaceFromJson(db: AppDatabase, rawJson: String): Result<BackupRestoreSummary> = runCatching {
        val root = JSONObject(rawJson)
        val projectsArr = root.optJSONArray("projects") ?: JSONArray()
        var pCount = 0
        for (i in 0 until projectsArr.length()) {
            val o = projectsArr.getJSONObject(i)
            val entity = ProjectEntity(
                id = o.getString("id"),
                name = o.getString("name"),
                clientOrg = o.optString("clientOrg"),
                assessmentType = runCatching { AssessmentType.valueOf(o.getString("assessmentType")) }.getOrDefault(AssessmentType.WEBSITE),
                assetCriticality = runCatching { AssetCriticality.valueOf(o.optString("assetCriticality")) }.getOrDefault(AssetCriticality.MEDIUM),
                targetDomain = o.optString("targetDomain"),
                targetAppName = o.optString("targetAppName"),
                apiBaseUrl = o.optString("apiBaseUrl"),
                apkFileName = o.optString("apkFileName"),
                apkSha256 = o.optString("apkSha256"),
                description = o.optString("description"),
                authorizationConfirmed = o.optBoolean("authorizationConfirmed", false),
                authorizedBy = o.optString("authorizedBy"),
                testingScope = o.optString("testingScope"),
                excludedTargets = o.optString("excludedTargets"),
                startDate = o.optString("startDate"),
                deadline = o.optString("deadline"),
                currentStage = o.optInt("currentStage", 1),
                createdAt = o.optLong("createdAt", System.currentTimeMillis()),
                updatedAt = o.optLong("updatedAt", System.currentTimeMillis())
            )
            db.projectDao().upsert(entity)
            pCount++
        }

        val stagesArr = root.optJSONArray("stages") ?: JSONArray()
        val stages = (0 until stagesArr.length()).map { i ->
            val o = stagesArr.getJSONObject(i)
            WorkflowStageEntity(
                id = o.getString("id"),
                projectId = o.getString("projectId"),
                stageNumber = o.getInt("stageNumber"),
                stageTitle = o.getString("stageTitle"),
                status = runCatching { WorkflowStatus.valueOf(o.getString("status")) }.getOrDefault(WorkflowStatus.NOT_STARTED),
                notes = o.optString("notes"),
                updatedAt = o.optLong("updatedAt", System.currentTimeMillis())
            )
        }
        if (stages.isNotEmpty()) db.workflowDao().upsertStages(stages)

        val checklistsArr = root.optJSONArray("checklists") ?: JSONArray()
        val checklists = (0 until checklistsArr.length()).map { i ->
            val o = checklistsArr.getJSONObject(i)
            ManualChecklistItemEntity(
                id = o.getString("id"),
                projectId = o.getString("projectId"),
                standard = o.getString("standard"),
                controlId = o.getString("controlId"),
                title = o.getString("title"),
                procedureSteps = o.optString("procedureSteps"),
                expectedResult = o.optString("expectedResult"),
                status = runCatching { WorkflowStatus.valueOf(o.getString("status")) }.getOrDefault(WorkflowStatus.NOT_STARTED),
                testerNotes = o.optString("testerNotes"),
                updatedAt = o.optLong("updatedAt", System.currentTimeMillis())
            )
        }
        if (checklists.isNotEmpty()) db.workflowDao().upsertChecklist(checklists)

        val findingsArr = root.optJSONArray("findings") ?: JSONArray()
        val findings = (0 until findingsArr.length()).map { i ->
            val o = findingsArr.getJSONObject(i)
            FindingEntity(
                id = o.getString("id"),
                projectId = o.getString("projectId"),
                findingCode = o.optString("findingCode", "FND-001"),
                title = o.getString("title"),
                affectedAsset = o.optString("affectedAsset"),
                affectedComponent = o.optString("affectedComponent"),
                category = o.optString("category"),
                severity = runCatching { Severity.valueOf(o.getString("severity")) }.getOrDefault(Severity.MEDIUM),
                cvss4Score = if (o.has("cvss4Score") && !o.isNull("cvss4Score")) o.getDouble("cvss4Score") else null,
                cvss4Vector = o.optString("cvss4Vector"),
                cweId = o.optString("cweId"),
                owaspRef = o.optString("owaspRef"),
                description = o.optString("description"),
                technicalEvidence = o.optString("technicalEvidence"),
                reproductionSteps = o.optString("reproductionSteps"),
                impact = o.optString("impact"),
                likelihood = o.optString("likelihood"),
                businessRisk = o.optString("businessRisk"),
                remediation = o.optString("remediation"),
                verificationStatus = runCatching { WorkflowStatus.valueOf(o.getString("verificationStatus")) }.getOrDefault(WorkflowStatus.NEEDS_MANUAL_VERIFICATION),
                isVerified = o.optBoolean("isVerified", false),
                sourceModule = o.optString("sourceModule", "Imported"),
                discoveredAt = o.optLong("discoveredAt", System.currentTimeMillis()),
                retestResult = o.optString("retestResult"),
                retestedAt = if (o.has("retestedAt") && !o.isNull("retestedAt")) o.getLong("retestedAt") else null
            )
        }
        if (findings.isNotEmpty()) db.findingDao().upsertAll(findings)

        val evArr = root.optJSONArray("evidence") ?: JSONArray()
        val evidence = (0 until evArr.length()).map { i ->
            val o = evArr.getJSONObject(i)
            EvidenceEntity(
                id = o.getString("id"),
                projectId = o.getString("projectId"),
                findingId = if (o.has("findingId") && !o.isNull("findingId")) o.getString("findingId") else null,
                type = runCatching { EvidenceType.valueOf(o.getString("type")) }.getOrDefault(EvidenceType.TEST_NOTE),
                title = o.getString("title"),
                content = o.optString("content"),
                attachmentPath = "",
                redactionCount = o.optInt("redactionCount", 0),
                createdAt = o.optLong("createdAt", System.currentTimeMillis())
            )
        }
        if (evidence.isNotEmpty()) db.evidenceDao().upsertAll(evidence)

        val runsArr = root.optJSONArray("scanRuns") ?: JSONArray()
        for (i in 0 until runsArr.length()) {
            val o = runsArr.getJSONObject(i)
            db.scanDao().insertRun(
                ScanRunEntity(
                    id = o.getString("id"),
                    projectId = o.getString("projectId"),
                    scanMode = runCatching { ScanMode.valueOf(o.getString("scanMode")) }.getOrDefault(ScanMode.PASSIVE),
                    engineName = o.optString("engineName"),
                    target = o.optString("target"),
                    requestsExecuted = o.optInt("requestsExecuted", 0),
                    startedAt = o.optLong("startedAt", System.currentTimeMillis()),
                    completedAt = o.optLong("completedAt", System.currentTimeMillis()),
                    status = o.optString("status", "COMPLETED")
                )
            )
        }

        val checksArr = root.optJSONArray("scanChecks") ?: JSONArray()
        val checks = (0 until checksArr.length()).map { i ->
            val o = checksArr.getJSONObject(i)
            ScanCheckResultEntity(
                id = o.getString("id"),
                scanRunId = o.getString("scanRunId"),
                projectId = o.getString("projectId"),
                module = o.optString("module"),
                category = o.optString("category"),
                checkCode = o.optString("checkCode"),
                title = o.optString("title"),
                classification = runCatching { CheckClassification.valueOf(o.getString("classification")) }.getOrDefault(CheckClassification.NOT_TESTED),
                detail = o.optString("detail"),
                evidenceExcerpt = o.optString("evidenceExcerpt"),
                limitationNote = o.optString("limitationNote"),
                requiresEnvironment = o.optString("requiresEnvironment"),
                checkedAt = o.optLong("checkedAt", System.currentTimeMillis())
            )
        }
        if (checks.isNotEmpty()) db.scanDao().insertChecks(checks)

        BackupRestoreSummary(pCount, findings.size, evidence.size)
    }
}
