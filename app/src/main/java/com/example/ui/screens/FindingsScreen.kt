package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import coil.compose.AsyncImage
import com.example.data.local.EvidenceEntity
import com.example.data.local.FindingEntity
import com.example.data.local.ProjectEntity
import com.example.domain.model.Cvss4Metrics
import com.example.domain.model.EvidenceType
import com.example.domain.model.Severity
import com.example.domain.model.WorkflowStatus
import com.example.ui.components.AuditorCard
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.SectionHeader
import com.example.ui.components.SeverityBadge
import com.example.ui.components.StatusPill
import com.example.ui.theme.StatusPass
import com.example.ui.theme.StatusWarning
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

private enum class FindingSortOrder(val label: String) {
    SEVERITY_DESC("Highest Severity"),
    NEWEST("Newest First"),
    STATUS("Status")
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FindingsScreen(
    activeProject: ProjectEntity?,
    findings: List<FindingEntity>,
    evidenceList: List<EvidenceEntity>,
    onSaveFinding: (FindingEntity) -> Unit,
    onDeleteFinding: (FindingEntity) -> Unit,
    onAttachEvidence: (String?, EvidenceType, String, String, Uri?) -> Unit,
    onDeleteEvidence: (EvidenceEntity) -> Unit,
    onGoToProjects: () -> Unit
) {
    var searchQuery by remember { mutableStateOf("") }
    var severityFilter by remember { mutableStateOf<Severity?>(null) }
    var verifiedOnly by remember { mutableStateOf(false) }
    var sortOrder by remember { mutableStateOf(FindingSortOrder.SEVERITY_DESC) }
    var editingFinding by remember { mutableStateOf<FindingEntity?>(null) }
    var creatingNew by remember { mutableStateOf(false) }
    var showEvidenceDialog by remember { mutableStateOf(false) }

    if (activeProject == null) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp)
        ) {
            item {
                EmptyStateCard(
                    icon = Icons.Filled.BugReport,
                    title = "No Active Project",
                    description = "Select or create a project to manage vulnerability findings and evidence.",
                    action = { Button(onClick = onGoToProjects) { Text("Go to Projects") } }
                )
            }
        }
        return
    }

    if (creatingNew || editingFinding != null) {
        BackHandler {
            creatingNew = false
            editingFinding = null
        }
        val base = editingFinding ?: FindingEntity(
            id = UUID.randomUUID().toString(),
            projectId = activeProject.id,
            findingCode = "FND-${(findings.size + 1).toString().padStart(3, '0')}",
            title = "",
            affectedAsset = activeProject.targetDomain.ifBlank { activeProject.targetAppName },
            affectedComponent = "",
            category = "Application Security",
            severity = Severity.MEDIUM,
            cvss4Score = null,
            cvss4Vector = "",
            cweId = "",
            owaspRef = "",
            description = "",
            technicalEvidence = "",
            reproductionSteps = "",
            impact = "",
            likelihood = "Medium",
            businessRisk = "",
            remediation = "",
            verificationStatus = WorkflowStatus.NEEDS_MANUAL_VERIFICATION,
            isVerified = false,
            sourceModule = "Manual Testing",
            discoveredAt = System.currentTimeMillis()
        )
        FindingEditorScreen(
            initial = base,
            linkedEvidence = evidenceList.filter { it.findingId == base.id },
            onBack = {
                creatingNew = false
                editingFinding = null
            },
            onSave = { updated ->
                onSaveFinding(updated)
                creatingNew = false
                editingFinding = null
            },
            onDelete = if (editingFinding != null) {
                {
                    onDeleteFinding(base)
                    editingFinding = null
                }
            } else null,
            onAttachEvidence = { type, title, content, uri ->
                onAttachEvidence(base.id, type, title, content, uri)
            },
            onDeleteEvidence = onDeleteEvidence
        )
        return
    }

    if (showEvidenceDialog) {
        BackHandler { showEvidenceDialog = false }
        EvidenceAddScreen(
            findingId = null,
            onCancel = { showEvidenceDialog = false },
            onSave = { type, title, content, uri ->
                onAttachEvidence(null, type, title, content, uri)
                showEvidenceDialog = false
            }
        )
        return
    }

    val filtered = remember(findings, searchQuery, severityFilter, verifiedOnly, sortOrder) {
        val base = findings.filter { f ->
            (severityFilter == null || f.severity == severityFilter) &&
                (!verifiedOnly || f.isVerified) &&
                (searchQuery.isBlank() ||
                    f.title.contains(searchQuery, true) ||
                    f.findingCode.contains(searchQuery, true) ||
                    f.cweId.contains(searchQuery, true) ||
                    f.affectedAsset.contains(searchQuery, true))
        }
        when (sortOrder) {
            FindingSortOrder.SEVERITY_DESC -> base.sortedByDescending { it.severity.rank }
            FindingSortOrder.NEWEST -> base.sortedByDescending { it.discoveredAt }
            FindingSortOrder.STATUS -> base.sortedBy { it.verificationStatus.name }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .imePadding(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "VULNERABILITY REGISTER",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "Findings & Evidence",
                        style = MaterialTheme.typography.headlineMedium
                    )
                }
                Button(
                    onClick = { creatingNew = true },
                    modifier = Modifier.testTag("add_finding_btn")
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Finding")
                }
            }
        }

        item {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                label = { Text("Search findings, IDs, CWE, or assets") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("findings_search_input")
            )
        }

        item {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilterChip(
                    selected = verifiedOnly,
                    onClick = { verifiedOnly = !verifiedOnly },
                    label = { Text("Verified Only") },
                    leadingIcon = { Icon(Icons.Filled.Verified, contentDescription = null, modifier = Modifier.size(16.dp)) }
                )
                Severity.entries.forEach { sev ->
                    FilterChip(
                        selected = severityFilter == sev,
                        onClick = { severityFilter = if (severityFilter == sev) null else sev },
                        label = { Text(sev.label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FindingSortOrder.entries.forEach { ord ->
                    FilterChip(
                        selected = sortOrder == ord,
                        onClick = { sortOrder = ord },
                        label = { Text(ord.label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                EmptyStateCard(
                    icon = Icons.Filled.BugReport,
                    title = "No Findings Recorded",
                    description = "Promote a verified check from the Scan tab or log a manual vulnerability finding.",
                    action = {
                        Button(onClick = { creatingNew = true }) {
                            Text("Record Manual Finding")
                        }
                    }
                )
            }
        } else {
            items(filtered, key = { it.id }) { finding ->
                AuditorCard(onClick = { editingFinding = finding }) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "${finding.findingCode} • ${finding.cweId.ifBlank { finding.category }}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                        SeverityBadge(finding.severity)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = finding.title,
                        style = MaterialTheme.typography.titleSmall,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Asset: ${finding.affectedAsset} (${finding.affectedComponent.ifBlank { "General" }})",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        StatusPill(finding.verificationStatus)
                        Text(
                            text = finding.cvss4Score?.let { "CVSS 4.0: $it" } ?: "CVSS: Unassigned",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        item {
            Spacer(Modifier.height(6.dp))
            SectionHeader(
                title = "Project Evidence Vault (${evidenceList.size})",
                subtitle = "Secrets, tokens & PII are automatically redacted on save",
                trailing = {
                    OutlinedButton(onClick = { showEvidenceDialog = true }) {
                        Icon(Icons.Filled.AttachFile, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Attach")
                    }
                }
            )
        }

        items(evidenceList, key = { it.id }) { ev ->
            EvidenceCard(ev = ev, onDelete = { onDeleteEvidence(ev) })
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FindingEditorScreen(
    initial: FindingEntity,
    linkedEvidence: List<EvidenceEntity>,
    onBack: () -> Unit,
    onSave: (FindingEntity) -> Unit,
    onDelete: (() -> Unit)?,
    onAttachEvidence: (EvidenceType, String, String, Uri?) -> Unit,
    onDeleteEvidence: (EvidenceEntity) -> Unit
) {
    var title by remember { mutableStateOf(initial.title) }
    var affectedAsset by remember { mutableStateOf(initial.affectedAsset) }
    var affectedComponent by remember { mutableStateOf(initial.affectedComponent) }
    var category by remember { mutableStateOf(initial.category) }
    var severity by remember { mutableStateOf(initial.severity) }
    var status by remember { mutableStateOf(initial.verificationStatus) }
    var cweId by remember { mutableStateOf(initial.cweId) }
    var owaspRef by remember { mutableStateOf(initial.owaspRef) }
    var description by remember { mutableStateOf(initial.description) }
    var technicalEvidence by remember { mutableStateOf(initial.technicalEvidence) }
    var reproductionSteps by remember { mutableStateOf(initial.reproductionSteps) }
    var impact by remember { mutableStateOf(initial.impact) }
    var likelihood by remember { mutableStateOf(initial.likelihood) }
    var businessRisk by remember { mutableStateOf(initial.businessRisk) }
    var remediation by remember { mutableStateOf(initial.remediation) }
    var retestResult by remember { mutableStateOf(initial.retestResult) }

    var assignCvss by remember { mutableStateOf(initial.cvss4Score != null) }
    var cvssMetrics by remember { mutableStateOf(Cvss4Metrics()) }
    var statusMenu by remember { mutableStateOf(false) }
    var addingEvidence by remember { mutableStateOf(false) }

    if (addingEvidence) {
        BackHandler { addingEvidence = false }
        EvidenceAddScreen(
            findingId = initial.id,
            onCancel = { addingEvidence = false },
            onSave = { type, evTitle, content, uri ->
                onAttachEvidence(type, evTitle, content, uri)
                addingEvidence = false
            }
        )
        return
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                }
                Text(initial.findingCode, style = MaterialTheme.typography.headlineSmall)
            }
            if (onDelete != null) {
                IconButton(onClick = onDelete) {
                    Icon(Icons.Filled.Delete, contentDescription = "Delete Finding", tint = MaterialTheme.colorScheme.error)
                }
            }
        }

        OutlinedTextField(value = title, onValueChange = { title = it }, label = { Text("Vulnerability Title *") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = affectedAsset, onValueChange = { affectedAsset = it }, label = { Text("Affected Asset") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = affectedComponent, onValueChange = { affectedComponent = it }, label = { Text("Affected Endpoint or App Component") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = category, onValueChange = { category = it }, label = { Text("Category") }, modifier = Modifier.fillMaxWidth())

        Text("Severity", style = MaterialTheme.typography.labelLarge)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Severity.entries.forEach { sev ->
                FilterChip(
                    selected = severity == sev,
                    onClick = { severity = sev },
                    label = { Text(sev.label, style = MaterialTheme.typography.labelSmall) }
                )
            }
        }

        Box {
            OutlinedButton(onClick = { statusMenu = true }, modifier = Modifier.fillMaxWidth()) {
                Text("Verification Status: ${status.label}")
            }
            DropdownMenu(expanded = statusMenu, onDismissRequest = { statusMenu = false }) {
                WorkflowStatus.entries.forEach { st ->
                    DropdownMenuItem(
                        text = { Text(st.label) },
                        onClick = {
                            status = st
                            statusMenu = false
                        }
                    )
                }
            }
        }

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = cweId, onValueChange = { cweId = it }, label = { Text("CWE ID (e.g. CWE-79)") }, modifier = Modifier.weight(1f))
            OutlinedTextField(value = owaspRef, onValueChange = { owaspRef = it }, label = { Text("OWASP Ref") }, modifier = Modifier.weight(1f))
        }

        // CVSS 4.0 Honest Guardrail
        AuditorCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("CVSS 4.0 Scoring", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "Assign CVSS 4.0 only when technical evidence supports verified exploitability.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(checked = assignCvss, onCheckedChange = { assignCvss = it })
            }
            if (assignCvss) {
                Spacer(Modifier.height(8.dp))
                Text("Attack Vector", style = MaterialTheme.typography.labelSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Cvss4Metrics.AttackVector.entries.forEach { av ->
                        FilterChip(
                            selected = cvssMetrics.attackVector == av,
                            onClick = { cvssMetrics = cvssMetrics.copy(attackVector = av) },
                            label = { Text(av.label, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                Text("Privileges Required", style = MaterialTheme.typography.labelSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Cvss4Metrics.PrivilegesRequired.entries.forEach { pr ->
                        FilterChip(
                            selected = cvssMetrics.privilegesRequired == pr,
                            onClick = { cvssMetrics = cvssMetrics.copy(privilegesRequired = pr) },
                            label = { Text(pr.label, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                Text("Vulnerable System Confidentiality / Integrity", style = MaterialTheme.typography.labelSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Cvss4Metrics.ImpactLevel.entries.forEach { imp ->
                        FilterChip(
                            selected = cvssMetrics.vulnConfidentiality == imp,
                            onClick = { cvssMetrics = cvssMetrics.copy(vulnConfidentiality = imp, vulnIntegrity = imp) },
                            label = { Text("VC/VI: ${imp.label}", style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                Spacer(Modifier.height(4.dp))
                val computed = cvssMetrics.calculateBaseScore()
                Text(
                    text = "Score: $computed (${cvssMetrics.suggestedSeverity().label}) • ${cvssMetrics.toVectorString()}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }

        OutlinedTextField(value = description, onValueChange = { description = it }, label = { Text("Description") }, minLines = 2, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = technicalEvidence, onValueChange = { technicalEvidence = it }, label = { Text("Technical Evidence (auto-redacted on save)") }, minLines = 3, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = reproductionSteps, onValueChange = { reproductionSteps = it }, label = { Text("Reproduction Steps") }, minLines = 2, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = impact, onValueChange = { impact = it }, label = { Text("Technical Impact") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = likelihood, onValueChange = { likelihood = it }, label = { Text("Likelihood") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = businessRisk, onValueChange = { businessRisk = it }, label = { Text("Business Risk") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = remediation, onValueChange = { remediation = it }, label = { Text("Recommended Remediation") }, minLines = 2, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = retestResult, onValueChange = { retestResult = it }, label = { Text("Retest Result") }, minLines = 2, modifier = Modifier.fillMaxWidth())

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Linked Evidence (${linkedEvidence.size})", style = MaterialTheme.typography.titleSmall)
            OutlinedButton(onClick = { addingEvidence = true }) {
                Icon(Icons.Filled.AttachFile, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("Add Evidence")
            }
        }
        linkedEvidence.forEach { ev ->
            EvidenceCard(ev = ev, onDelete = { onDeleteEvidence(ev) })
        }

        Spacer(Modifier.height(6.dp))
        Button(
            onClick = {
                if (title.isBlank()) return@Button
                onSave(
                    initial.copy(
                        title = title.trim(),
                        affectedAsset = affectedAsset.trim(),
                        affectedComponent = affectedComponent.trim(),
                        category = category.trim(),
                        severity = severity,
                        verificationStatus = status,
                        isVerified = status == WorkflowStatus.VERIFIED,
                        cweId = cweId.trim(),
                        owaspRef = owaspRef.trim(),
                        cvss4Score = if (assignCvss) cvssMetrics.calculateBaseScore() else null,
                        cvss4Vector = if (assignCvss) cvssMetrics.toVectorString() else "",
                        description = description.trim(),
                        technicalEvidence = technicalEvidence.trim(),
                        reproductionSteps = reproductionSteps.trim(),
                        impact = impact.trim(),
                        likelihood = likelihood.trim(),
                        businessRisk = businessRisk.trim(),
                        remediation = remediation.trim(),
                        retestResult = retestResult.trim(),
                        retestedAt = if (retestResult.isNotBlank()) System.currentTimeMillis() else initial.retestedAt
                    )
                )
            },
            modifier = Modifier
                .fillMaxWidth()
                .testTag("save_finding_btn")
        ) {
            Text("Save Finding")
        }
        Spacer(Modifier.height(24.dp))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EvidenceAddScreen(
    findingId: String?,
    onCancel: () -> Unit,
    onSave: (EvidenceType, String, String, Uri?) -> Unit
) {
    var evType by remember { mutableStateOf(EvidenceType.HTTP_EXCHANGE) }
    var title by remember { mutableStateOf("") }
    var content by remember { mutableStateOf("") }
    var pickedImageUri by remember { mutableStateOf<Uri?>(null) }

    val photoPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia()
    ) { uri ->
        if (uri != null) {
            pickedImageUri = uri
            evType = EvidenceType.SCREENSHOT
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onCancel) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
            }
            Text("Attach Redacted Evidence", style = MaterialTheme.typography.headlineSmall)
        }

        Text("Evidence Type", style = MaterialTheme.typography.labelLarge)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            EvidenceType.entries.forEach { t ->
                FilterChip(
                    selected = evType == t,
                    onClick = { evType = t },
                    label = { Text(t.label, style = MaterialTheme.typography.labelSmall) }
                )
            }
        }

        OutlinedTextField(
            value = title,
            onValueChange = { title = it },
            label = { Text("Evidence Title *") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = content,
            onValueChange = { content = it },
            label = { Text("HTTP Exchange / Log / Notes (Secrets & PII auto-redacted)") },
            minLines = 4,
            modifier = Modifier.fillMaxWidth()
        )

        OutlinedButton(
            onClick = {
                photoPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(Icons.Filled.Image, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text(if (pickedImageUri != null) "Screenshot Selected (Change)" else "Attach Screenshot (Photo Picker)")
        }

        pickedImageUri?.let { uri ->
            AsyncImage(
                model = uri,
                contentDescription = "Selected evidence screenshot",
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(160.dp)
                    .clip(MaterialTheme.shapes.medium)
            )
        }

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedButton(onClick = onCancel, modifier = Modifier.weight(1f)) { Text("Cancel") }
            Button(
                onClick = {
                    if (title.isBlank()) return@Button
                    onSave(evType, title, content, pickedImageUri)
                },
                modifier = Modifier.weight(1f)
            ) { Text("Save Evidence") }
        }
    }
}

@Composable
private fun EvidenceCard(
    ev: EvidenceEntity,
    onDelete: () -> Unit
) {
    val dateFmt = remember { SimpleDateFormat("MMM dd HH:mm", Locale.US) }
    AuditorCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "${ev.type.label} • ${dateFmt.format(Date(ev.createdAt))}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(ev.title, style = MaterialTheme.typography.titleSmall)
            }
            IconButton(onClick = onDelete) {
                Icon(Icons.Filled.Delete, contentDescription = "Delete Evidence", tint = MaterialTheme.colorScheme.error)
            }
        }
        if (ev.redactionCount > 0) {
            Text(
                text = "Auto-redacted ${ev.redactionCount} sensitive token/PII match(es)",
                style = MaterialTheme.typography.labelSmall,
                color = StatusPass
            )
        }
        if (ev.content.isNotBlank()) {
            Spacer(Modifier.height(4.dp))
            Text(ev.content.take(320), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (ev.attachmentPath.isNotBlank() && File(ev.attachmentPath).exists()) {
            Spacer(Modifier.height(8.dp))
            AsyncImage(
                model = File(ev.attachmentPath),
                contentDescription = ev.title,
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(130.dp)
                    .clip(MaterialTheme.shapes.small)
            )
        }
    }
}
