package com.example.ui.screens

import androidx.activity.compose.BackHandler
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
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.PlaylistAddCheck
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.ManualChecklistItemEntity
import com.example.data.local.ProjectEntity
import com.example.data.local.WorkflowStageEntity
import com.example.domain.model.AssessmentType
import com.example.domain.model.AssetCriticality
import com.example.domain.model.WorkflowStatus
import com.example.security.MethodologyRepository
import com.example.ui.components.AuditorCard
import com.example.ui.components.AuthorizationGateBanner
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.StatusPass

@Composable
fun ProjectsScreen(
    projects: List<ProjectEntity>,
    activeProject: ProjectEntity?,
    stages: List<WorkflowStageEntity>,
    checklist: List<ManualChecklistItemEntity>,
    onSelectProject: (String) -> Unit,
    onSaveProject: (
        existingId: String?,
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
    ) -> Unit,
    onDeleteProject: (String) -> Unit,
    onUpdateStage: (WorkflowStageEntity, WorkflowStatus, String) -> Unit,
    onUpdateChecklistItem: (ManualChecklistItemEntity, WorkflowStatus, String) -> Unit
) {
    var searchQuery by remember { mutableStateOf("") }
    var showEditor by remember { mutableStateOf(false) }
    var editingProject by remember { mutableStateOf<ProjectEntity?>(null) }
    var viewingDetail by remember { mutableStateOf(false) }
    var projectToDelete by remember { mutableStateOf<ProjectEntity?>(null) }

    if (showEditor) {
        BackHandler { showEditor = false }
        ProjectEditorScreen(
            initial = editingProject,
            onCancel = { showEditor = false },
            onSave = { existingId, name, client, type, crit, domain, appName, apiUrl, apkName, desc, auth, authBy, scope, excl, start, deadline ->
                onSaveProject(existingId, name, client, type, crit, domain, appName, apiUrl, apkName, desc, auth, authBy, scope, excl, start, deadline)
                showEditor = false
            }
        )
        return
    }

    if (viewingDetail && activeProject != null) {
        BackHandler { viewingDetail = false }
        ProjectWorkflowDetailScreen(
            project = activeProject,
            stages = stages,
            checklist = checklist,
            onBack = { viewingDetail = false },
            onEdit = {
                editingProject = activeProject
                showEditor = true
            },
            onUpdateStage = onUpdateStage,
            onUpdateChecklistItem = onUpdateChecklistItem
        )
        return
    }

    val filtered = remember(projects, searchQuery) {
        if (searchQuery.isBlank()) projects
        else projects.filter {
            it.name.contains(searchQuery, true) ||
                it.clientOrg.contains(searchQuery, true) ||
                it.targetDomain.contains(searchQuery, true)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "ENGAGEMENTS & SCOPE",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "Assessment Projects",
                        style = MaterialTheme.typography.headlineMedium
                    )
                }
                Button(
                    onClick = {
                        editingProject = null
                        showEditor = true
                    },
                    modifier = Modifier.testTag("create_project_button")
                ) {
                    Icon(Icons.Filled.Add, contentDescription = "New Project", modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("New")
                }
            }
        }

        item {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                label = { Text("Search projects, clients, or domains") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("projects_search_input")
            )
        }

        if (filtered.isEmpty()) {
            item {
                EmptyStateCard(
                    icon = Icons.Filled.FolderOpen,
                    title = if (projects.isEmpty()) "No Projects Created" else "No Matching Projects",
                    description = "Create a security assessment project with target scope, excluded infrastructure, and explicit authorization confirmation.",
                    action = {
                        Button(onClick = {
                            editingProject = null
                            showEditor = true
                        }) {
                            Text("Create First Project")
                        }
                    }
                )
            }
        } else {
            items(filtered, key = { it.id }) { proj ->
                val isSelected = activeProject?.id == proj.id
                AuditorCard(
                    borderColor = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                    onClick = {
                        onSelectProject(proj.id)
                        viewingDetail = true
                    }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = proj.name,
                                    style = MaterialTheme.typography.titleMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                if (isSelected) {
                                    Spacer(Modifier.width(6.dp))
                                    Icon(
                                        imageVector = Icons.Filled.CheckCircle,
                                        contentDescription = "Active Project",
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                            Text(
                                text = "${proj.clientOrg.ifBlank { "Internal" }} • ${proj.assessmentType.label}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Row {
                            IconButton(
                                onClick = {
                                    editingProject = proj
                                    showEditor = true
                                }
                            ) {
                                Icon(Icons.Filled.Edit, contentDescription = "Edit project")
                            }
                            IconButton(onClick = { projectToDelete = proj }) {
                                Icon(
                                    Icons.Filled.Delete,
                                    contentDescription = "Delete project",
                                    tint = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = buildString {
                            if (proj.targetDomain.isNotBlank()) append("Domain: ${proj.targetDomain}  ")
                            if (proj.apiBaseUrl.isNotBlank()) append("API: ${proj.apiBaseUrl}  ")
                            if (proj.apkFileName.isNotBlank()) append("APK: ${proj.apkFileName}")
                        }.ifBlank { "No target endpoints attached yet" },
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = if (proj.authorizationConfirmed) "Authorized" else "Unconfirmed Scope",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (proj.authorizationConfirmed) StatusPass else MaterialTheme.colorScheme.error
                        )
                        Text(
                            text = "Stage ${proj.currentStage}/11 • Tap for Workflow",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
            }
        }
    }

    projectToDelete?.let { proj ->
        AlertDialog(
            onDismissRequest = { projectToDelete = null },
            title = { Text("Delete Project?") },
            text = { Text("Delete '${proj.name}' and all associated scan results, findings, evidence, and reports?") },
            confirmButton = {
                TextButton(
                    onClick = {
                        onDeleteProject(proj.id)
                        projectToDelete = null
                    }
                ) { Text("Delete", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { projectToDelete = null }) { Text("Cancel") }
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProjectEditorScreen(
    initial: ProjectEntity?,
    onCancel: () -> Unit,
    onSave: (
        existingId: String?,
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
    ) -> Unit
) {
    var name by remember { mutableStateOf(initial?.name ?: "") }
    var clientOrg by remember { mutableStateOf(initial?.clientOrg ?: "") }
    var assessmentType by remember { mutableStateOf(initial?.assessmentType ?: AssessmentType.COMBINED) }
    var criticality by remember { mutableStateOf(initial?.assetCriticality ?: AssetCriticality.MEDIUM) }
    var targetDomain by remember { mutableStateOf(initial?.targetDomain ?: "") }
    var targetAppName by remember { mutableStateOf(initial?.targetAppName ?: "") }
    var apiBaseUrl by remember { mutableStateOf(initial?.apiBaseUrl ?: "") }
    var apkFileName by remember { mutableStateOf(initial?.apkFileName ?: "") }
    var description by remember { mutableStateOf(initial?.description ?: "") }
    var authorizationConfirmed by remember { mutableStateOf(initial?.authorizationConfirmed ?: false) }
    var authorizedBy by remember { mutableStateOf(initial?.authorizedBy ?: "") }
    var testingScope by remember { mutableStateOf(initial?.testingScope ?: "") }
    var excludedTargets by remember { mutableStateOf(initial?.excludedTargets ?: "") }
    var startDate by remember { mutableStateOf(initial?.startDate ?: "2026-12-01") }
    var deadline by remember { mutableStateOf(initial?.deadline ?: "2026-12-15") }
    var validationError by remember { mutableStateOf<String?>(null) }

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
            Text(
                text = if (initial == null) "New Security Project" else "Edit Project",
                style = MaterialTheme.typography.headlineSmall
            )
        }

        OutlinedTextField(
            value = name,
            onValueChange = { name = it },
            label = { Text("Project Name *") },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("project_name_input")
        )
        OutlinedTextField(
            value = clientOrg,
            onValueChange = { clientOrg = it },
            label = { Text("Client or Organization") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Text("Assessment Type", style = MaterialTheme.typography.labelLarge)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            AssessmentType.entries.forEach { t ->
                FilterChip(
                    selected = assessmentType == t,
                    onClick = { assessmentType = t },
                    label = { Text(t.label, style = MaterialTheme.typography.labelSmall) }
                )
            }
        }

        Text("Asset Criticality Weight", style = MaterialTheme.typography.labelLarge)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            AssetCriticality.entries.forEach { c ->
                FilterChip(
                    selected = criticality == c,
                    onClick = { criticality = c },
                    label = { Text("${c.name} (x${c.weight})", style = MaterialTheme.typography.labelSmall) }
                )
            }
        }

        OutlinedTextField(
            value = targetDomain,
            onValueChange = { targetDomain = it },
            label = { Text("Authorized Target Domain (e.g. app.example.com)") },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("project_domain_input")
        )
        OutlinedTextField(
            value = targetAppName,
            onValueChange = { targetAppName = it },
            label = { Text("Target Application Name / Package") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = apiBaseUrl,
            onValueChange = { apiBaseUrl = it },
            label = { Text("Authorized API Base URL (e.g. https://api.example.com/v1)") },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("project_api_input")
        )
        OutlinedTextField(
            value = apkFileName,
            onValueChange = { apkFileName = it },
            label = { Text("APK Filename (populated on upload or enter label)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = description,
            onValueChange = { description = it },
            label = { Text("Assessment Description & Objectives") },
            minLines = 2,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = testingScope,
            onValueChange = { testingScope = it },
            label = { Text("Authorized Testing Scope (in-scope hosts/CIDRs/endpoints)") },
            minLines = 2,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = excludedTargets,
            onValueChange = { excludedTargets = it },
            label = { Text("Excluded Targets (out-of-scope hosts/paths, comma-separated)") },
            minLines = 2,
            modifier = Modifier.fillMaxWidth()
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = startDate,
                onValueChange = { startDate = it },
                label = { Text("Start Date") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            OutlinedTextField(
                value = deadline,
                onValueChange = { deadline = it },
                label = { Text("Deadline") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
        }

        AuditorCard(
            borderColor = if (authorizationConfirmed) StatusPass else MaterialTheme.colorScheme.error
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
            ) {
                Checkbox(
                    checked = authorizationConfirmed,
                    onCheckedChange = { authorizationConfirmed = it },
                    modifier = Modifier.testTag("project_auth_checkbox")
                )
                Spacer(Modifier.width(6.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Explicit Authorization Confirmation",
                        style = MaterialTheme.typography.titleSmall
                    )
                    Text(
                        text = "I confirm I hold explicit written authorization to test only the targets defined in scope above, without scanning unrelated third-party infrastructure.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = authorizedBy,
                onValueChange = { authorizedBy = it },
                label = { Text("Authorizing Stakeholder / Document Reference") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }

        validationError?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(onClick = onCancel, modifier = Modifier.weight(1f)) {
                Text("Cancel")
            }
            Button(
                onClick = {
                    if (name.isBlank()) {
                        validationError = "Project name is required."
                        return@Button
                    }
                    onSave(
                        initial?.id,
                        name,
                        clientOrg,
                        assessmentType,
                        criticality,
                        targetDomain,
                        targetAppName,
                        apiBaseUrl,
                        apkFileName,
                        description,
                        authorizationConfirmed,
                        authorizedBy,
                        testingScope,
                        excludedTargets,
                        startDate,
                        deadline
                    )
                },
                modifier = Modifier
                    .weight(1f)
                    .testTag("save_project_button")
            ) {
                Text("Save Project")
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun ProjectWorkflowDetailScreen(
    project: ProjectEntity,
    stages: List<WorkflowStageEntity>,
    checklist: List<ManualChecklistItemEntity>,
    onBack: () -> Unit,
    onEdit: () -> Unit,
    onUpdateStage: (WorkflowStageEntity, WorkflowStatus, String) -> Unit,
    onUpdateChecklistItem: (ManualChecklistItemEntity, WorkflowStatus, String) -> Unit
) {
    var selectedTab by remember { mutableIntStateOf(0) }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to projects")
                }
                Column {
                    Text(
                        text = project.name,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = project.assessmentType.label,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            OutlinedButton(onClick = onEdit) {
                Icon(Icons.Filled.Edit, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("Edit")
            }
        }

        TabRow(selectedTabIndex = selectedTab) {
            Tab(
                selected = selectedTab == 0,
                onClick = { selectedTab = 0 },
                text = { Text("11-Stage Flow") },
                icon = { Icon(Icons.Filled.GppGood, contentDescription = null, modifier = Modifier.size(18.dp)) }
            )
            Tab(
                selected = selectedTab == 1,
                onClick = { selectedTab = 1 },
                text = { Text("Manual Checks (${checklist.size})") },
                icon = { Icon(Icons.Filled.PlaylistAddCheck, contentDescription = null, modifier = Modifier.size(18.dp)) }
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                AuthorizationGateBanner(
                    authorized = project.authorizationConfirmed,
                    projectName = project.name
                )
            }

            if (selectedTab == 0) {
                items(stages, key = { it.id }) { stage ->
                    StageCard(stage = stage, onUpdate = onUpdateStage)
                }
            } else {
                item {
                    SectionHeader(
                        title = "Manual Penetration Testing Procedures",
                        subtitle = "Guided OWASP WSTG / MASVS / API Top 10 human verification"
                    )
                }
                items(checklist, key = { it.id }) { item ->
                    ManualChecklistCard(item = item, onUpdate = onUpdateChecklistItem)
                }
            }
        }
    }
}

@Composable
private fun StageCard(
    stage: WorkflowStageEntity,
    onUpdate: (WorkflowStageEntity, WorkflowStatus, String) -> Unit
) {
    var statusMenu by remember { mutableStateOf(false) }
    var editingNotes by remember { mutableStateOf(false) }
    var notesDraft by remember(stage.id, stage.notes) { mutableStateOf(stage.notes) }

    AuditorCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "STAGE ${stage.stageNumber}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = stage.stageTitle,
                    style = MaterialTheme.typography.titleSmall
                )
            }
            Box {
                OutlinedButton(onClick = { statusMenu = true }) {
                    Text(stage.status.label, style = MaterialTheme.typography.labelSmall)
                }
                DropdownMenu(expanded = statusMenu, onDismissRequest = { statusMenu = false }) {
                    WorkflowStatus.entries.forEach { st ->
                        DropdownMenuItem(
                            text = { Text(st.label) },
                            onClick = {
                                onUpdate(stage, st, notesDraft)
                                statusMenu = false
                            }
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            StatusPill(stage.status)
            TextButton(onClick = { editingNotes = !editingNotes }) {
                Text(if (editingNotes) "Close Notes" else "Notes (${if (stage.notes.isBlank()) "0" else "Saved"})")
            }
        }
        if (editingNotes) {
            OutlinedTextField(
                value = notesDraft,
                onValueChange = { notesDraft = it },
                label = { Text("Stage Notes") },
                minLines = 2,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(6.dp))
            Button(onClick = {
                onUpdate(stage, stage.status, notesDraft)
                editingNotes = false
            }) {
                Text("Save Stage Notes")
            }
        }
    }
}

@Composable
private fun ManualChecklistCard(
    item: ManualChecklistItemEntity,
    onUpdate: (ManualChecklistItemEntity, WorkflowStatus, String) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    var statusMenu by remember { mutableStateOf(false) }
    var notesDraft by remember(item.id, item.testerNotes) { mutableStateOf(item.testerNotes) }

    AuditorCard(onClick = { expanded = !expanded }) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "${item.standard} • ${item.controlId}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(item.title, style = MaterialTheme.typography.titleSmall)
            }
            StatusPill(item.status)
        }

        if (expanded) {
            Spacer(Modifier.height(8.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
            Spacer(Modifier.height(8.dp))
            Text("Test Procedure:", style = MaterialTheme.typography.labelLarge)
            Text(item.procedureSteps, style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(6.dp))
            Text("Expected Safe Result:", style = MaterialTheme.typography.labelLarge)
            Text(item.expectedResult, style = MaterialTheme.typography.bodySmall, color = StatusPass)
            MethodologyRepository.guidanceFor(item.controlId)?.let { guide ->
                Spacer(Modifier.height(8.dp))
                Text("Why Experts Test This:", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                Text(guide.whyExpertsTest, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(6.dp))
                Text("Secure Implementation Example:", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                Text(guide.secureFixExample, style = MaterialTheme.typography.labelSmall)
            }
            Spacer(Modifier.height(8.dp))

            OutlinedTextField(
                value = notesDraft,
                onValueChange = { notesDraft = it },
                label = { Text("Tester Observations & Verification Notes") },
                minLines = 2,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Box {
                    OutlinedButton(onClick = { statusMenu = true }) {
                        Text("Status: ${item.status.label}", style = MaterialTheme.typography.labelSmall)
                    }
                    DropdownMenu(expanded = statusMenu, onDismissRequest = { statusMenu = false }) {
                        WorkflowStatus.entries.forEach { st ->
                            DropdownMenuItem(
                                text = { Text(st.label) },
                                onClick = {
                                    onUpdate(item, st, notesDraft)
                                    statusMenu = false
                                }
                            )
                        }
                    }
                }
                Button(onClick = { onUpdate(item, item.status, notesDraft) }) {
                    Text("Save")
                }
            }
        }
    }
}
