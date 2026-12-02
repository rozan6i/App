package com.example.ui.screens

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddAlert
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Api
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.local.ManualChecklistItemEntity
import com.example.data.local.ProjectEntity
import com.example.data.local.ScanCheckResultEntity
import com.example.domain.model.CheckClassification
import com.example.domain.model.ScanMode
import com.example.security.ApiSecurityAnalyzer
import com.example.security.ApkMetadataSummary
import com.example.security.EngineCheckOutput
import com.example.security.MethodologyRepository
import com.example.security.ParsedOpenApiSpec
import com.example.ui.components.AuditorCard
import com.example.ui.components.AuthorizationGateBanner
import com.example.ui.components.ClassificationBadge
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.StatusError
import com.example.ui.theme.StatusPass
import com.example.ui.theme.StatusWarning
import com.example.ui.viewmodel.ScanExecutionState

private enum class ScanTargetTab(val label: String) {
    WEB_TLS("Website & TLS"),
    API("API & OpenAPI"),
    APK("Android APK")
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScanScreen(
    activeProject: ProjectEntity?,
    scanState: ScanExecutionState,
    checks: List<ScanCheckResultEntity>,
    checklist: List<ManualChecklistItemEntity>,
    lastApkMetadata: ApkMetadataSummary?,
    lastParsedOpenApi: ParsedOpenApiSpec?,
    onRunWebScan: (String, ScanMode) -> Unit,
    onPreviewOpenApi: (String) -> Unit,
    onRunApiScan: (String, ScanMode, String?, String?) -> Unit,
    onRunApkScan: (Uri, String) -> Unit,
    onPromoteCheckToFinding: (ScanCheckResultEntity) -> Unit,
    onGoToProjects: () -> Unit
) {
    val context = LocalContext.current
    var selectedMode by remember { mutableStateOf(ScanMode.PASSIVE) }
    var selectedTab by remember { mutableStateOf(ScanTargetTab.WEB_TLS) }
    var webUrlInput by remember(activeProject?.id) {
        mutableStateOf(activeProject?.targetDomain ?: "")
    }
    var apiUrlInput by remember(activeProject?.id) {
        mutableStateOf(activeProject?.apiBaseUrl ?: "")
    }
    var openApiText by remember { mutableStateOf("") }
    var jwtInput by remember { mutableStateOf("") }
    var localJwtCheck by remember { mutableStateOf<EngineCheckOutput?>(null) }
    var apkDetailsExpanded by remember { mutableStateOf(false) }
    var openApiEndpointsExpanded by remember { mutableStateOf(false) }
    var filterClassification by remember { mutableStateOf<CheckClassification?>(null) }

    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val fileName = queryDisplayName(context, uri) ?: "uploaded_target.apk"
            onRunApkScan(uri, fileName)
        }
    }

    val openApiPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val text = runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()
            if (!text.isNullOrBlank()) {
                openApiText = text.take(150_000)
                onPreviewOpenApi(openApiText)
            }
        }
    }

    val filteredChecks = remember(checks, filterClassification) {
        if (filterClassification == null) checks
        else checks.filter { it.classification == filterClassification }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .imePadding(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Column {
                Text(
                    text = "SECURITY SCAN ENGINE",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Target Assessment",
                    style = MaterialTheme.typography.headlineMedium
                )
            }
        }

        if (activeProject == null) {
            item {
                EmptyStateCard(
                    icon = Icons.Filled.Radar,
                    title = "Select or Create a Project",
                    description = "All automated and manual scans are bound to an authorized project scope.",
                    action = {
                        Button(onClick = onGoToProjects) {
                            Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Open Projects")
                        }
                    }
                )
            }
            return@LazyColumn
        }

        item {
            AuthorizationGateBanner(
                authorized = activeProject.authorizationConfirmed,
                projectName = activeProject.name
            )
        }

        // Scanning Mode Selector
        item {
            AuditorCard {
                Text("Scanning Mode", style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ScanMode.entries.forEach { mode ->
                        FilterChip(
                            selected = selectedMode == mode,
                            onClick = { selectedMode = mode },
                            label = { Text(mode.label) },
                            modifier = Modifier.testTag("mode_${mode.name.lowercase()}")
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = selectedMode.subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Target Engine Tabs (when not in Manual Mode)
        if (selectedMode != ScanMode.MANUAL) {
            item {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ScanTargetTab.entries.forEach { tab ->
                        FilterChip(
                            selected = selectedTab == tab,
                            onClick = { selectedTab = tab },
                            label = { Text(tab.label) },
                            leadingIcon = {
                                val icon = when (tab) {
                                    ScanTargetTab.WEB_TLS -> Icons.Filled.Language
                                    ScanTargetTab.API -> Icons.Filled.Api
                                    ScanTargetTab.APK -> Icons.Filled.Android
                                }
                                Icon(icon, contentDescription = null, modifier = Modifier.size(16.dp))
                            },
                            modifier = Modifier.testTag("scan_tab_${tab.name.lowercase()}")
                        )
                    }
                }
            }

            when (selectedTab) {
                ScanTargetTab.WEB_TLS -> {
                    item {
                        AuditorCard {
                            Text("Website, TLS & Header Analyzer", style = MaterialTheme.typography.titleSmall)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "Inspects TLS handshake, X.509 cert expiry, HTTP->HTTPS redirection, HSTS/CSP/XCTO/XFO/Referrer/Permissions headers, Set-Cookie flags, CORS origin reflection, mixed content, JS library versions (+ OSV.dev CVEs).",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(10.dp))
                            OutlinedTextField(
                                value = webUrlInput,
                                onValueChange = { webUrlInput = it },
                                label = { Text("Authorized Domain or URL") },
                                singleLine = true,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("web_target_input")
                            )
                            Spacer(Modifier.height(10.dp))
                            Button(
                                onClick = { onRunWebScan(webUrlInput, selectedMode) },
                                enabled = scanState !is ScanExecutionState.Running,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("run_web_scan_btn")
                            ) {
                                Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Run ${selectedMode.label} Web & TLS Scan")
                            }
                        }
                    }
                }

                ScanTargetTab.API -> {
                    item {
                        AuditorCard {
                            Text("API Security & OpenAPI Analyzer", style = MaterialTheme.typography.titleSmall)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "Parses OpenAPI JSON/YAML specs, inspects JWT headers/claims, checks rate-limit headers & verbose error leakage using non-destructive GET requests. BOLA/BFLA remain guided manual tests.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(10.dp))
                            OutlinedTextField(
                                value = apiUrlInput,
                                onValueChange = { apiUrlInput = it },
                                label = { Text("Authorized API Base URL") },
                                singleLine = true,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("api_target_input")
                            )
                            Spacer(Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = {
                                        openApiPicker.launch(arrayOf("application/json", "text/*", "*/*"))
                                    },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Filled.UploadFile, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Import OpenAPI")
                                }
                                OutlinedButton(
                                    onClick = { onPreviewOpenApi(openApiText) },
                                    enabled = openApiText.isNotBlank(),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Parse Spec")
                                }
                            }
                            Spacer(Modifier.height(8.dp))
                            OutlinedTextField(
                                value = openApiText,
                                onValueChange = { openApiText = it },
                                label = { Text("OpenAPI / Swagger JSON or YAML (Optional)") },
                                minLines = 3,
                                maxLines = 6,
                                modifier = Modifier.fillMaxWidth()
                            )
                            lastParsedOpenApi?.let { spec ->
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    text = "Parsed: ${spec.title} v${spec.version} • ${spec.endpoints.size} operations • Schemes: ${spec.securitySchemeNames.ifEmpty { listOf("None") }.joinToString(", ")}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = StatusPass
                                )
                                if (spec.endpoints.isNotEmpty()) {
                                    OutlinedButton(
                                        onClick = { openApiEndpointsExpanded = !openApiEndpointsExpanded },
                                        modifier = Modifier.padding(top = 4.dp)
                                    ) {
                                        Text(if (openApiEndpointsExpanded) "Hide Endpoint Inventory" else "Inspect ${spec.endpoints.size} Endpoints")
                                    }
                                    if (openApiEndpointsExpanded) {
                                        Spacer(Modifier.height(4.dp))
                                        spec.endpoints.take(20).forEach { ep ->
                                            Text(
                                                text = "${ep.method} ${ep.path} | Auth: ${if (ep.requiresAuthDeclared) "Declared" else "Public/Unspecified"}${if (ep.queryParams.isNotEmpty()) " | ?${ep.queryParams.joinToString(",")}" else ""}",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                }
                            }
                            Spacer(Modifier.height(8.dp))
                            OutlinedTextField(
                                value = jwtInput,
                                onValueChange = { jwtInput = it },
                                label = { Text("Sample JWT for Structural Review (Optional, redacted on save)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            if (jwtInput.isNotBlank()) {
                                Spacer(Modifier.height(6.dp))
                                OutlinedButton(
                                    onClick = { localJwtCheck = ApiSecurityAnalyzer.inspectJwtStructure(jwtInput) },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .testTag("inspect_jwt_local_btn")
                                ) {
                                    Text("Inspect JWT Locally (Decode Header & Claims)")
                                }
                            }
                            localJwtCheck?.let { jwtRes ->
                                Spacer(Modifier.height(8.dp))
                                AuditorCard {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(jwtRes.title, style = MaterialTheme.typography.labelLarge)
                                        ClassificationBadge(jwtRes.classification)
                                    }
                                    Spacer(Modifier.height(4.dp))
                                    Text(jwtRes.detail, style = MaterialTheme.typography.bodySmall)
                                    if (jwtRes.evidenceExcerpt.isNotBlank()) {
                                        Spacer(Modifier.height(4.dp))
                                        Text(jwtRes.evidenceExcerpt, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                            Spacer(Modifier.height(10.dp))
                            Button(
                                onClick = {
                                    onRunApiScan(
                                        apiUrlInput,
                                        selectedMode,
                                        openApiText.ifBlank { null },
                                        jwtInput.ifBlank { null }
                                    )
                                },
                                enabled = scanState !is ScanExecutionState.Running,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("run_api_scan_btn")
                            ) {
                                Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Run API Security Assessment")
                            }
                        }
                    }
                }

                ScanTargetTab.APK -> {
                    item {
                        AuditorCard {
                            Text("Android APK Static Analyzer", style = MaterialTheme.typography.titleSmall)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "Select an authorized .apk file using Android's Storage Access Framework. Parses binary AndroidManifest.xml (AXML), X.509 signing certificate, permissions, exported components, deep links, and DEX string patterns. Does NOT execute APKs.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(10.dp))
                            Button(
                                onClick = {
                                    apkPicker.launch(
                                        arrayOf(
                                            "application/vnd.android.package-archive",
                                            "application/octet-stream",
                                            "*/*"
                                        )
                                    )
                                },
                                enabled = scanState !is ScanExecutionState.Running,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("upload_apk_btn")
                            ) {
                                Icon(Icons.Filled.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Upload & Analyze APK")
                            }
                        }
                    }

                    lastApkMetadata?.let { meta ->
                        item {
                            AuditorCard(
                                borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.5f),
                                onClick = { apkDetailsExpanded = !apkDetailsExpanded }
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text("APK Static Profile", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                                    Text(if (apkDetailsExpanded) "Hide Details" else "Tap to Expand", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                                }
                                Spacer(Modifier.height(6.dp))
                                Text("Package: ${meta.packageName}", style = MaterialTheme.typography.labelMedium)
                                Text("Version: ${meta.versionName} (${meta.versionCode}) | minSdk ${meta.minSdk} / targetSdk ${meta.targetSdk}", style = MaterialTheme.typography.bodySmall)
                                Text("Size: ${meta.fileSizeBytes / 1024} KB | DEX: ${meta.dexCount} | Exported: ${meta.exportedComponents.size} | Permissions: ${meta.permissions.size}", style = MaterialTheme.typography.bodySmall)
                                Spacer(Modifier.height(4.dp))
                                Text("SHA-256: ${meta.sha256}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text("Signer: ${meta.signingCertSubject}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

                                if (apkDetailsExpanded) {
                                    Spacer(Modifier.height(8.dp))
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                                    Spacer(Modifier.height(6.dp))
                                    Text("Manifest Flags: debuggable=${meta.debuggable ?: "false"}, allowBackup=${meta.allowBackup ?: "default(true)"}, cleartext=${meta.usesCleartextTraffic ?: "unset"}, v2/v3Sig=${meta.hasV2OrV3SignatureBlock}", style = MaterialTheme.typography.labelSmall)
                                    Spacer(Modifier.height(6.dp))
                                    Text("Declared Permissions (${meta.permissions.size}):", style = MaterialTheme.typography.labelLarge)
                                    Text(
                                        text = meta.permissions.ifEmpty { listOf("None") }.joinToString("\n"),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(Modifier.height(6.dp))
                                    Text("Exported Components (${meta.exportedComponents.size}):", style = MaterialTheme.typography.labelLarge)
                                    Text(
                                        text = meta.exportedComponents.ifEmpty { listOf("None") }.joinToString("\n"),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    if (meta.deepLinks.isNotEmpty()) {
                                        Spacer(Modifier.height(6.dp))
                                        Text("Deep Links (${meta.deepLinks.size}):", style = MaterialTheme.typography.labelLarge)
                                        Text(
                                            text = meta.deepLinks.joinToString("\n"),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // Manual Mode view inside Scan screen
            item {
                SectionHeader(
                    title = "Guided Manual Procedures & Learning Guide",
                    subtitle = "Step-by-step OWASP verification + why experts test each control"
                )
            }
            items(checklist, key = { it.id }) { proc ->
                AuditorCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("${proc.standard} • ${proc.controlId}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                        StatusPill(proc.status)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(proc.title, style = MaterialTheme.typography.titleSmall)
                    Spacer(Modifier.height(4.dp))
                    Text(proc.procedureSteps, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    MethodologyRepository.guidanceFor(proc.controlId)?.let { guide ->
                        Spacer(Modifier.height(6.dp))
                        Text("Why Experts Test: ${guide.whyExpertsTest}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    }
                }
            }
        }

        // Execution Status Feedback
        when (scanState) {
            is ScanExecutionState.Running -> {
                item {
                    AuditorCard(borderColor = MaterialTheme.colorScheme.primary) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(12.dp))
                            Text(scanState.step, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            }
            is ScanExecutionState.Completed -> {
                item {
                    AuditorCard(borderColor = StatusPass) {
                        Text(scanState.message, style = MaterialTheme.typography.bodyMedium, color = StatusPass)
                    }
                }
            }
            is ScanExecutionState.Error -> {
                item {
                    AuditorCard(borderColor = StatusError) {
                        Text(scanState.reason, style = MaterialTheme.typography.bodyMedium, color = StatusError)
                    }
                }
            }
            ScanExecutionState.Idle -> Unit
        }

        // Results Section
        item {
            SectionHeader(
                title = "Check Results (${filteredChecks.size})",
                subtitle = "Honest 6-state classification — unsupported checks never show PASS"
            )
            Spacer(Modifier.height(6.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilterChip(
                    selected = filterClassification == null,
                    onClick = { filterClassification = null },
                    label = { Text("All (${checks.size})") }
                )
                CheckClassification.entries.forEach { cls ->
                    val count = checks.count { it.classification == cls }
                    if (count > 0) {
                        FilterChip(
                            selected = filterClassification == cls,
                            onClick = { filterClassification = if (filterClassification == cls) null else cls },
                            label = { Text("${cls.label} ($count)", style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
            }
        }

        if (filteredChecks.isEmpty()) {
            item {
                AuditorCard {
                    Text(
                        text = "No automated check results recorded for this project yet. Run a Passive/Standard scan or upload an APK above.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            items(filteredChecks, key = { it.id }) { chk ->
                CheckResultCard(
                    check = chk,
                    onPromote = { onPromoteCheckToFinding(chk) }
                )
            }
        }
    }
}

@Composable
private fun CheckResultCard(
    check: ScanCheckResultEntity,
    onPromote: () -> Unit
) {
    var expanded by remember { mutableStateOf(false) }

    AuditorCard(onClick = { expanded = !expanded }) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "${check.module} • ${check.checkCode}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.weight(1f)
            )
            ClassificationBadge(check.classification)
        }
        Spacer(Modifier.height(4.dp))
        Text(check.title, style = MaterialTheme.typography.titleSmall)
        Spacer(Modifier.height(4.dp))
        Text(check.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

        if (expanded) {
            if (check.evidenceExcerpt.isNotBlank()) {
                Spacer(Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                Spacer(Modifier.height(6.dp))
                Text("Redacted Evidence Excerpt:", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                Text(check.evidenceExcerpt, style = MaterialTheme.typography.labelSmall)
            }
            if (check.limitationNote.isNotBlank()) {
                Spacer(Modifier.height(6.dp))
                Text("Technical Limitation & Manual Guidance:", style = MaterialTheme.typography.labelSmall, color = StatusWarning)
                Text(check.limitationNote, style = MaterialTheme.typography.bodySmall)
            }
            if (check.requiresEnvironment.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                Text("Required Environment: ${check.requiresEnvironment}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (check.classification != CheckClassification.PASS) {
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onPromote,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.AddAlert, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Promote to Vulnerability Finding")
                }
            }
        }
    }
}

private fun queryDisplayName(context: android.content.Context, uri: Uri): String? {
    return runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    }.getOrNull()
}
