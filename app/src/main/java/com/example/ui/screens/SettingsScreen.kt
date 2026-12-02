package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.CloudQueue
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.local.AuditorSettings
import com.example.security.SensitiveDataRedactor
import com.example.ui.components.AuditorCard
import com.example.ui.components.SectionHeader
import com.example.ui.theme.StatusPass
import kotlin.math.roundToInt

@Composable
fun SettingsScreen(
    settings: AuditorSettings,
    onSetAmoledDark: (Boolean) -> Unit,
    onSetAutoRedact: (Boolean) -> Unit,
    onSetOsvLookup: (Boolean) -> Unit,
    onSetRateLimitDelay: (Long) -> Unit,
    onSetMaxRequests: (Int) -> Unit,
    onSetTimeoutSeconds: (Long) -> Unit,
    onSetTesterName: (String) -> Unit,
    onExportBackup: (Uri) -> Unit,
    onImportBackup: (Uri) -> Unit
) {
    var testerDraft by remember(settings.testerName) { mutableStateOf(settings.testerName) }
    var redactorSample by remember {
        mutableStateOf("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig123456\nCookie: session_id=supersecretcookie999")
    }
    var redactorPreview by remember { mutableStateOf<String?>(null) }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) onExportBackup(uri)
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onImportBackup(uri)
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
                    text = "CONFIGURATION & HARDENING",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Settings & Backup",
                    style = MaterialTheme.typography.headlineMedium
                )
            }
        }

        // Tester Profile & Theme
        item {
            AuditorCard {
                SectionHeader(title = "Tester & Interface")
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = testerDraft,
                        onValueChange = { testerDraft = it },
                        label = { Text("Lead Assessor Name") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(onClick = { onSetTesterName(testerDraft) }) {
                        Text("Save")
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("AMOLED Black & Charcoal Theme", style = MaterialTheme.typography.titleSmall)
                        Text("High-contrast battery-saving security operations theme", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(
                        checked = settings.amoledDarkTheme,
                        onCheckedChange = onSetAmoledDark,
                        modifier = Modifier.testTag("theme_switch")
                    )
                }
            }
        }

        // Scanner Safety Controls
        item {
            AuditorCard {
                SectionHeader(
                    title = "Scan Rate Limits & Controls",
                    subtitle = "Protects authorized targets from accidental overload"
                )
                Spacer(Modifier.height(8.dp))
                Text("Rate Limit Delay: ${settings.rateLimitDelayMs} ms between requests", style = MaterialTheme.typography.labelMedium)
                Slider(
                    value = settings.rateLimitDelayMs.toFloat(),
                    onValueChange = { onSetRateLimitDelay((it / 50f).roundToInt() * 50L) },
                    valueRange = 100f..2000f
                )
                Text("Request Budget Cap: ${settings.maxRequestsPerRun} max requests/run", style = MaterialTheme.typography.labelMedium)
                Slider(
                    value = settings.maxRequestsPerRun.toFloat(),
                    onValueChange = { onSetMaxRequests(it.roundToInt()) },
                    valueRange = 3f..30f
                )
                Text("HTTP Timeout: ${settings.requestTimeoutSeconds}s", style = MaterialTheme.typography.labelMedium)
                Slider(
                    value = settings.requestTimeoutSeconds.toFloat(),
                    onValueChange = { onSetTimeoutSeconds(it.roundToInt().toLong()) },
                    valueRange = 5f..30f
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("OSV.dev CVE Advisory Lookup", style = MaterialTheme.typography.titleSmall)
                        Text("Queries public api.osv.dev only for detected JS library names/versions", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = settings.enableOsvCveLookup, onCheckedChange = onSetOsvLookup)
                }
            }
        }

        // Evidence Redaction
        item {
            AuditorCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Auto-Redact Secrets & PII", style = MaterialTheme.typography.titleSmall)
                        Text("Sanitizes passwords, Bearer tokens, cookies, API keys, JWTs, and emails before storing or exporting", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = settings.autoRedactEvidence, onCheckedChange = onSetAutoRedact)
                }
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = redactorSample,
                    onValueChange = { redactorSample = it },
                    label = { Text("Test Redaction Filter") },
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(6.dp))
                OutlinedButton(
                    onClick = {
                        val res = SensitiveDataRedactor.redact(redactorSample)
                        redactorPreview = "[${res.redactionCount} redacted]\n${res.sanitizedText}"
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Preview Redacted Output")
                }
                redactorPreview?.let { preview ->
                    Spacer(Modifier.height(6.dp))
                    Text(preview, style = MaterialTheme.typography.labelSmall, color = StatusPass)
                }
            }
        }

        // Backup & Restore
        item {
            AuditorCard {
                SectionHeader(
                    title = "Local Workspace Backup & Restore",
                    subtitle = "Exports sanitized projects, findings, checklists, and evidence to JSON"
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = {
                            exportBackupLauncher.launch("SecAuditor_Backup_${System.currentTimeMillis()}.json")
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("export_backup_btn")
                    ) {
                        Icon(Icons.Filled.Backup, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Export JSON")
                    }
                    OutlinedButton(
                        onClick = {
                            importBackupLauncher.launch(arrayOf("application/json", "*/*"))
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("import_backup_btn")
                    ) {
                        Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Restore JSON")
                    }
                }
            }
        }

        // Remote Backend Hardening Reference Architecture
        item {
            AuditorCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.CloudQueue, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(8.dp))
                    Text("Remote Scanning Backend Architecture", style = MaterialTheme.typography.titleSmall)
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Tasks beyond Android sandbox capabilities (full JADX bytecode AST decompilation, Frida dynamic APK hooking, deep TLS cipher enumeration, or authorized network port audits) require a hardened remote backend:\n" +
                        "• AuthN/Z: Short-lived OIDC/JWT + signed Scope Attestation token per engagement.\n" +
                        "• Isolation: Ephemeral per-job containers/sandboxes with egress allowlisting.\n" +
                        "• Guardrails: Server-side rate limiting, SSRF metadata blocking, and immutable audit logs.\n" +
                        "• Zero privileged keys stored in the mobile client.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
