package com.example.ui.screens

import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.TableChart
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import com.example.data.local.FindingEntity
import com.example.data.local.ProjectEntity
import com.example.data.local.ReportHistoryEntity
import com.example.domain.model.ReportFormat
import com.example.domain.model.SecurityScoreBreakdown
import com.example.domain.model.Severity
import com.example.ui.components.AuditorCard
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.SectionHeader
import com.example.ui.components.riskLevelColor
import com.example.ui.theme.SeverityCritical
import com.example.ui.theme.SeverityHigh
import com.example.ui.theme.SeverityInfo
import com.example.ui.theme.SeverityLow
import com.example.ui.theme.SeverityMedium
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ReportsScreen(
    activeProject: ProjectEntity?,
    findings: List<FindingEntity>,
    score: SecurityScoreBreakdown,
    reports: List<ReportHistoryEntity>,
    onGenerateReport: (ReportFormat) -> Unit,
    onShowMessage: (String) -> Unit,
    onGoToProjects: () -> Unit
) {
    val context = LocalContext.current
    val dateFmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }
    var pendingSaveReport by remember { mutableStateOf<ReportHistoryEntity?>(null) }

    val saveLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { destUri ->
        val report = pendingSaveReport
        pendingSaveReport = null
        if (destUri != null && report != null) {
            runCatching {
                val src = File(report.filePath)
                context.contentResolver.openOutputStream(destUri)?.use { out ->
                    src.inputStream().use { inp -> inp.copyTo(out) }
                }
            }.onSuccess {
                onShowMessage("Saved ${report.fileName} to selected location.")
            }.onFailure {
                onShowMessage("Save failed: ${it.message}")
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Column {
                Text(
                    text = "ASSESSMENT DELIVERABLES",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Reports & Analytics",
                    style = MaterialTheme.typography.headlineMedium
                )
            }
        }

        if (activeProject == null) {
            item {
                EmptyStateCard(
                    icon = Icons.Filled.Assessment,
                    title = "No Active Project",
                    description = "Select or create a project to generate 13-section PDF and CSV security assessment reports.",
                    action = { Button(onClick = onGoToProjects) { Text("Go to Projects") } }
                )
            }
        } else {
            item {
                val riskColor = riskLevelColor(score.riskLevel)
                AuditorCard(borderColor = riskColor.copy(alpha = 0.45f)) {
                    Text(
                        text = "Report Preview: ${activeProject.name}",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Posture Score: ${score.score?.let { "$it / 100" } ?: "Not Yet Scored"} (${score.riskLevel.label}) • Coverage: ${score.coveragePercent}%",
                        style = MaterialTheme.typography.labelLarge,
                        color = riskColor
                    )
                    Spacer(Modifier.height(8.dp))
                    SeverityChartBars(findings = findings)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Verified findings: ${findings.count { it.isVerified }} • Unverified observations: ${findings.count { !it.isVerified }}",
                        style = MaterialTheme.typography.labelMedium
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "PDF includes all 13 sections: Cover, Client Info, Executive Summary, Scope, Methodology, Limitations, Transparent Score, Severity Chart, Verified vs Unverified Findings, Redacted Evidence, Remediation, Retesting, and Non-Certification Disclaimer.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { onGenerateReport(ReportFormat.PDF) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("generate_pdf_btn")
                    ) {
                        Icon(Icons.Filled.PictureAsPdf, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("PDF", maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = { onGenerateReport(ReportFormat.HTML) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("generate_html_btn")
                    ) {
                        Icon(Icons.Filled.Assessment, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("HTML", maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = { onGenerateReport(ReportFormat.CSV) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("generate_csv_btn")
                    ) {
                        Icon(Icons.Filled.TableChart, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("CSV", maxLines = 1)
                    }
                }
            }
        }

        item {
            SectionHeader(
                title = "Report History (${reports.size})",
                subtitle = "Download to device storage or share securely"
            )
        }

        if (reports.isEmpty()) {
            item {
                AuditorCard {
                    Text(
                        text = "No reports generated yet. Generate a PDF or CSV deliverable above.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            items(reports, key = { it.id }) { rep ->
                AuditorCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${rep.format.label} • ${rep.projectName}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Text(rep.fileName, style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = "Score: ${rep.securityScore?.toString() ?: "N/A"} | Verified: ${rep.verifiedCount} | Unverified: ${rep.unverifiedCount} | ${dateFmt.format(Date(rep.generatedAt))}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                val file = File(rep.filePath)
                                if (!file.exists()) {
                                    onShowMessage("Report file no longer exists on disk.")
                                    return@OutlinedButton
                                }
                                pendingSaveReport = rep
                                saveLauncher.launch(rep.fileName)
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Save")
                        }
                        OutlinedButton(
                            onClick = {
                                val file = File(rep.filePath)
                                if (!file.exists()) {
                                    onShowMessage("Report file not found.")
                                    return@OutlinedButton
                                }
                                runCatching {
                                    val uri = FileProvider.getUriForFile(
                                        context,
                                        "${context.packageName}.fileprovider",
                                        file
                                    )
                                    val mime = when (rep.format) {
                                        ReportFormat.PDF -> "application/pdf"
                                        ReportFormat.CSV -> "text/csv"
                                        ReportFormat.HTML -> "text/html"
                                    }
                                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                        type = mime
                                        putExtra(Intent.EXTRA_STREAM, uri)
                                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    }
                                    context.startActivity(Intent.createChooser(shareIntent, "Share ${rep.fileName}"))
                                }.onFailure {
                                    onShowMessage("Share unavailable: ${it.message}")
                                }
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Filled.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Share")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SeverityChartBars(findings: List<FindingEntity>) {
    val rows = listOf(
        Triple("Critical", findings.count { it.severity == Severity.CRITICAL }, SeverityCritical),
        Triple("High", findings.count { it.severity == Severity.HIGH }, SeverityHigh),
        Triple("Medium", findings.count { it.severity == Severity.MEDIUM }, SeverityMedium),
        Triple("Low", findings.count { it.severity == Severity.LOW }, SeverityLow),
        Triple("Info", findings.count { it.severity == Severity.INFORMATIONAL }, SeverityInfo)
    )
    val maxCount = (rows.maxOfOrNull { it.second } ?: 1).coerceAtLeast(1)

    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
        rows.forEach { (label, count, color) ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.width(56.dp)
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(10.dp)
                        .clip(RoundedCornerShape(5.dp))
                        .background(MaterialTheme.colorScheme.outline)
                ) {
                    if (count > 0) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth(fraction = (count.toFloat() / maxCount.toFloat()).coerceIn(0.08f, 1f))
                                .height(10.dp)
                                .clip(RoundedCornerShape(5.dp))
                                .background(color)
                        )
                    }
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = count.toString(),
                    style = MaterialTheme.typography.labelSmall,
                    color = color,
                    modifier = Modifier.width(24.dp)
                )
            }
        }
    }
}
