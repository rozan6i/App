package com.example.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Api
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.AuditLogEntity
import com.example.data.local.ProjectEntity
import com.example.data.local.WorkflowStageEntity
import com.example.domain.model.SecurityScoreBreakdown
import com.example.domain.model.WorkflowStatus
import com.example.ui.components.AuditorCard
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.riskLevelColor
import com.example.ui.theme.SeverityCritical
import com.example.ui.theme.SeverityHigh
import com.example.ui.theme.SeverityLow
import com.example.ui.theme.SeverityMedium
import com.example.ui.theme.StatusManual
import com.example.ui.theme.StatusNotTested
import com.example.ui.theme.StatusPass
import com.example.ui.theme.StatusWarning
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DashboardScreen(
    projects: List<ProjectEntity>,
    activeProject: ProjectEntity?,
    stages: List<WorkflowStageEntity>,
    score: SecurityScoreBreakdown,
    auditLogs: List<AuditLogEntity>,
    onSelectProject: (String) -> Unit,
    onNavigateToProjects: () -> Unit,
    onNavigateToScan: () -> Unit,
    onNavigateToFindings: () -> Unit,
    onNavigateToReports: () -> Unit
) {
    var projectMenuOpen by remember { mutableStateOf(false) }
    var showScoreFormula by remember { mutableStateOf(false) }
    val timeFmt = remember { SimpleDateFormat("HH:mm", Locale.US) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Minimal Top Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "SECOPS",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "SecAuditor Console",
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                }
                OutlinedButton(
                    onClick = onNavigateToProjects,
                    modifier = Modifier.testTag("dash_new_project_btn")
                ) {
                    Icon(Icons.Filled.Add, contentDescription = "Projects", modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Projects")
                }
            }
        }

        if (activeProject == null) {
            item {
                EmptyStateCard(
                    icon = Icons.Filled.Security,
                    title = "No Active Project",
                    description = "Create a project with target scope and authorization to begin.",
                    action = {
                        Button(
                            onClick = onNavigateToProjects,
                            modifier = Modifier.testTag("empty_create_project_btn")
                        ) {
                            Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("New Project")
                        }
                    }
                )
            }
        } else {
            // Compact Active Project + Scope Auth Pill
            item {
                AuditorCard {
                    Box {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(MaterialTheme.shapes.small)
                                .clickable { projectMenuOpen = true }
                                .testTag("dash_project_selector"),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = activeProject.name,
                                    style = MaterialTheme.typography.titleMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${activeProject.assessmentType.label} • ${activeProject.targetDomain.ifBlank { activeProject.apiBaseUrl.ifBlank { activeProject.apkFileName.ifBlank { "No target" } } }}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                AuthStatusChip(authorized = activeProject.authorizationConfirmed)
                                Spacer(Modifier.width(4.dp))
                                Icon(
                                    imageVector = Icons.Filled.ExpandMore,
                                    contentDescription = "Switch Project",
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                        DropdownMenu(
                            expanded = projectMenuOpen,
                            onDismissRequest = { projectMenuOpen = false }
                        ) {
                            projects.forEach { proj ->
                                DropdownMenuItem(
                                    text = { Text(proj.name) },
                                    onClick = {
                                        onSelectProject(proj.id)
                                        projectMenuOpen = false
                                    }
                                )
                            }
                        }
                    }
                }
            }

            // Hero Posture Score Ring + Compact Counters
            item {
                val riskColor = riskLevelColor(score.riskLevel)
                val trackColor = MaterialTheme.colorScheme.outline
                AuditorCard(
                    borderColor = riskColor.copy(alpha = 0.4f),
                    onClick = { showScoreFormula = !showScoreFormula }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        // Circular Canvas Gauge
                        Box(
                            modifier = Modifier.size(92.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            val scoreRatio = ((score.score ?: 0) / 100f).coerceIn(0f, 1f)
                            Canvas(modifier = Modifier.fillMaxSize()) {
                                drawArc(
                                    color = trackColor,
                                    startAngle = -90f,
                                    sweepAngle = 360f,
                                    useCenter = false,
                                    style = Stroke(width = 9.dp.toPx(), cap = StrokeCap.Round)
                                )
                                if (score.score != null) {
                                    drawArc(
                                        color = riskColor,
                                        startAngle = -90f,
                                        sweepAngle = 360f * scoreRatio,
                                        useCenter = false,
                                        style = Stroke(width = 9.dp.toPx(), cap = StrokeCap.Round)
                                    )
                                }
                            }
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = score.score?.toString() ?: "--",
                                    style = MaterialTheme.typography.headlineMedium.copy(fontWeight = FontWeight.Bold),
                                    color = if (score.score != null) riskColor else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = "${score.coveragePercent}% cov",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        Spacer(Modifier.width(14.dp))

                        // Right-side Compact Stats
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = score.riskLevel.label,
                                    style = MaterialTheme.typography.titleSmall,
                                    color = riskColor
                                )
                                Text(
                                    text = if (showScoreFormula) "Hide" else "Info",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(5.dp)
                            ) {
                                CompactStatChip("C", score.verifiedCritical, SeverityCritical, Modifier.weight(1f))
                                CompactStatChip("H", score.verifiedHigh, SeverityHigh, Modifier.weight(1f))
                                CompactStatChip("M", score.verifiedMedium, SeverityMedium, Modifier.weight(1f))
                                CompactStatChip("L", score.verifiedLow, SeverityLow, Modifier.weight(1f))
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(5.dp)
                            ) {
                                CompactStatChip("Pass", score.passedChecks, StatusPass, Modifier.weight(1f))
                                CompactStatChip("Warn", score.warningChecks, StatusWarning, Modifier.weight(1f))
                                CompactStatChip("Man", score.manualChecks, StatusManual, Modifier.weight(1f))
                                CompactStatChip("N/T", score.untestedOrErrorChecks, StatusNotTested, Modifier.weight(1f))
                            }
                        }
                    }

                    if (showScoreFormula) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = score.explanation,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            // Compact 11-Stage Pipeline Strip
            item {
                val completedStages = stages.count {
                    it.status == WorkflowStatus.VERIFIED || it.status == WorkflowStatus.FIXED
                }
                val totalStages = stages.size.coerceAtLeast(11)
                val nextStage = stages.firstOrNull {
                    it.status != WorkflowStatus.VERIFIED && it.status != WorkflowStatus.FIXED
                }
                AuditorCard(onClick = onNavigateToProjects) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Workflow", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "$completedStages / $totalStages",
                            style = MaterialTheme.typography.labelMedium,
                            color = StatusPass
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { completedStages.toFloat() / totalStages.toFloat() },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp)),
                        color = StatusPass,
                        trackColor = MaterialTheme.colorScheme.outline
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = nextStage?.let { "Stage ${it.stageNumber}: ${it.stageTitle}" } ?: "Completed",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            // 2x2 Quick Action Grid
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    QuickActionTile(
                        icon = Icons.Filled.Language,
                        label = "Web / TLS",
                        onClick = onNavigateToScan,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dash_scan_web_btn")
                    )
                    QuickActionTile(
                        icon = Icons.Filled.Api,
                        label = "API / APK",
                        onClick = onNavigateToScan,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dash_scan_api_btn")
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    QuickActionTile(
                        icon = Icons.Filled.Android,
                        label = "Findings",
                        onClick = onNavigateToFindings,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dash_findings_btn")
                    )
                    QuickActionTile(
                        icon = Icons.Filled.Assessment,
                        label = "Reports",
                        onClick = onNavigateToReports,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dash_reports_btn")
                    )
                }
            }
        }

        // Minimal Recent Activity
        item {
            Text(
                text = "RECENT LOG",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (auditLogs.isEmpty()) {
            item {
                AuditorCard {
                    Text(
                        text = "No activity yet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            items(auditLogs.take(5), key = { it.id }) { log ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.small)
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .border(1.dp, MaterialTheme.colorScheme.outline, MaterialTheme.shapes.small)
                        .padding(horizontal = 12.dp, vertical = 9.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${log.action}: ${log.detail}",
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = timeFmt.format(Date(log.timestamp)),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun AuthStatusChip(authorized: Boolean) {
    val color = if (authorized) StatusPass else SeverityHigh
    Surface(
        shape = CircleShape,
        color = color.copy(alpha = 0.14f)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (authorized) Icons.Filled.VerifiedUser else Icons.Filled.Lock,
                contentDescription = if (authorized) "Authorized" else "Locked",
                tint = color,
                modifier = Modifier.size(12.dp)
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = if (authorized) "Auth" else "Lock",
                style = MaterialTheme.typography.labelSmall,
                color = color
            )
        }
    }
}

@Composable
private fun CompactStatChip(
    label: String,
    value: Int,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(accent.copy(alpha = 0.11f))
            .padding(vertical = 4.dp, horizontal = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = value.toString(),
            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
            color = accent
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1
        )
    }
}

@Composable
private fun QuickActionTile(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    FilledTonalButton(
        onClick = onClick,
        modifier = modifier.height(48.dp)
    ) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(label, maxLines = 1)
    }
}
