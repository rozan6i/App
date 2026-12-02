package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.ui.navigation.NavRoutes
import com.example.ui.navigation.mainBottomTabs
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.FindingsScreen
import com.example.ui.screens.ProjectsScreen
import com.example.ui.screens.ReportsScreen
import com.example.ui.screens.ScanScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.theme.SecAuditorTheme
import com.example.ui.viewmodel.AuditorViewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            SecAuditorApp()
        }
    }
}

@Composable
fun SecAuditorApp(viewModel: AuditorViewModel = viewModel()) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val projects by viewModel.projects.collectAsStateWithLifecycle()
    val activeProject by viewModel.activeProject.collectAsStateWithLifecycle()
    val stages by viewModel.activeStages.collectAsStateWithLifecycle()
    val checklist by viewModel.activeChecklist.collectAsStateWithLifecycle()
    val scanChecks by viewModel.activeScanChecks.collectAsStateWithLifecycle()
    val findings by viewModel.activeFindings.collectAsStateWithLifecycle()
    val evidence by viewModel.activeEvidence.collectAsStateWithLifecycle()
    val reports by viewModel.allReports.collectAsStateWithLifecycle()
    val auditLogs by viewModel.auditLogs.collectAsStateWithLifecycle()
    val score by viewModel.scoreBreakdown.collectAsStateWithLifecycle()
    val scanState by viewModel.scanState.collectAsStateWithLifecycle()
    val lastApkMetadata by viewModel.lastApkMetadata.collectAsStateWithLifecycle()
    val lastParsedOpenApi by viewModel.lastParsedOpenApi.collectAsStateWithLifecycle()
    val statusMessage by viewModel.statusMessage.collectAsStateWithLifecycle()

    val navController = rememberNavController()
    val snackbarHostState = remember { SnackbarHostState() }
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    LaunchedEffect(statusMessage) {
        statusMessage?.let { msg ->
            snackbarHostState.showSnackbar(msg)
            viewModel.consumeStatusMessage()
        }
    }

    fun navigateTab(route: String) {
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    SecAuditorTheme(amoledDark = settings.amoledDarkTheme) {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            bottomBar = {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surface,
                    tonalElevation = 0.dp
                ) {
                    mainBottomTabs.forEach { tab ->
                        val selected = currentRoute == tab.route
                        NavigationBarItem(
                            selected = selected,
                            onClick = { navigateTab(tab.route) },
                            modifier = Modifier.testTag(tab.testTag),
                            icon = {
                                Icon(
                                    imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                    contentDescription = tab.label
                                )
                            },
                            label = {
                                Text(
                                    text = tab.label,
                                    fontSize = 10.sp,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Clip
                                )
                            },
                            alwaysShowLabel = true,
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = MaterialTheme.colorScheme.primary,
                                selectedTextColor = MaterialTheme.colorScheme.primary,
                                indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        )
                    }
                }
            }
        ) { innerPadding ->
            NavHost(
                navController = navController,
                startDestination = NavRoutes.ROUTE_DASHBOARD,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                composable(NavRoutes.ROUTE_DASHBOARD) {
                    DashboardScreen(
                        projects = projects,
                        activeProject = activeProject,
                        stages = stages,
                        score = score,
                        auditLogs = auditLogs,
                        onSelectProject = viewModel::selectActiveProject,
                        onNavigateToProjects = { navigateTab(NavRoutes.ROUTE_PROJECTS) },
                        onNavigateToScan = { navigateTab(NavRoutes.ROUTE_SCAN) },
                        onNavigateToFindings = { navigateTab(NavRoutes.ROUTE_FINDINGS) },
                        onNavigateToReports = { navigateTab(NavRoutes.ROUTE_REPORTS) }
                    )
                }

                composable(NavRoutes.ROUTE_PROJECTS) {
                    ProjectsScreen(
                        projects = projects,
                        activeProject = activeProject,
                        stages = stages,
                        checklist = checklist,
                        onSelectProject = viewModel::selectActiveProject,
                        onSaveProject = viewModel::saveProject,
                        onDeleteProject = viewModel::deleteProject,
                        onUpdateStage = viewModel::updateStage,
                        onUpdateChecklistItem = viewModel::updateChecklistItem
                    )
                }

                composable(NavRoutes.ROUTE_SCAN) {
                    ScanScreen(
                        activeProject = activeProject,
                        scanState = scanState,
                        checks = scanChecks,
                        checklist = checklist,
                        lastApkMetadata = lastApkMetadata,
                        lastParsedOpenApi = lastParsedOpenApi,
                        onRunWebScan = viewModel::runWebScan,
                        onPreviewOpenApi = viewModel::previewOpenApiSpec,
                        onRunApiScan = viewModel::runApiScan,
                        onRunApkScan = viewModel::runApkScan,
                        onPromoteCheckToFinding = viewModel::promoteCheckToFinding,
                        onGoToProjects = { navigateTab(NavRoutes.ROUTE_PROJECTS) }
                    )
                }

                composable(NavRoutes.ROUTE_FINDINGS) {
                    FindingsScreen(
                        activeProject = activeProject,
                        findings = findings,
                        evidenceList = evidence,
                        onSaveFinding = viewModel::saveFinding,
                        onDeleteFinding = viewModel::deleteFinding,
                        onAttachEvidence = viewModel::attachEvidence,
                        onDeleteEvidence = viewModel::deleteEvidence,
                        onGoToProjects = { navigateTab(NavRoutes.ROUTE_PROJECTS) }
                    )
                }

                composable(NavRoutes.ROUTE_REPORTS) {
                    ReportsScreen(
                        activeProject = activeProject,
                        findings = findings,
                        score = score,
                        reports = reports,
                        onGenerateReport = viewModel::generateReport,
                        onShowMessage = viewModel::showMessage,
                        onGoToProjects = { navigateTab(NavRoutes.ROUTE_PROJECTS) }
                    )
                }

                composable(NavRoutes.ROUTE_SETTINGS) {
                    SettingsScreen(
                        settings = settings,
                        onSetAmoledDark = viewModel::setAmoledDark,
                        onSetAutoRedact = viewModel::setAutoRedact,
                        onSetOsvLookup = viewModel::setOsvLookup,
                        onSetRateLimitDelay = viewModel::setRateLimitDelay,
                        onSetMaxRequests = viewModel::setMaxRequests,
                        onSetTimeoutSeconds = viewModel::setTimeoutSeconds,
                        onSetTesterName = viewModel::setTesterName,
                        onExportBackup = viewModel::exportBackupToUri,
                        onImportBackup = viewModel::importBackupFromUri
                    )
                }
            }
        }
    }
}
