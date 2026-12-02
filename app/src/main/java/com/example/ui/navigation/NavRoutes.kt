package com.example.ui.navigation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.ui.graphics.vector.ImageVector

object NavRoutes {
    const val ROUTE_DASHBOARD = "dashboard"
    const val ROUTE_PROJECTS = "projects"
    const val ROUTE_SCAN = "scan"
    const val ROUTE_FINDINGS = "findings"
    const val ROUTE_REPORTS = "reports"
    const val ROUTE_SETTINGS = "settings"
}

data class BottomTab(
    val route: String,
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

val mainBottomTabs = listOf(
    BottomTab(
        route = NavRoutes.ROUTE_DASHBOARD,
        label = "Dash",
        selectedIcon = Icons.Filled.Dashboard,
        unselectedIcon = Icons.Outlined.Dashboard,
        testTag = "nav_dashboard"
    ),
    BottomTab(
        route = NavRoutes.ROUTE_PROJECTS,
        label = "Projects",
        selectedIcon = Icons.Filled.Folder,
        unselectedIcon = Icons.Outlined.Folder,
        testTag = "nav_projects"
    ),
    BottomTab(
        route = NavRoutes.ROUTE_SCAN,
        label = "Scan",
        selectedIcon = Icons.Filled.Radar,
        unselectedIcon = Icons.Outlined.Radar,
        testTag = "nav_scan"
    ),
    BottomTab(
        route = NavRoutes.ROUTE_FINDINGS,
        label = "Findings",
        selectedIcon = Icons.Filled.BugReport,
        unselectedIcon = Icons.Outlined.BugReport,
        testTag = "nav_findings"
    ),
    BottomTab(
        route = NavRoutes.ROUTE_REPORTS,
        label = "Reports",
        selectedIcon = Icons.Filled.Assessment,
        unselectedIcon = Icons.Outlined.Assessment,
        testTag = "nav_reports"
    ),
    BottomTab(
        route = NavRoutes.ROUTE_SETTINGS,
        label = "Settings",
        selectedIcon = Icons.Filled.Settings,
        unselectedIcon = Icons.Outlined.Settings,
        testTag = "nav_settings"
    )
)
