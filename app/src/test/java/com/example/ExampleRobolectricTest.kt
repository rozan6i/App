package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun `read app name from context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("SecAuditor", appName)
    }

    @Test
    fun `critical user journey navigation and project creation`() {
        composeRule.waitForIdle()
        composeRule.onNodeWithText("SecAuditor Console").assertIsDisplayed()

        // Navigate to Projects and create an authorized assessment project
        composeRule.onNodeWithTag("nav_projects").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("create_project_button").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("project_name_input").performTextInput("Acme Portal Audit")
        composeRule.onNodeWithTag("project_domain_input").performTextInput("portal.acme.test")
        composeRule.onNodeWithTag("project_auth_checkbox").performClick()
        composeRule.onNodeWithTag("save_project_button").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Acme Portal Audit").assertIsDisplayed()

        // Verify all 6 bottom navigation tabs switch cleanly
        composeRule.onNodeWithTag("nav_scan").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Target Assessment").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_findings").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Findings & Evidence").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_reports").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Reports & Analytics").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_settings").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Settings & Backup").assertIsDisplayed()
    }
}
