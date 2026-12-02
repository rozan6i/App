package com.example.data.local

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore by preferencesDataStore(name = "secauditor_settings")

data class AuditorSettings(
    val amoledDarkTheme: Boolean = true,
    val autoRedactEvidence: Boolean = true,
    val enableOsvCveLookup: Boolean = true,
    val rateLimitDelayMs: Long = 350L,
    val maxRequestsPerRun: Int = 12,
    val requestTimeoutSeconds: Long = 12L,
    val testerName: String = "Authorized Tester",
    val activeProjectId: String = ""
)

class SettingsStore(private val context: Context) {

    private object Keys {
        val AMOLED_DARK = booleanPreferencesKey("amoled_dark")
        val AUTO_REDACT = booleanPreferencesKey("auto_redact")
        val OSV_LOOKUP = booleanPreferencesKey("osv_lookup")
        val RATE_LIMIT_MS = longPreferencesKey("rate_limit_ms")
        val MAX_REQUESTS = intPreferencesKey("max_requests")
        val TIMEOUT_SEC = longPreferencesKey("timeout_sec")
        val TESTER_NAME = stringPreferencesKey("tester_name")
        val ACTIVE_PROJECT_ID = stringPreferencesKey("active_project_id")
    }

    val settingsFlow: Flow<AuditorSettings> = context.dataStore.data.map { prefs ->
        AuditorSettings(
            amoledDarkTheme = prefs[Keys.AMOLED_DARK] ?: true,
            autoRedactEvidence = prefs[Keys.AUTO_REDACT] ?: true,
            enableOsvCveLookup = prefs[Keys.OSV_LOOKUP] ?: true,
            rateLimitDelayMs = prefs[Keys.RATE_LIMIT_MS] ?: 350L,
            maxRequestsPerRun = prefs[Keys.MAX_REQUESTS] ?: 12,
            requestTimeoutSeconds = prefs[Keys.TIMEOUT_SEC] ?: 12L,
            testerName = prefs[Keys.TESTER_NAME] ?: "Authorized Tester",
            activeProjectId = prefs[Keys.ACTIVE_PROJECT_ID] ?: ""
        )
    }

    suspend fun setAmoledDark(enabled: Boolean) {
        context.dataStore.edit { it[Keys.AMOLED_DARK] = enabled }
    }

    suspend fun setAutoRedact(enabled: Boolean) {
        context.dataStore.edit { it[Keys.AUTO_REDACT] = enabled }
    }

    suspend fun setOsvLookup(enabled: Boolean) {
        context.dataStore.edit { it[Keys.OSV_LOOKUP] = enabled }
    }

    suspend fun setRateLimitDelay(ms: Long) {
        context.dataStore.edit { it[Keys.RATE_LIMIT_MS] = ms.coerceIn(100L, 5000L) }
    }

    suspend fun setMaxRequests(max: Int) {
        context.dataStore.edit { it[Keys.MAX_REQUESTS] = max.coerceIn(3, 50) }
    }

    suspend fun setTimeoutSeconds(sec: Long) {
        context.dataStore.edit { it[Keys.TIMEOUT_SEC] = sec.coerceIn(5L, 30L) }
    }

    suspend fun setTesterName(name: String) {
        context.dataStore.edit { it[Keys.TESTER_NAME] = name.trim().ifBlank { "Authorized Tester" } }
    }

    suspend fun setActiveProjectId(projectId: String) {
        context.dataStore.edit { it[Keys.ACTIVE_PROJECT_ID] = projectId }
    }
}
