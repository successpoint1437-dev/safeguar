package com.example.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AntiCrashGuardTest {

    private lateinit var context: Context

    @Before
    fun setup() {
        context = ApplicationProvider.getApplicationContext()
        AntiCrashGuard.clearCrashReport(context)
    }

    @Test
    fun `firebase availability degrades gracefully without throwing when uninitialized`() {
        // Must never throw IllegalStateException regardless of google-services.json presence.
        val auth = FirebaseAvailability.safeAuth(context)
        val db = FirebaseAvailability.safeFirestore(context, "(default)")
        val clientId = FirebaseAvailability.getDefaultWebClientId(context)
        // Simply confirm call completes cleanly (nullable values are valid in offline/CI builds).
        assertTrue(auth == null || auth.app.name.isNotBlank())
        assertTrue(db == null || db.app.name.isNotBlank())
        assertTrue(clientId == null || clientId.isNotBlank())
    }

    @Test
    fun `anti crash guard persists formats and clears diagnostic reports`() {
        assertNull(AntiCrashGuard.getLastCrashReport(context))

        val error = IllegalStateException("Test startup fault")
        AntiCrashGuard.saveCrashReport(
            context = context,
            source = "unit_test",
            threadName = "main",
            throwable = error
        )

        val saved = AntiCrashGuard.getLastCrashReport(context)
        assertNotNull(saved)
        assertEquals("unit_test", saved?.source)
        assertEquals("main", saved?.threadName)
        assertEquals("java.lang.IllegalStateException", saved?.exceptionClass)
        assertEquals("Test startup fault", saved?.message)
        assertTrue(saved?.formattedSummary()?.contains("ShieldGuard Anti-Crash Diagnostic Report") == true)
        assertTrue(AntiCrashGuard.getRecordedCrashCount(context) >= 1)

        AntiCrashGuard.clearCrashReport(context)
        assertNull(AntiCrashGuard.getLastCrashReport(context))
    }

    @Test
    fun `recovery restart cooldown blocks infinite crash loops`() {
        val now = 100_000L
        assertTrue(AntiCrashGuard.shouldAllowRecoveryRestart(lastRestartTs = 0L, nowTs = now))
        assertFalse(AntiCrashGuard.shouldAllowRecoveryRestart(lastRestartTs = now - 3_000L, nowTs = now))
        assertTrue(AntiCrashGuard.shouldAllowRecoveryRestart(lastRestartTs = now - 20_000L, nowTs = now))
    }
}
