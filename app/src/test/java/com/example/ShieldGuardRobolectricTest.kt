package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import com.example.domain.model.CallerCheckInput
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.engine.ProtectionEngine
import com.example.ml.OnDeviceMlEngine
import com.example.ui.ShieldGuardUiState
import com.example.ui.screens.HomeDashboardScreen
import com.example.ui.theme.ShieldGuardTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ShieldGuardRobolectricTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun `all four bundled ML models load and classify unseen scam vs legitimate examples`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val mlEngine = OnDeviceMlEngine.fromAssets(context)
        val engine = ProtectionEngine(mlEngine)

        assertEquals(5, mlEngine.evaluationSnapshots.size)

        val scamSms = engine.assessSms(
            sender = "+18005550192",
            body = "URGENT: Your bank account is suspended. Verify KYC and OTP immediately at http://secure-bank-kyc.xyz/login"
        )
        assertTrue(scamSms.riskCategory == RiskCategory.HIGH_RISK || scamSms.riskCategory == RiskCategory.CONFIRMED_THREAT)
        assertTrue(scamSms.calibratedScore > 0.5)

        val benignSms = engine.assessSms(
            sender = "Mom",
            body = "Hey, are we still meeting for dinner at 7 PM tonight?"
        )
        assertEquals(RiskCategory.LOWER_RISK, benignSms.riskCategory)

        val phishUrl = engine.assessUrl("http://192.168.10.5/paypal/signin/verify")
        assertTrue(phishUrl.riskCategory == RiskCategory.HIGH_RISK || phishUrl.riskCategory == RiskCategory.CONFIRMED_THREAT)
        assertEquals(ProtectionAction.BLOCKED, phishUrl.protectionAction)

        val safeUrl = engine.assessUrl("https://developer.android.com/guide/topics/connectivity/telecom")
        assertEquals(RiskCategory.LOWER_RISK, safeUrl.riskCategory)

        val scamEmail = engine.assessEmail(
            sender = "security@paypa1-resolution.com",
            subject = "URGENT: Account Suspended",
            body = "Confirm your password, SSN, and debit PIN within 24 hours at http://paypa1-resolution.com/signin"
        )
        assertTrue(scamEmail.riskCategory != RiskCategory.LOWER_RISK)

        val scamTranscript = engine.assessTranscript(
            callerLabel = "Unknown Caller",
            transcript = "This is Officer Miller from the IRS. There is an arrest warrant. Buy Apple gift cards and read me the PIN codes right now."
        )
        assertTrue(scamTranscript.riskCategory == RiskCategory.HIGH_RISK || scamTranscript.riskCategory == RiskCategory.CONFIRMED_THREAT)
    }

    @Test
    fun `caller screening evaluates STIR SHAKEN and false-positive allowlist overrides`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val engine = ProtectionEngine(OnDeviceMlEngine.fromAssets(context))

        val spoofed = engine.assessIncomingCaller(
            input = CallerCheckInput("+18005550000", isInContacts = false, stirShakenStatus = 0),
            knownThreatReports = 3,
            userWhitelisted = false,
            userBlacklisted = false,
            autoBlockConfirmed = true
        )
        assertEquals(RiskCategory.CONFIRMED_THREAT, spoofed.riskCategory)
        assertEquals(ProtectionAction.BLOCKED, spoofed.protectionAction)

        val trusted = engine.assessIncomingCaller(
            input = CallerCheckInput("+18005550000", isInContacts = false, stirShakenStatus = 0),
            knownThreatReports = 3,
            userWhitelisted = true,
            userBlacklisted = false,
            autoBlockConfirmed = true
        )
        assertEquals(RiskCategory.LOWER_RISK, trusted.riskCategory)
        assertEquals(ProtectionAction.ALLOWED, trusted.protectionAction)
    }

    @Test
    fun `home dashboard renders protection status and all module tiles`() {
        composeRule.setContent {
            ShieldGuardTheme {
                HomeDashboardScreen(
                    uiState = ShieldGuardUiState(),
                    onNavigate = {},
                    onSelectResult = {}
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithText("All 4 Protection Modules Active").assertIsDisplayed()
        composeRule.onNodeWithTag("tile_sms").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("tile_url").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("tile_email").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("tile_call").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("tile_image_threat_scanner").performScrollTo().assertIsDisplayed()
    }
}
