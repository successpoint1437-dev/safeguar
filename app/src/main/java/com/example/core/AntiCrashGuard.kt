package com.example.core

import android.app.Application
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Looper
import android.os.Process
import android.util.Log
import com.example.MainActivity
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.system.exitProcess

data class CrashReport(
    val timestampMillis: Long,
    val threadName: String,
    val exceptionClass: String,
    val message: String,
    val stackTracePreview: String,
    val source: String
) {
    fun formattedSummary(): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return buildString {
            appendLine("ShieldGuard Anti-Crash Diagnostic Report")
            appendLine("Time: ${fmt.format(Date(timestampMillis))}")
            appendLine("Source: $source")
            appendLine("Thread: $threadName")
            appendLine("Exception: $exceptionClass")
            appendLine("Message: $message")
            appendLine("Device: Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            appendLine("---")
            appendLine(stackTracePreview)
        }
    }
}

/**
 * Global anti-crash shield that captures uncaught exceptions, persists privacy-safe
 * diagnostics, keeps non-fatal background thread exceptions from crashing the UI,
 * and routes fatal main-thread crashes to an in-app Recovery Screen with loop protection.
 */
object AntiCrashGuard {
    private const val TAG = "AntiCrashGuard"
    private const val PREFS_NAME = "shieldguard_crash_guard"
    private const val KEY_TIMESTAMP = "last_crash_ts"
    private const val KEY_THREAD = "last_crash_thread"
    private const val KEY_CLASS = "last_crash_class"
    private const val KEY_MESSAGE = "last_crash_message"
    private const val KEY_TRACE = "last_crash_trace"
    private const val KEY_SOURCE = "last_crash_source"
    private const val KEY_LAST_RESTART_TS = "last_recovery_restart_ts"
    private const val KEY_CRASH_COUNT = "crash_count"
    private const val MAX_TRACE_CHARS = 1600
    private const val MAX_MESSAGE_CHARS = 240
    internal const val RESTART_COOLDOWN_MS = 15_000L

    const val EXTRA_CRASH_RECOVERY = "shieldguard_crash_recovery"

    private val installed = AtomicBoolean(false)
    private var previousHandler: Thread.UncaughtExceptionHandler? = null

    fun install(application: Application) {
        if (!installed.compareAndSet(false, true)) return
        val appContext = application.applicationContext
        previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            handleUncaughtException(appContext, thread, throwable)
        }
        Log.i(TAG, "AntiCrashGuard installed.")
    }

    internal fun handleUncaughtException(context: Context, thread: Thread, throwable: Throwable) {
        val isMainThread = runCatching { thread == Looper.getMainLooper().thread }.getOrDefault(true)
        val isFatalVmError = throwable is VirtualMachineError

        runCatching {
            saveCrashReport(
                context = context,
                source = if (isMainThread) "main_thread_uncaught" else "background_thread_uncaught",
                threadName = thread.name,
                throwable = throwable
            )
        }

        Log.e(TAG, "Captured uncaught exception on thread '${thread.name}'", throwable)

        // Non-fatal background worker exceptions should not kill the entire app UI.
        if (!isMainThread && !isFatalVmError) {
            return
        }

        val launchedRecovery = tryLaunchRecoveryScreen(context)
        if (launchedRecovery) {
            runCatching { Process.killProcess(Process.myPid()) }
            exitProcess(10)
        } else {
            previousHandler?.uncaughtException(thread, throwable)
        }
    }

    fun recordNonFatal(context: Context, source: String, throwable: Throwable) {
        Log.w(TAG, "Non-fatal exception in $source: ${throwable.javaClass.simpleName}: ${throwable.message}")
        runCatching {
            saveCrashReport(
                context = context,
                source = source,
                threadName = Thread.currentThread().name,
                throwable = throwable
            )
        }
    }

    fun saveCrashReport(
        context: Context,
        source: String,
        threadName: String,
        throwable: Throwable
    ) {
        val sw = StringWriter()
        throwable.printStackTrace(PrintWriter(sw))
        val sanitizedTrace = sw.toString().take(MAX_TRACE_CHARS)
        val sanitizedMessage = (throwable.message ?: "No detail provided").take(MAX_MESSAGE_CHARS)
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val count = prefs.getInt(KEY_CRASH_COUNT, 0) + 1
        prefs.edit()
            .putLong(KEY_TIMESTAMP, System.currentTimeMillis())
            .putString(KEY_THREAD, threadName.take(80))
            .putString(KEY_CLASS, throwable.javaClass.name.take(120))
            .putString(KEY_MESSAGE, sanitizedMessage)
            .putString(KEY_TRACE, sanitizedTrace)
            .putString(KEY_SOURCE, source.take(80))
            .putInt(KEY_CRASH_COUNT, count)
            .commit()
    }

    fun getLastCrashReport(context: Context): CrashReport? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val ts = prefs.getLong(KEY_TIMESTAMP, 0L)
        if (ts <= 0L) return null
        return CrashReport(
            timestampMillis = ts,
            threadName = prefs.getString(KEY_THREAD, "unknown").orEmpty(),
            exceptionClass = prefs.getString(KEY_CLASS, "Exception").orEmpty(),
            message = prefs.getString(KEY_MESSAGE, "").orEmpty(),
            stackTracePreview = prefs.getString(KEY_TRACE, "").orEmpty(),
            source = prefs.getString(KEY_SOURCE, "unknown").orEmpty()
        )
    }

    fun getRecordedCrashCount(context: Context): Int {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getInt(KEY_CRASH_COUNT, 0)
    }

    fun clearCrashReport(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_TIMESTAMP)
            .remove(KEY_THREAD)
            .remove(KEY_CLASS)
            .remove(KEY_MESSAGE)
            .remove(KEY_TRACE)
            .remove(KEY_SOURCE)
            .apply()
    }

    internal fun shouldAllowRecoveryRestart(lastRestartTs: Long, nowTs: Long): Boolean {
        return lastRestartTs <= 0L || (nowTs - lastRestartTs) >= RESTART_COOLDOWN_MS
    }

    private fun tryLaunchRecoveryScreen(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val lastRestart = prefs.getLong(KEY_LAST_RESTART_TS, 0L)
        if (!shouldAllowRecoveryRestart(lastRestart, now)) {
            Log.w(TAG, "Recovery restart suppressed to avoid crash loop.")
            return false
        }
        prefs.edit().putLong(KEY_LAST_RESTART_TS, now).commit()
        return runCatching {
            val intent = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                putExtra(EXTRA_CRASH_RECOVERY, true)
            }
            context.startActivity(intent)
            true
        }.getOrElse { err ->
            Log.e(TAG, "Failed to launch CrashRecoveryScreen", err)
            false
        }
    }
}
