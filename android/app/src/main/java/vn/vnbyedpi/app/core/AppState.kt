package vn.vnbyedpi.app.core

import android.os.SystemClock
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

object AppState {
    private const val MAX_LOG_LINES = 200
    private const val MAX_SEEN_HOSTS = 512

    val running = AtomicBoolean(false)
    val testing = AtomicBoolean(false)

    val tlsCount = AtomicLong(0)
    val httpCount = AtomicLong(0)
    val dnsOkCount = AtomicLong(0)
    val dnsCachedCount = AtomicLong(0)
    val dnsFailCount = AtomicLong(0)
    val quicCount = AtomicLong(0)
    val logSeq = AtomicLong(0)

    @Volatile
    var activeMode: AppMode = AppMode.VPN

    @Volatile
    var startedElapsedMs: Long = 0L

    @Volatile
    var appliedConfig: Config? = null

    @Volatile
    var lastError: String? = null

    private val logLock = Any()
    private val logLines = ArrayDeque<String>(MAX_LOG_LINES)
    private val seenHosts = HashSet<String>()
    private val listeners = CopyOnWriteArraySet<() -> Unit>()

    init {
        log("VNBYEDPI sẵn sàng.")
    }

    fun addListener(l: () -> Unit) {
        listeners.add(l)
    }

    fun removeListener(l: () -> Unit) {
        listeners.remove(l)
    }

    fun notifyChanged() {
        for (l in listeners) {
            try {
                l()
            } catch (_: Throwable) {
            }
        }
    }

    fun resetStats() {
        tlsCount.set(0)
        httpCount.set(0)
        dnsOkCount.set(0)
        dnsCachedCount.set(0)
        dnsFailCount.set(0)
        quicCount.set(0)
        synchronized(logLock) {
            seenHosts.clear()
        }
    }

    fun markStarted(cfg: Config) {
        resetStats()
        activeMode = cfg.mode
        appliedConfig = cfg
        lastError = null
        startedElapsedMs = SystemClock.elapsedRealtime()
        running.set(true)
        notifyChanged()
    }

    fun markStopped(err: String? = null) {
        running.set(false)
        appliedConfig = null
        startedElapsedMs = 0L
        if (err != null) {
            lastError = err
        }
        notifyChanged()
    }

    fun uptimeSecs(): Long {
        if (!running.get() || startedElapsedMs <= 0L) return 0L
        return ((SystemClock.elapsedRealtime() - startedElapsedMs) / 1000L).coerceAtLeast(0L)
    }

    fun log(msg: String) {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        synchronized(logLock) {
            if (logLines.size >= MAX_LOG_LINES) {
                logLines.removeFirst()
            }
            logLines.addLast("[$ts] $msg")
            logSeq.incrementAndGet()
        }
    }

    fun noteHost(kind: String, host: String, detail: () -> String) {
        val lower = host.lowercase(Locale.US)
        val isNew = synchronized(logLock) {
            if (seenHosts.contains(lower)) {
                false
            } else {
                if (seenHosts.size >= MAX_SEEN_HOSTS) {
                    seenHosts.clear()
                }
                seenHosts.add(lower)
                true
            }
        }
        if (isNew) {
            log("$kind $lower  →  ${detail()}")
        }
    }

    fun logsSnapshot(): List<String> {
        synchronized(logLock) {
            return logLines.toList()
        }
    }

    fun clearLogs() {
        synchronized(logLock) {
            logLines.clear()
            seenHosts.clear()
            logSeq.incrementAndGet()
        }
        notifyChanged()
    }
}
