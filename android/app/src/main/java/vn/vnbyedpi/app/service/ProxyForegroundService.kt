package vn.vnbyedpi.app.service

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import vn.vnbyedpi.app.core.AppState
import vn.vnbyedpi.app.core.ConfigStore
import vn.vnbyedpi.app.net.Socks5Server

/** Chế độ Proxy SOCKS5 cục bộ (127.0.0.1:<port>) — không chiếm khe VPN của hệ thống. */
class ProxyForegroundService : Service() {

    private var server: Socks5Server? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopProxy(notify = true)
            stopSelf()
            return START_NOT_STICKY
        }
        startProxy()
        return START_STICKY
    }

    private fun startProxy() {
        stopProxy(notify = false)
        val cfg = ConfigStore.load(this)
        val stopIntent = Intent(this, ProxyForegroundService::class.java).setAction(ACTION_STOP)
        val notif = NotificationHelper.buildRunningNotification(
            this,
            "SOCKS5 127.0.0.1:${cfg.proxyPort} · ${cfg.strategyName()}",
            stopIntent
        )
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceCompat.startForeground(this, NotificationHelper.NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NotificationHelper.NOTIF_ID, notif)
            }
        } catch (_: Throwable) {
        }

        try {
            val srv = Socks5Server(cfg, cacheDir)
            val boundPort = srv.start()
            server = srv
            registerNetworkWatcher()
            AppState.markStarted(cfg.copy(proxyPort = boundPort))
            AppState.log("Đã bật (Proxy SOCKS5 127.0.0.1:$boundPort). Chế độ: ${cfg.strategyName()}")
            VnByeDpiVpnService.requestTileUpdate(this)
        } catch (e: Throwable) {
            val msg = e.message ?: "Không mở được cổng SOCKS5 ${cfg.proxyPort}"
            AppState.log("LỖI: $msg")
            AppState.markStopped(msg)
            stopSelf()
            VnByeDpiVpnService.requestTileUpdate(this)
        }
    }

    private fun registerNetworkWatcher() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            private var seen = false
            override fun onAvailable(network: Network) {
                if (seen) server?.onNetworkChanged() else seen = true
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        runCatching {
            cm.registerNetworkCallback(req, cb)
            netCallback = cb
        }
    }

    private fun stopProxy(notify: Boolean) {
        netCallback?.let { cb ->
            netCallback = null
            runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        server?.stop()
        server = null
        if (notify) {
            AppState.log("Đã tắt.")
            AppState.markStopped()
        }
        runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
        VnByeDpiVpnService.requestTileUpdate(this)
    }

    override fun onDestroy() {
        stopProxy(notify = AppState.running.get())
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "vn.vnbyedpi.app.PROXY_START"
        const val ACTION_STOP = "vn.vnbyedpi.app.PROXY_STOP"
    }
}
