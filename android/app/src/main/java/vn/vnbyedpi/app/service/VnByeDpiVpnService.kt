package vn.vnbyedpi.app.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import androidx.core.app.ServiceCompat
import vn.vnbyedpi.app.core.AppState
import vn.vnbyedpi.app.core.ConfigStore
import vn.vnbyedpi.app.core.Defaults
import vn.vnbyedpi.app.net.TunVpnEngine
import java.net.Inet6Address
import java.net.InetAddress

class VnByeDpiVpnService : VpnService() {

    private var tunFd: ParcelFileDescriptor? = null
    private var engine: TunVpnEngine? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        startVpn()
        return START_STICKY
    }

    private fun startVpn() {
        stopVpnInternal(notifyStopped = false)
        val cfg = ConfigStore.load(this)
        val stopIntent = Intent(this, VnByeDpiVpnService::class.java).setAction(ACTION_STOP)
        val notif = NotificationHelper.buildRunningNotification(this, cfg.strategyName(), stopIntent)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceCompat.startForeground(this, NotificationHelper.NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NotificationHelper.NOTIF_ID, notif)
            }
        } catch (_: Throwable) {
        }

        try {
            val netInfo = inspectUnderlyingNetwork()
            val builder = Builder()
                .setSession("VNBYEDPI")
                .setMtu(1500)
                .addAddress("10.10.10.2", 32)
                .addRoute("0.0.0.0", 0)

            // Chỉ bật định tuyến IPv6 khi mạng gốc thực sự có IPv6 công cộng,
            // tránh trường hợp mạng chỉ có IPv4 (Wi-Fi/4G VN) bị ứng dụng treo chờ kết nối IPv6.
            if (netInfo.hasGlobalIpv6) {
                builder.addAddress("fd00:10:10::2", 128)
                builder.addRoute("::", 0)
            }

            if (cfg.dnsEnabled) {
                // Dùng IP DNS ảo trên TUN để mọi truy vấn DNS đi qua DoH (và từ chối nhanh DoT:853 ảo)
                builder.addDnsServer(TunVpnEngine.VIRTUAL_DNS_V4_STR)
                if (netInfo.hasGlobalIpv6) {
                    builder.addDnsServer(TunVpnEngine.VIRTUAL_DNS_V6_STR)
                }
            } else {
                builder.addDnsServer("1.1.1.1")
                builder.addDnsServer("8.8.8.8")
                if (netInfo.hasGlobalIpv6) {
                    builder.addDnsServer("2606:4700:4700::1111")
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            // Android 13+: bỏ qua mạng LAN / thiết bị nội bộ để Chromecast, router, máy in hoạt động bình thường
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                for ((cidrIp, prefixLen) in LAN_EXCLUDE_PREFIXES) {
                    runCatching {
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(cidrIp), prefixLen))
                    }
                }
            }

            if (cfg.onlySelectedApps && cfg.selectedApps.isNotEmpty()) {
                for (pkg in cfg.selectedApps) {
                    if (pkg != packageName) {
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            } else {
                runCatching { builder.addDisallowedApplication(packageName) }
                for (pkg in cfg.excludedApps) {
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }

            val fd = builder.establish()
                ?: throw IllegalStateException("Chưa được cấp quyền VPN cục bộ trên Android.")
            tunFd = fd

            val eng = TunVpnEngine(
                tunFd = fd,
                cfg = cfg,
                cacheDir = cacheDir,
                systemDnsServers = netInfo.dnsServers,
                protectSocket = { s -> protect(s) },
                protectDatagram = { d -> protect(d) }
            )
            engine = eng
            eng.start()
            registerNetworkWatcher()

            AppState.markStarted(cfg)
            val dnsLabel = if (cfg.dnsEnabled) Defaults.DOH_SERVERS[cfg.dnsServer].name else "tắt"
            val ipStack = if (netInfo.hasGlobalIpv6) "IPv4+IPv6" else "IPv4"
            AppState.log("Đã bật (VPN cục bộ, $ipStack). Chế độ: ${cfg.strategyName()} · DNS: $dnsLabel")
            requestTileUpdate(this)
        } catch (e: Throwable) {
            val msg = e.message ?: "Không khởi động được VPN cục bộ"
            AppState.log("LỖI: $msg")
            AppState.markStopped(msg)
            stopVpnInternal(notifyStopped = false)
            stopSelf()
            requestTileUpdate(this)
        }
    }

    private data class UnderlyingNetInfo(
        val hasGlobalIpv6: Boolean,
        val dnsServers: List<InetAddress>
    )

    @Suppress("DEPRECATION")
    private fun inspectUnderlyingNetwork(): UnderlyingNetInfo {
        val cm = getSystemService(ConnectivityManager::class.java)
            ?: return UnderlyingNetInfo(false, emptyList())
        val active = cm.activeNetwork
        val candidates = ArrayList<Network>(4)
        if (active != null) candidates.add(active)
        runCatching {
            for (n in cm.allNetworks) {
                if (n != active) candidates.add(n)
            }
        }

        for (n in candidates) {
            val caps = cm.getNetworkCapabilities(n) ?: continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            val lp = cm.getLinkProperties(n) ?: continue
            return UnderlyingNetInfo(
                hasGlobalIpv6 = hasUsableGlobalIpv6(lp),
                dnsServers = lp.dnsServers
            )
        }
        return UnderlyingNetInfo(false, emptyList())
    }

    private fun hasUsableGlobalIpv6(lp: LinkProperties): Boolean {
        val hasGlobalAddr = lp.linkAddresses.any { la ->
            val addr = la.address
            addr is Inet6Address && isPublicGlobalIpv6(addr)
        }
        if (!hasGlobalAddr) return false
        return lp.routes.any { r ->
            r.isDefaultRoute && r.destination.address is Inet6Address
        }
    }

    private fun isPublicGlobalIpv6(addr: Inet6Address): Boolean {
        if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress || addr.isMulticastAddress) {
            return false
        }
        val b0 = addr.address[0].toInt() and 0xFF
        // Loại bỏ ULA (fc00::/7), site-local cũ (fec0::/10) và các dải đặc biệt; chỉ nhận global unicast 2000::/3
        return (b0 and 0xE0) == 0x20
    }

    private fun registerNetworkWatcher() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            private var seenFirst = false
            override fun onAvailable(network: Network) {
                if (seenFirst) {
                    engine?.onNetworkChanged()
                } else {
                    seenFirst = true
                }
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(req, cb)
            netCallback = cb
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = netCallback ?: return
        netCallback = null
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun stopVpn() {
        stopVpnInternal(notifyStopped = true)
        requestTileUpdate(this)
    }

    private fun stopVpnInternal(notifyStopped: Boolean) {
        unregisterNetworkWatcher()
        engine?.stop()
        engine = null
        try { tunFd?.close() } catch (_: Throwable) {}
        tunFd = null
        if (notifyStopped) {
            AppState.log("Đã tắt.")
            AppState.markStopped()
        }
        runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
    }

    override fun onDestroy() {
        stopVpnInternal(notifyStopped = AppState.running.get())
        requestTileUpdate(this)
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "vn.vnbyedpi.app.VPN_START"
        const val ACTION_STOP = "vn.vnbyedpi.app.VPN_STOP"

        private val LAN_EXCLUDE_PREFIXES = listOf(
            "192.168.0.0" to 16,
            "172.16.0.0" to 12,
            "169.254.0.0" to 16,
            "224.0.0.0" to 4
        )

        fun requestTileUpdate(ctx: Context) {
            runCatching {
                TileService.requestListeningState(ctx, ComponentName(ctx, VnByeDpiTileService::class.java))
            }
        }
    }
}
