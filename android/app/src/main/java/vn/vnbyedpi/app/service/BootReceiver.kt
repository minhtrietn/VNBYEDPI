package vn.vnbyedpi.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import vn.vnbyedpi.app.core.AppMode
import vn.vnbyedpi.app.core.ConfigStore

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_LOCKED_BOOT_COMPLETED) return
        val cfg = ConfigStore.load(context)
        if (!cfg.startOnBoot) return

        if (cfg.mode == AppMode.PROXY) {
            ContextCompat.startForegroundService(
                context,
                Intent(context, ProxyForegroundService::class.java).setAction(ProxyForegroundService.ACTION_START)
            )
        } else if (VpnService.prepare(context) == null) {
            ContextCompat.startForegroundService(
                context,
                Intent(context, VnByeDpiVpnService::class.java).setAction(VnByeDpiVpnService.ACTION_START)
            )
        }
    }
}
