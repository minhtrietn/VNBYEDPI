package vn.vnbyedpi.app.service

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import vn.vnbyedpi.app.core.AppMode
import vn.vnbyedpi.app.core.AppState
import vn.vnbyedpi.app.core.ConfigStore
import vn.vnbyedpi.app.ui.MainActivity

/** Ô bật/tắt nhanh trên thanh cài đặt nhanh (Quick Settings Tile) của Android. */
class VnByeDpiTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        if (AppState.running.get()) {
            val stopIntent = if (AppState.activeMode == AppMode.VPN) {
                Intent(this, VnByeDpiVpnService::class.java).setAction(VnByeDpiVpnService.ACTION_STOP)
            } else {
                Intent(this, ProxyForegroundService::class.java).setAction(ProxyForegroundService.ACTION_STOP)
            }
            startService(stopIntent)
            refreshTile(forceState = false)
            return
        }

        val cfg = ConfigStore.load(this)
        if (cfg.mode == AppMode.PROXY) {
            ContextCompat.startForegroundService(
                this,
                Intent(this, ProxyForegroundService::class.java).setAction(ProxyForegroundService.ACTION_START)
            )
            refreshTile(forceState = true)
            return
        }

        val prep = VpnService.prepare(this)
        if (prep == null) {
            ContextCompat.startForegroundService(
                this,
                Intent(this, VnByeDpiVpnService::class.java).setAction(VnByeDpiVpnService.ACTION_START)
            )
            refreshTile(forceState = true)
        } else {
            // Chưa cấp quyền VPN lần đầu → mở ứng dụng để hiện hộp thoại xin quyền của Android
            val open = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE)
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(open)
            }
        }
    }

    private fun refreshTile(forceState: Boolean? = null) {
        val t = qsTile ?: return
        val on = forceState ?: AppState.running.get()
        t.state = if (on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        t.label = "VNBYEDPI"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            t.subtitle = if (on) "Đang bật" else "Đang tắt"
        }
        t.updateTile()
    }
}
