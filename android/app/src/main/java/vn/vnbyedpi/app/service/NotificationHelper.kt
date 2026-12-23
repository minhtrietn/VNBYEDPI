package vn.vnbyedpi.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import vn.vnbyedpi.app.R
import vn.vnbyedpi.app.ui.MainActivity

object NotificationHelper {
    const val CHANNEL_ID = "vnbyedpi_service"
    const val NOTIF_ID = 1001

    fun ensureChannel(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "VNBYEDPI",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Trạng thái hoạt động của VNBYEDPI"
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    fun buildRunningNotification(ctx: Context, subtitle: String, stopIntent: Intent): Notification {
        ensureChannel(ctx)
        val openPi = PendingIntent.getActivity(
            ctx,
            0,
            Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopPi = PendingIntent.getService(
            ctx,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(ctx, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_star_mono)
            .setColor(0xFFD6262A.toInt())
            .setContentTitle("VNBYEDPI – Đang bật")
            .setContentText(subtitle)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openPi)
            .addAction(0, "Tắt", stopPi)
            .build()
    }
}
