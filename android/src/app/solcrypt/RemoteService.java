package app.solcrypt;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

import app.solcrypt.core.RemoteSession;

import java.util.List;

/**
 * Keeps SolCrypt running while a website is signed in, because its requests come when the browser
 * is in front and Android freezes apps behind it. Holds nothing itself, see {@link Remote}, and
 * always shows that it is on, with a way to stop.
 */
public final class RemoteService extends Service {
    private static final String CHANNEL = "nostr-connected", STOP = "stop";

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent in, int flags, int id) {
        Remote remote = Remote.get(this);
        NotificationManager n = getSystemService(NotificationManager.class);
        NotificationChannel ch = new NotificationChannel(CHANNEL, "Website connection", NotificationManager.IMPORTANCE_LOW);
        ch.setDescription("Shown while SolCrypt is listening for a website you signed in to.");
        n.createNotificationChannel(ch);
        List<RemoteSession> all = remote.sessions();
        PendingIntent open = PendingIntent.getActivity(this, 1, new Intent(this, RemoteActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 2, new Intent(this, RemoteService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        Notification note = new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_logo_foreground)
                .setContentTitle(all.isEmpty() ? "SolCrypt" : "Listening for " + all.get(all.size() - 1).name + (all.size() > 1 ? " and " + (all.size() - 1) + " more" : ""))
                .setContentText("It can ask. Nothing is signed without you.").setOngoing(true).setContentIntent(open)
                .addAction(new Notification.Action.Builder(null, "Stop for now", stop).build()).build();
        // Android insists on this within seconds of starting, also when there is nothing left to do.
        if (Build.VERSION.SDK_INT >= 34) startForeground(72, note, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(72, note);
        if (in != null && STOP.equals(in.getAction())) remote.stop();
        if (!remote.on()) stopSelf();
        return START_NOT_STICKY;
    }
}
