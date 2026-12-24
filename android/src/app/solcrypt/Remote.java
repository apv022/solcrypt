package app.solcrypt;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import app.solcrypt.core.RelaySocket;
import app.solcrypt.core.RemoteSession;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLSocketFactory;

/**
 * The websites paired with SolCrypt in this process: it keeps their relay connections, hands what
 * arrives to {@link RemoteSession}, and calls the person when something needs an answer. It never
 * answers for them. {@link RemoteService} keeps the process alive meanwhile, because the browser
 * is in front when the requests come. Requests are never logged and never extend the auto-lock.
 */
final class Remote implements Repo.Listener {
    /** Something to answer, or a pairing, came or went; called on the main thread. */
    interface Watcher { void remoteChanged(); }

    private static Remote instance;

    static synchronized Remote get(Context c) {
        if (instance == null) instance = new Remote(Repo.get(c));
        return instance;
    }

    static final int ASKS = 71;
    private static final String CHANNEL = "nostr-requests";
    /** Off after this long without a request: first after opening, then after the latest one. */
    private static final long IDLE_FRESH = 30 * 60_000L, IDLE_USED = 4 * 3600_000L;

    private final Repo repo;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ScheduledExecutorService clock = Executors.newSingleThreadScheduledExecutor();
    private final List<RemoteSession> sessions = new CopyOnWriteArrayList<>();
    private final List<Link> links = new CopyOnWriteArrayList<>();
    private final List<Watcher> watchers = new CopyOnWriteArrayList<>();
    private volatile boolean on;
    private volatile long offAt;
    private boolean loaded, locked = true;
    private int told;

    private Remote(Repo repo) {
        this.repo = repo;
        repo.addListener(this);
        NotificationManager n = repo.app.getSystemService(NotificationManager.class);
        NotificationChannel ch = new NotificationChannel(CHANNEL, "Website requests", NotificationManager.IMPORTANCE_HIGH);
        ch.setDescription("When a website you signed in to needs your approval.");
        n.createNotificationChannel(ch);
        clock.scheduleWithFixedDelay(new Runnable() { public void run() { tick(); } }, 20, 20, TimeUnit.SECONDS);
    }

    static long now() { return System.currentTimeMillis() / 1000; }

    // ---- pairings ----

    List<RemoteSession> sessions() {
        List<RemoteSession> out = new ArrayList<>();
        for (RemoteSession s : sessions) if (!s.ended(now())) out.add(s);
        return out;
    }

    /** What waits for a decision, over all websites. */
    List<RemoteSession.Ask> asks() {
        List<RemoteSession.Ask> out = new ArrayList<>();
        for (RemoteSession s : sessions()) out.addAll(s.asks(now()));
        return out;
    }

    int count() {
        int n = 0;
        for (RemoteSession s : sessions()) n += s.count(now());
        return n;
    }

    /** Starts a pairing the person just approved. The same website key again replaces the old one. */
    void add(final RemoteSession s) {
        for (RemoteSession old : sessions) if (old.client.equals(s.client)) end(old);
        while (sessions().size() >= 8) end(sessions().get(0));
        sessions.add(s);
        save();
        start();
        connect(s);
        // Until the website has spoken: it may be asleep behind this screen.
        for (int i = 1; i <= 20; i++) clock.schedule(new Runnable() { public void run() {
            try {
                String hello = s.hello(now());
                if (hello != null) spread(s, hello);
            } catch (Exception e) { /* tried again shortly */ }
        } }, 3L * i, TimeUnit.SECONDS);
    }

    void end(RemoteSession s) {
        s.end();
        sessions.remove(s);
        for (Link l : links) if (l.s == s) l.hangUp();
        save();
        if (sessions().isEmpty()) stop();
        tell();
    }

    private File file() { return new File(repo.app.getFilesDir(), "websites.json"); }

    private synchronized void save() {
        if (repo.vault() == null) return;
        File f = file(), tmp = new File(f.getPath() + ".tmp");
        try {
            if (sessions().isEmpty()) { f.delete(); return; }
            try (FileOutputStream o = new FileOutputStream(tmp)) {
                o.write(RemoteSession.save(sessions(), repo.session(), now()).getBytes(StandardCharsets.UTF_8));
                o.getFD().sync();
            }
            if (!tmp.renameTo(f)) throw new IOException();
        } catch (Exception e) {
            tmp.delete(); // the pairing works until the app closes; the person can sign in again
        }
    }

    private synchronized void load() {
        if (loaded || repo.vault() == null) return;
        loaded = true;
        File f = file();
        if (!f.exists() || f.length() > 65536) return;
        byte[] b = new byte[(int) f.length()];
        try (FileInputStream in = new FileInputStream(f)) {
            for (int off = 0, n; off < b.length && (n = in.read(b, off, b.length - off)) > 0; ) off += n;
        } catch (IOException e) {
            return;
        }
        for (RemoteSession s : RemoteSession.load(new String(b, StandardCharsets.UTF_8), repo.session(), now())) {
            boolean here = false;
            for (RemoteSession o : sessions) if (o.client.equals(s.client)) here = true;
            if (!here) sessions.add(s);
        }
    }

    // ---- on and off ----

    /** The person opened SolCrypt and unlocked it: listen again for a while. Call from a visible screen. */
    void resume() {
        load();
        if (sessions().isEmpty()) return;
        if (!on) start();
        for (RemoteSession s : sessions()) connect(s);
        clock.execute(new Runnable() { public void run() { work(); } });
    }

    private void start() {
        boolean was = on;
        on = true;
        if (!was) offAt = SystemClock.elapsedRealtime() + IDLE_FRESH;
        try {
            repo.app.startForegroundService(new Intent(repo.app, RemoteService.class));
        } catch (RuntimeException e) {
            // Not in front after all. It still works for as long as Android leaves the app running.
        }
    }

    /** Hangs up. Pairings are kept and come back the next time SolCrypt is opened. */
    void stop() {
        on = false;
        for (Link l : links) l.hangUp();
        repo.app.stopService(new Intent(repo.app, RemoteService.class));
        tell();
    }

    boolean on() { return on; }

    private void tick() {
        for (RemoteSession s : sessions) if (s.ended(now())) sessions.remove(s);
        if (on && (SystemClock.elapsedRealtime() > offAt || sessions.isEmpty())) stop();
        repo.vault(); // an overdue auto-lock happens now, not at the next request
        tell();
    }

    // ---- lock ----

    @Override public void changed() {
        boolean now = repo.vault() == null;
        if (now == locked) return;
        locked = now;
        if (now) for (RemoteSession s : sessions) s.lock();
        else clock.execute(new Runnable() { public void run() { work(); } });
        tell();
    }

    /** Looks at requests that came while the vault was locked. */
    private void work() {
        if (repo.vault() == null) return;
        for (RemoteSession s : sessions()) for (String m : s.work(repo.session(), now())) spread(s, m);
        tell();
    }

    // ---- relays ----

    private void connect(RemoteSession s) {
        for (String relay : s.relays) {
            boolean up = false;
            for (Link l : links) if (l.s == s && l.relay.equals(relay) && !l.stopped) up = true;
            if (up) continue;
            Link l = new Link(s, relay);
            links.add(l);
            l.start();
        }
    }

    /** One relay for one website, connected again for as long as it is wanted. */
    private final class Link extends Thread {
        final RemoteSession s;
        final String relay;
        volatile boolean stopped;
        private volatile RelaySocket socket;

        Link(RemoteSession s, String relay) {
            super("solcrypt-relay");
            this.s = s;
            this.relay = relay;
            setDaemon(true);
        }

        @Override public void run() {
            long wait = 1000;
            while (!stopped && on && !s.ended(now())) {
                long began = SystemClock.elapsedRealtime();
                try {
                    RelaySocket r = RelaySocket.open(relay, (SSLSocketFactory) SSLSocketFactory.getDefault());
                    socket = r;
                    if (stopped) break;
                    r.send(s.subscribe(now()));
                    String hello = s.hello(now());
                    if (hello != null) r.send(hello);
                    while (!stopped) take(s, r.read());
                } catch (Exception e) {
                    // Gone or unreachable. No detail is logged: it names the relay and the hour.
                } finally {
                    if (socket != null) socket.close();
                    socket = null;
                }
                if (SystemClock.elapsedRealtime() - began > 60_000) wait = 1000;
                synchronized (this) {
                    try { if (!stopped) wait(wait); } catch (InterruptedException e) { break; }
                }
                wait = Math.min(wait * 2, 30_000);
            }
            links.remove(this);
        }

        void send(String m) {
            RelaySocket r = socket;
            if (r == null) return;
            try { r.send(m); } catch (IOException e) { r.close(); }
        }

        void hangUp() {
            stopped = true;
            synchronized (this) { notifyAll(); }
            RelaySocket r = socket;
            if (r != null) r.close();
        }
    }

    private void take(RemoteSession s, String message) {
        repo.vault(); // locks first if the time is up
        int before = s.count(now());
        List<String> out = s.hear(message, repo.session(), now());
        if (!out.isEmpty() || s.count(now()) != before) offAt = SystemClock.elapsedRealtime() + IDLE_USED;
        for (String m : out) spread(s, m);
        if (s.ended(now())) end(s);
        else if (s.count(now()) != before) tell();
    }

    private void spread(RemoteSession s, String m) {
        for (Link l : links) if (l.s == s) l.send(m);
    }

    /** Sends a person's answer, and twice more in case the browser was still asleep. */
    void answer(final RemoteSession s, final String m) {
        if (m == null) return;
        long[] at = {0, 3, 10};
        for (final long t : at) clock.schedule(new Runnable() { public void run() {
            try {
                String x = t == 0 ? m : s.again(m, now());
                if (x != null) spread(s, x);
            } catch (Exception e) { /* the first one went out */ }
        } }, t, TimeUnit.SECONDS);
        tell();
    }

    // ---- telling the person ----

    void watch(Watcher w) { watchers.add(w); tell(); }

    void unwatch(Watcher w) { watchers.remove(w); tell(); }

    private void tell() {
        main.post(new Runnable() { public void run() {
            for (Watcher w : watchers) w.remoteChanged();
            int n = count();
            NotificationManager nm = repo.app.getSystemService(NotificationManager.class);
            if (n == 0 || !watchers.isEmpty()) {
                if (told != 0) nm.cancel(ASKS);
                told = 0;
                return;
            }
            if (n == told) return;
            boolean more = n > told;
            told = n;
            String name = "A website";
            for (RemoteSession s : sessions()) if (s.count(now()) > 0) { name = s.name; break; }
            // What is being asked stays inside: this can show on a locked screen.
            nm.notify(ASKS, new Notification.Builder(repo.app, CHANNEL).setSmallIcon(R.drawable.ic_logo_foreground)
                    .setContentTitle(name + " needs your approval")
                    .setContentText((repo.vault() == null ? "Tap to unlock and review" : "Tap to review") + (n > 1 ? " " + n + " requests" : ""))
                    .setCategory(Notification.CATEGORY_CALL).setOnlyAlertOnce(!more).setAutoCancel(true)
                    .setTimeoutAfter(RemoteSession.PATIENCE * 1000)
                    .setContentIntent(PendingIntent.getActivity(repo.app, 0, new Intent(repo.app, RemoteActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT)).build());
        } });
    }
}
