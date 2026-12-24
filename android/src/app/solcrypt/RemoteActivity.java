package app.solcrypt;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.MotionEvent;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import app.solcrypt.core.Json;
import app.solcrypt.core.Nostr;
import app.solcrypt.core.RemoteLink;
import app.solcrypt.core.RemoteSession;
import app.solcrypt.core.Session;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Where a person answers a website: first whether to sign in at all (a {@code nostrconnect://}
 * link, which any page or app can open), then each request, one at a time. Only requests to read
 * order messages are answered together, with every message on the screen. An answer covers what
 * was on the screen when it was drawn, under the unlock it was drawn under, and nothing after.
 *
 * NIP-55 requests from apps have their own screen, {@link NostrActivity}, which still refuses
 * anything a browser sends.
 */
public final class RemoteActivity extends BaseActivity implements Remote.Watcher {
    private static final long LOOK = 700; // a tap meant for whatever was here before doesn't count
    private final Handler timer = new Handler(Looper.getMainLooper());
    private Remote remote;
    private RemoteLink link;
    private String shown = "";
    private long ready, epoch;
    private boolean busy, paired, answered, byPassword;
    private EditText password;
    private CancellationSignal prompt;
    private Runnable afterFocus;

    @Override boolean needsVault() { return false; }
    @Override boolean touchOnResume() { return false; } // a page can open this: no sign of the owner

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (Build.VERSION.SDK_INT >= 31) getWindow().setHideOverlayWindows(true);
        remote = Remote.get(this);
        if (state == null) take(getIntent());
    }

    @Override protected void onNewIntent(Intent in) {
        super.onNewIntent(in);
        cancelPrompt();
        busy = false;
        setIntent(in);
        take(in);
        shown = "";
    }

    private void take(Intent in) {
        link = null;
        if (!Intent.ACTION_VIEW.equals(in.getAction()) || in.getData() == null) return;
        try {
            link = RemoteLink.parse(in.getData().toString());
        } catch (IllegalArgumentException e) {
            say("That sign-in link isn't one SolCrypt can use.");
            finish();
        }
    }

    @Override protected void onResume() {
        super.onResume();
        if (isFinishing()) return;
        remote.watch(this);
        if (repo.vault() != null) remote.resume();
        draw();
    }

    @Override protected void onPause() {
        super.onPause();
        remote.unwatch(this);
        if (busy) { cancelPrompt(); busy = false; shown = ""; } // half an approval is none
    }

    @Override protected void onDestroy() {
        cancelPrompt();
        timer.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    @Override public void changed() { if (!isFinishing() && isResumedNow()) draw(); }
    @Override public void remoteChanged() { if (!isFinishing() && isResumedNow()) draw(); }

    // ---- which screen ----

    /** Draws only when what there is to answer has changed, so nothing moves under a finger. */
    private void draw() {
        if (busy) return;
        Repo.State state = repo.state();
        if (state != Repo.State.UNLOCKED) {
            if (!is("locked " + state)) return;
            if (state != Repo.State.LOCKED) { missing("Set up SolCrypt first, then sign in again.", MainActivity.class, "Open SolCrypt"); return; }
            ScrollView sv = new ScrollView(this);
            LinearLayout col = Ui.column(this);
            col.addView(UnlockView.build(this, false, new UnlockView.Done() { public void unlocked() {
                remote.resume();
                shown = "";
                draw();
            } }));
            sv.addView(col);
            setContentView(sv);
            return;
        }
        epoch = repo.session().epoch();
        if (link != null) { if (is("link " + link.client + epoch)) pair(); return; }
        List<RemoteSession.Ask> asks = remote.asks();
        if (!asks.isEmpty()) {
            List<RemoteSession.Ask> now = new ArrayList<>();
            now.add(asks.get(0));
            if (asks.get(0).read) for (RemoteSession.Ask a : asks.subList(1, asks.size()))
                if (a.read && a.session() == asks.get(0).session()) now.add(a);
            StringBuilder key = new StringBuilder("ask ");
            for (RemoteSession.Ask a : now) key.append(System.identityHashCode(a)).append(' ');
            if (is(key.toString())) ask(now, asks.size() - now.size());
            return;
        }
        if (is(answered || paired ? "done" : "idle")) rest();
    }

    private boolean is(String next) {
        if (next.equals(shown)) return false;
        shown = next;
        ready = SystemClock.elapsedRealtime() + LOOK;
        password = null;
        timer.removeCallbacksAndMessages(null);
        return true;
    }

    private LinearLayout page(String title) {
        LinearLayout col = Ui.column(this);
        int pad = Ui.dp(this, 20);
        col.setPadding(pad, pad, pad, pad);
        col.addView(Ui.title(this, title));
        ScrollView sv = new ScrollView(this);
        sv.addView(col);
        setContentView(sv);
        return col;
    }

    private void line(LinearLayout col, String text) { col.addView(Ui.text(this, text, 16, R.color.text), Ui.matchWrap(this, 10)); }

    private void small(LinearLayout col, String text) { col.addView(Ui.text(this, text, 14, R.color.text2), Ui.matchWrap(this, 10)); }

    private Button button(LinearLayout col, String text, boolean primary, View.OnClickListener go) {
        Button b = primary ? Ui.button(this, text, true) : Ui.flat(this, text);
        b.setFilterTouchesWhenObscured(true);
        b.setSingleLine(false);
        b.setMinHeight(Ui.dp(this, 52));
        b.setOnClickListener(go);
        col.addView(b, Ui.matchWrap(this, 12));
        return b;
    }

    // ---- sign in ----

    private void pair() {
        LinearLayout col = page("Sign in to a website?");
        line(col, "The link says it's from " + link.name + (link.site.isEmpty() ? "" : " at " + link.site) + ".");
        line(col, "SolCrypt can't check that. Go on only if you just tapped sign in there.");
        line(col, "It gets your public key and can ask you to approve things. It can't sign anything or read a message unless you say yes here, each time.");
        List<String> keys = repo.vault().nostrKeys();
        if (keys.isEmpty()) {
            line(col, "You have no Nostr identity in SolCrypt yet.");
            button(col, "Create one", true, new View.OnClickListener() { public void onClick(View v) {
                shown = "";
                startActivity(new Intent(RemoteActivity.this, NostrCreateActivity.class));
            } });
        }
        fields(col);
        for (final String hex : keys) {
            col.addView(Ui.label(this, "Nostr identity"), Ui.matchWrap(this, 18));
            line(col, Nostr.npub(hex));
            button(col, keys.size() == 1 ? "Sign in" : "Sign in with this one", true, new View.OnClickListener() { public void onClick(View v) {
                final RemoteLink l = link;
                confirm("Sign in to a website", Arrays.<Object>asList("pair", l.client, l.relays, hex), new Runnable() { public void run() {
                    if (link != l || !repo.vault().nostrKeys().contains(hex)) return;
                    remote.add(RemoteSession.pair(l, hex, Remote.now()));
                    link = null;
                    paired = true;
                    shown = "";
                    if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED)
                        requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
                    draw();
                } });
            } });
        }
        button(col, "Cancel", false, new View.OnClickListener() { public void onClick(View v) { finish(); } });
        small(col, "They talk through " + String.join(", ", link.relays).replace("wss://", "") + ". Those servers see that you're connected, not what is said.");
    }

    // ---- one request ----

    private void ask(final List<RemoteSession.Ask> asks, int more) {
        final RemoteSession.Ask first = asks.get(0);
        final RemoteSession s = first.session();
        LinearLayout col = page(asks.size() > 1 ? "Let it read " + asks.size() + " order messages" : first.review.title);
        small(col, s.title() + " asks. The name is what it calls itself." + (more > 0 ? " " + more + " more after this." : ""));
        for (final RemoteSession.Ask a : asks) {
            LinearLayout card = Ui.card(this);
            for (String l : a.review.lines) line(card, l);
            final TextView raw = Ui.text(this, a.raw.length() > 20000 ? a.raw.substring(0, 20000) + "…" : a.raw, 13, R.color.text2);
            raw.setVisibility(View.GONE);
            final Button show = button(card, a.read ? "Show the whole message" : "Show exactly what is signed", false, null);
            show.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
                raw.setVisibility(raw.getVisibility() == View.GONE ? View.VISIBLE : View.GONE);
            } });
            card.addView(raw);
            col.addView(card, Ui.matchWrap(this, 14));
        }
        small(col, "As " + Nostr.npub(s.identity));
        fields(col);
        button(col, first.read ? (asks.size() > 1 ? "Let it read these " + asks.size() : "Let it read this") : "Approve", true, new View.OnClickListener() { public void onClick(View v) {
            List<Object> what = new ArrayList<>();
            what.add("answer");
            what.add(s.client);
            what.add(s.identity);
            for (RemoteSession.Ask a : asks) what.add(a.raw);
            confirm(first.review.title, what, new Runnable() { public void run() {
                int late = 0;
                for (RemoteSession.Ask a : asks) try {
                    remote.answer(s, s.approve(a, repo.session(), Remote.now()));
                } catch (Exception e) { late++; }
                if (late > 0) say("Too late for " + (late == 1 ? "that one" : late + " of them") + ". Try again on the website.");
                next();
            } });
        } });
        button(col, "No", false, new View.OnClickListener() { public void onClick(View v) { no(asks); } });
        button(col, "Disconnect this website", false, new View.OnClickListener() { public void onClick(View v) {
            if (!steady()) return;
            remote.end(s);
            say("Disconnected.");
            next();
        } });
        long left = first.until();
        for (RemoteSession.Ask a : asks) left = Math.min(left, a.until());
        timer.postDelayed(new Runnable() { public void run() {
            say("That request ran out. Try again on the website.");
            cancelPrompt();
            busy = false;
            shown = "";
            draw();
        } }, Math.max(1, left - Remote.now()) * 1000);
    }

    private void no(List<RemoteSession.Ask> asks) {
        if (busy || !isResumedNow()) return;
        for (RemoteSession.Ask a : asks) try { remote.answer(a.session(), a.session().deny(a, Remote.now())); } catch (Exception e) { /* it finds out by waiting */ }
        next();
    }

    private void next() {
        cancelPrompt();
        busy = false;
        answered = true;
        shown = "";
        draw();
    }

    // ---- nothing to answer ----

    private void rest() {
        List<RemoteSession> all = remote.sessions();
        if (all.isEmpty()) {
            if (answered) { finish(); return; }
            missing("No website is connected. Choose SolCrypt when a website offers to sign you in with Nostr.", MainActivity.class, "Open SolCrypt");
            return;
        }
        LinearLayout col = page(paired && !answered ? "Signed in" : answered ? "Done" : "Connected websites");
        line(col, paired && !answered ? "Go back to " + all.get(all.size() - 1).name + ". When it needs you, SolCrypt shows a notification." : "Nothing is waiting for you.");
        if (paired && Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED)
            line(col, "Notifications are off for SolCrypt, so open it yourself when the website is waiting.");
        if (paired || answered) {
            button(col, "Go back", true, new View.OnClickListener() { public void onClick(View v) { finish(); } });
            // The website often has a follow-up within a second. Then this screen shows that instead.
            timer.postDelayed(new Runnable() { public void run() { if (isResumedNow() && hasWindowFocus()) finish(); } }, paired && !answered ? 4000 : 1800);
        }
        for (final RemoteSession s : all) {
            LinearLayout card = Ui.card(this);
            line(card, s.title());
            small(card, "As " + Nostr.npub(s.identity));
            button(card, "Disconnect", false, new View.OnClickListener() { public void onClick(View v) {
                if (!steady()) return;
                remote.end(s);
                shown = "";
                draw();
            } });
            col.addView(card, Ui.matchWrap(this, 14));
        }
    }

    private void missing(String why, final Class<?> to, String label) {
        LinearLayout col = page("SolCrypt");
        line(col, why);
        button(col, label, true, new View.OnClickListener() { public void onClick(View v) {
            startActivity(new Intent(RemoteActivity.this, to));
            finish();
        } });
    }

    // ---- making sure it's them ----

    private boolean steady() { return !busy && isResumedNow() && hasWindowFocus() && !isFinishing() && SystemClock.elapsedRealtime() >= ready; }

    /** The same choice as for apps, in Nostr identity: one tap while unlocked, biometrics each time, or the password each time. */
    private void fields(LinearLayout col) {
        String kid = repo.session().keyring().id;
        boolean bio = NostrBio.enabled(this, kid);
        if (!byPassword && !NostrBio.passwordOnly(this, kid) && !(bio && !NostrBio.supported(this))) return;
        password = Ui.input(this, "Vault master password", true);
        password.setSaveEnabled(false);
        password.setFilterTouchesWhenObscured(true);
        col.addView(password, Ui.matchWrap(this, 16));
    }

    /** Runs yes on this screen, under this unlock, once the person has shown it's them the way they chose. */
    private void confirm(String operation, List<Object> what, final Runnable yes) {
        if (!steady()) return;
        final Session session = repo.session();
        final long mine = epoch;
        final String kid = session.keyring().id, screen = shown;
        final Runnable go = new Runnable() { public void run() {
            if (isFinishing() || !isResumedNow() || !hasWindowFocus() || !screen.equals(shown) || session != repo.session()
                    || repo.vault() == null || session.epoch() != mine || !kid.equals(session.keyring().id)) { fail(null); return; }
            busy = false;
            repo.touch();
            yes.run();
        } };
        busy = true;
        if (password != null) {
            final String pw = password.getText().toString();
            password.setText("");
            repo.bg.execute(new Runnable() { public void run() {
                boolean ok = false;
                try { repo.checkPassword(pw, false); ok = true; } catch (Exception e) { /* said below */ }
                final boolean right = ok;
                runOnUiThread(new Runnable() { public void run() { if (right) go.run(); else fail("That isn't the master password."); } });
            } });
            return;
        }
        if (!NostrBio.enabled(this, kid)) { go.run(); return; }
        List<Object> bound = new ArrayList<Object>(Arrays.<Object>asList(kid, mine, screen));
        bound.addAll(what);
        final CancellationSignal signal = new CancellationSignal();
        prompt = signal;
        NostrBio.ask(this, kid, operation, Json.write(bound).getBytes(StandardCharsets.UTF_8), signal, new NostrBio.Result() {
            public void success(final Runnable proof) {
                if (prompt != signal || afterFocus != null) return;
                afterFocus = new Runnable() { public void run() { // the system's sheet hands focus back a moment later
                    prompt = null;
                    try { proof.run(); } catch (RuntimeException e) { fail("That didn't work. Try again."); return; }
                    go.run();
                } };
                timer.postDelayed(new Runnable() { public void run() { if (prompt == signal) fail(null); } }, 2000);
                focused();
            }
            public void failed() { if (prompt == signal) fail(null); }
            public void cancel() { if (prompt == signal) fail(null); }
            public void password() { if (prompt == signal) { byPassword = true; fail("Use your master password for this one."); } }
        });
    }

    private void focused() {
        if (afterFocus == null || !isResumedNow() || !hasWindowFocus()) return;
        Runnable once = afterFocus;
        afterFocus = null;
        once.run();
    }

    private void cancelPrompt() {
        CancellationSignal s = prompt;
        prompt = null;
        afterFocus = null;
        if (s != null) s.cancel();
    }

    private void fail(String why) {
        cancelPrompt();
        busy = false;
        if (why != null) say(why);
        shown = "";
        if (!isFinishing() && isResumedNow()) draw();
    }

    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (focus) focused();
    }

    @Override public boolean dispatchTouchEvent(MotionEvent e) {
        if ((e.getFlags() & (MotionEvent.FLAG_WINDOW_IS_OBSCURED | MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) != 0) {
            say("Something is drawn over SolCrypt. Close it and try again.");
            return true;
        }
        return super.dispatchTouchEvent(e);
    }

    private void say(String text) { Toast.makeText(this, text, Toast.LENGTH_LONG).show(); }
}
