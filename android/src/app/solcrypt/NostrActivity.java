package app.solcrypt;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Bundle;
import android.os.Handler;
import android.os.SystemClock;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;

import java.security.MessageDigest;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import app.solcrypt.core.Crypto;
import app.solcrypt.core.Json;
import app.solcrypt.core.Nostr;
import app.solcrypt.core.Session;

/** NIP-55. No callback URLs, clipboard responses, background grants or caller-supplied package. */
public class NostrActivity extends BaseActivity {
    private final Handler timer = new Handler(android.os.Looper.getMainLooper());
    private String client, id, method, raw;
    private Session session;
    private long epoch, deadline;
    private EditText password;
    private boolean busy;
    private final boolean creating = this instanceof NostrCreateActivity;
    private static final Map<String,Long> seen = new LinkedHashMap<>();

    // Amethyst 1.22.2 requires two signatures before publishing metadata.
    // Only the very next request may ask to clear the external identities.
    // This is eligibility for a separate prompt, never an approval.
    private static java.lang.ref.WeakReference<Session> previous = new java.lang.ref.WeakReference<>(null);
    private static String previousClient, previousKey;
    private static long previousEpoch, until;
    private boolean profile, clear;

    private String caller() throws Exception {
        String name = getCallingPackage();
        if (name == null || getCallingActivity() == null || !name.equals(getCallingActivity().getPackageName()))
            throw new SecurityException();
        Signature[] certs = getPackageManager().getPackageInfo(name, PackageManager.GET_SIGNATURES).signatures;
        if (certs == null || certs.length != 1) throw new SecurityException();
        return "android:" + name + ":" + Crypto.hex(MessageDigest.getInstance("SHA-256").digest(certs[0].toByteArray()));
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        session = repo.session();
        epoch = session.epoch();
        deadline = SystemClock.elapsedRealtime() + 60000;
        boolean justApproved = session == previous.get() && epoch == previousEpoch && SystemClock.elapsedRealtime() < until;
        previous.clear();
        try {
            if (state != null) throw new SecurityException();
            if (repo.vault() == null) {
                android.widget.Toast.makeText(this, "Unlock SolCrypt first, then retry in the requesting app.", android.widget.Toast.LENGTH_LONG).show();
                throw new SecurityException();
            }
            LinearLayout col = Ui.column(this);
            int pad = Ui.dp(this, 20);
            col.setPadding(pad, pad, pad, pad);
            ScrollView scroll = new ScrollView(this);
            scroll.addView(col);
            setContentView(scroll);
            password = Ui.input(this, "Vault master password", true);
            password.setSaveEnabled(false);
            password.setFilterTouchesWhenObscured(true);
            if (creating) {
                col.addView(Ui.title(this, "Create a new Nostr identity"));
                col.addView(password);
                button(col, "Create identity", null, false);
            } else {
                Intent in = getIntent();
                client = caller();
                id = in.getStringExtra("id");
                if (id != null && !id.matches("[A-Za-z0-9._:-]{1,128}")) { id = null; throw new SecurityException(); }
                if (!Intent.ACTION_VIEW.equals(in.getAction()) || !"nostrsigner".equals(in.getScheme())
                        || in.hasCategory(Intent.CATEGORY_BROWSABLE) || in.hasExtra("callback")
                        || in.hasExtra("callbackUrl") || in.getClipData() != null || Nostr.blocked(repo.vault(), client))
                    throw new SecurityException();
                // Quartz passes raw JSON. Decoding % escapes or dropping a # fragment would change the note.
                String uri = in.getData().toString();
                if (!uri.startsWith("nostrsigner:") || uri.length() > 16400) throw new SecurityException();
                raw = uri.substring("nostrsigner:".length());
                method = in.getStringExtra("type");
                boolean sign = "sign_event".equals(method);
                if (!sign && !("get_public_key".equals(method) && raw.isEmpty())) {
                    android.widget.Toast.makeText(this, "SolCrypt supports public keys, public profiles and text notes only.", android.widget.Toast.LENGTH_LONG).show();
                    throw new SecurityException();
                }
                String current = in.getStringExtra("current_user");
                Map<String,Object> event = null;
                if (sign) {
                    if (!repo.vault().nostrKeys().contains(current)) throw new SecurityException();
                    boolean followup = justApproved && client.equals(previousClient) && current.equals(previousKey);
                    try {
                        event = Nostr.parse(raw, current, System.currentTimeMillis()/1000, followup);
                        android.util.Log.d("FixtureCheck", "review");

                    } catch (IllegalArgumentException rejected) {
                        android.widget.Toast.makeText(this, "Unsupported or invalid event. Only public profiles and text notes are supported.", android.widget.Toast.LENGTH_LONG).show();
                        Map<String,Object> rejectedFields = Json.obj(Json.parse(raw));
                        if (rejectedFields != null && rejectedFields.get("kind") instanceof Long)
                            android.util.Log.d("FixtureCheck", "kind " + rejectedFields.get("kind") + " timestamp " + (rejectedFields.get("created_at") instanceof Long));
                        for (StackTraceElement f : rejected.getStackTrace()) if (f.getClassName().startsWith("app.solcrypt"))
                            android.util.Log.d("FixtureCheck", f.getClassName() + " " + f.getLineNumber());
                        throw rejected;
                    }
                }
                profile = sign && Long.valueOf(0).equals(event.get("kind"));
                clear = sign && Long.valueOf(10011).equals(event.get("kind"));
                col.addView(Ui.title(this, clear ? "Publish an empty external identity list?" : profile ? "Replace your public profile" : sign ? "Sign one public text note" : "Share a public key"));
                col.addView(Ui.text(this, client, 15, R.color.text));
                if (sign) {
                    if (clear) {
                        col.addView(Ui.text(this, "Separate public event (10011). This can erase existing social account proofs. Only approve for a new profile or to clear all proofs. Cancel may stop Amethyst from saving your profile.", 16, R.color.text));
                    }
                    if (profile) {
                        col.addView(Ui.text(this, "Public profile replacement. Omitted fields may disappear. Links and NIP-05 are unverified.", 16, R.color.text));
                        for (Map.Entry<String,Object> field : Json.obj(Json.parse((String) event.get("content"))).entrySet()) {
                            col.addView(Ui.text(this, field.getKey() + " = " + Json.write(field.getValue()), 16, R.color.text));
                        }
                    }
                    String preview = Json.write(event);
                    col.addView(Ui.text(this, preview, 16, R.color.text));
                }
                if (!sign) {
                    col.addView(Ui.text(this, "Share only this public key. No background signing or decryption permissions will be granted.", 15, R.color.text));
                    if (repo.vault().nostrKeys().isEmpty()) {
                        col.addView(Ui.text(this, "Choose New Nostr identity in SolCrypt first, then retry.", 15, R.color.text));
                    }
                }
                if (id != null || sign) {
                    java.util.Iterator<Long> times = seen.values().iterator();
                    while (times.hasNext()) if (times.next() <= SystemClock.elapsedRealtime()) times.remove();
                    String replay = client + ":" + (id != null ? id :
                            Crypto.hex(MessageDigest.getInstance("SHA-256").digest(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
                    if (seen.containsKey(replay) || seen.size() >= 1024) throw new SecurityException();
                    seen.put(replay, deadline + 300000);
                }
                col.addView(password);
                for (String hex : repo.vault().nostrKeys()) {
                    if (!sign || hex.equals(current)) {
                        col.addView(Ui.text(this, hex, 14, R.color.text));
                        button(col, "Approve once with this key", hex, false);
                    }
                }
                button(col, "Block this app", null, true);
            }
            Button deny = Ui.flat(this, "Cancel");
            deny.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { reject(); } });
            col.addView(deny);
            timer.postDelayed(new Runnable() { public void run() { reject(); } }, 60000);
        } catch (Exception | LinkageError e) { reject(); }
    }

    private void button(LinearLayout col, String label, final String key, final boolean block) {
        Button b = Ui.button(this, label, !block);
        b.setFilterTouchesWhenObscured(true);
        b.setOnClickListener(new View.OnClickListener() {
            public void onClick(View view) {
                if (busy || !isResumedNow() || !hasWindowFocus()) return;
                busy = true;
                final String pw = password.getText().toString();
                password.setText("");
                repo.bg.execute(new Runnable() {
                    public void run() {
                        try {
                            repo.checkPassword(pw, false);
                            runOnUiThread(new Runnable() { public void run() { complete(key, block); } });
                        } catch (Exception e) {
                            runOnUiThread(new Runnable() { public void run() { reject(); } });
                        }
                    }
                });
            }
        });
        col.addView(b);
    }

    private void complete(String key, boolean block) {
        try {
            synchronized (session) {
                if (isFinishing() || isDestroyed() || !isResumedNow() || !hasWindowFocus()
                        || session != repo.session() || epoch != session.epoch() || repo.vault() == null
                        || SystemClock.elapsedRealtime() >= deadline) throw new SecurityException();
                if (creating) {
                    app.solcrypt.core.MapOp op = Nostr.create(session);
                    repo.commit(Collections.singletonList(op));
                    String pub = Crypto.hex(java.util.Base64.getUrlDecoder().decode(op.key.substring("s.nk.".length())));
                    timer.removeCallbacksAndMessages(null);
                    LinearLayout done = Ui.column(this);
                    int pad = Ui.dp(this, 20);
                    done.setPadding(pad, pad, pad, pad);
                    done.addView(Ui.title(this, "Nostr identity created"));
                    done.addView(Ui.text(this, Nostr.npub(pub), 15, R.color.text));
                    done.addView(Ui.text(this, "Already encrypted in your vault. Keep SolCrypt unlocked and choose SolCrypt as the local signer in Amethyst. A separate passphrase-encrypted backup is a portable recovery copy. Ordinary vault exports exclude this identity.", 16, R.color.text));
                    Button backup = Ui.flat(this, "Save encrypted backup");
                    backup.setOnClickListener(new View.OnClickListener() {
                        public void onClick(View v) {
                            startActivity(new Intent(NostrActivity.this, NostrBackupActivity.class).putExtra("key", pub));
                            finish();
                        }
                    });
                    done.addView(backup);
                    Button close = Ui.button(this, "Done", true);
                    close.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { finish(); } });
                    done.addView(close);
                    ScrollView success = new ScrollView(this);
                    success.addView(done);
                    setContentView(success);
                    return;
                }
                if (!client.equals(caller()) || Nostr.blocked(repo.vault(), client)) throw new SecurityException();
                if (block) {
                    repo.commit(Collections.singletonList(Nostr.block(repo.vault(), client)));
                    reject();
                    return;
                }
                Intent out = new Intent().putExtra("id", id);
                if ("sign_event".equals(method)) {
                    String signed = Nostr.sign(session, key, raw, System.currentTimeMillis()/1000, clear);
                    if (profile && client.startsWith("android:com.vitorpamplona.amethyst:")) {
                        previous = new java.lang.ref.WeakReference<>(session);
                        previousEpoch = epoch;
                        previousClient = client;
                        previousKey = key;
                        until = SystemClock.elapsedRealtime() + 15000;
                    }
                    out.putExtra("event", signed);
                    out.putExtra("result", Json.str(Json.obj(Json.parse(signed)), "sig", ""));
                } else {
                    out.putExtra("result", key).putExtra("package", getPackageName());
                }
                setResult(RESULT_OK, out);
                finish();
            }
        } catch (Exception | LinkageError e) { reject(); }
    }

    private void reject() {
        if (!isFinishing() && !isDestroyed()) {
            setResult(RESULT_OK, new Intent().putExtra("rejected", true).putExtra("id", id));
            finish();
        }
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        reject(); // Never reuse approval UI across SINGLE_TOP requests.
    }

    @Override boolean touchOnResume() { return creating; }
    @Override void backToMain() { reject(); }
    @Override public void onBackPressed() { reject(); }
    @Override protected void onDestroy() { timer.removeCallbacksAndMessages(null); super.onDestroy(); }
}
