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
    private String scope, socialTitle, pinned;
    private long choiceGeneration;
    private android.widget.CheckBox prefer;
    private LinearLayout passwordActions, biometricActions;
    private android.widget.TextView authHint;
    private String kid;
    private android.os.CancellationSignal pending;
    private Runnable afterFocus;
    private final boolean creating = this instanceof NostrCreateActivity;
    private static final Map<String,Long> seen = new LinkedHashMap<>();

    // Amethyst 1.22.2 requires two signatures before publishing metadata.
    // Only the next valid signing request may ask to clear the external identities.
    // This is eligibility for a separate prompt, never an approval.
    private static java.lang.ref.WeakReference<Session> previous = new java.lang.ref.WeakReference<>(null);
    private static String previousClient, previousKey;
    private static long previousEpoch, until;
    private boolean profile, clear, upload;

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
        try {
            if (android.os.Build.VERSION.SDK_INT >= 31) getWindow().setHideOverlayWindows(true);
            // Quartz dispatches rejections only when the id matches, even for a locked vault.
            if (!creating) {
                client = caller();
                id = getIntent().getStringExtra("id");
                if (id != null && !id.matches("[A-Za-z0-9._:-]{1,128}")) { id = null; throw new SecurityException(); }
            }
            if (state != null) throw new SecurityException();
            if (repo.vault() == null) {
                android.widget.Toast.makeText(this, "Unlock SolCrypt first, then retry in the requesting app.", android.widget.Toast.LENGTH_LONG).show();
                throw new SecurityException();
            }
            kid = session.keyring().id;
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
                    android.widget.Toast.makeText(this, "Unsupported signer operation. No permission granted.", android.widget.Toast.LENGTH_LONG).show();
                    throw new SecurityException();
                }
                String current = in.getStringExtra("current_user");
                Map<String,Object> event = null;
                if (sign) {
                    if (!repo.vault().nostrKeys().contains(current)) throw new SecurityException();
                    boolean followup = justApproved && client.equals(previousClient) && current.equals(previousKey);
                    try {
                        event = Nostr.parse(raw, current, System.currentTimeMillis()/1000, followup);
                        previous.clear();
                    } catch (RuntimeException rejected) {
                        android.widget.Toast.makeText(this, Nostr.failureReason(raw, current, System.currentTimeMillis()/1000), android.widget.Toast.LENGTH_LONG).show();
                        throw rejected;
                    }
                }
                scope = sign ? "sign_event kind " + event.get("kind") : method;
                choiceGeneration = session.choices.generation();
                app.solcrypt.core.SignerChoices.Choice rule = session.choices.lookup(client, scope, SystemClock.elapsedRealtime());
                if (rule != null && rule.denied()) {
                    android.widget.Toast.makeText(this, "Temporarily denied. Reset in SolCrypt → Settings → Nostr.", android.widget.Toast.LENGTH_LONG).show();
                    throw new SecurityException();
                }
                if (sign) {
                    long kind = (Long) event.get("kind");
                    socialTitle = kind == 3 ? "Replace your public follow list" : kind == 6 ? "Repost a signed public note"
                            : kind == 10002 ? "Replace your public relay list" : kind == 7 ? "Publish a reaction" : kind == 1111 ? "Publish a public comment"
                            : kind == 30023 ? "Publish or replace a public article" : null;
                }
                upload = sign && Long.valueOf(24242).equals(event.get("kind"));
                profile = sign && Long.valueOf(0).equals(event.get("kind"));
                clear = sign && Long.valueOf(10011).equals(event.get("kind"));
                col.addView(Ui.title(this, socialTitle != null ? socialTitle : upload ? "Authorize a Blossom upload" : clear ? "Publish an empty external identity list?" : profile ? "Replace your public profile" : sign ? "Sign one public text note" : "Share a public key"));
                line(col, client);
                line(col, scope + " · one request only");
                if (!sign && in.hasExtra("permissions")) {
                    String requested = in.getStringExtra("permissions");
                    if (requested == null || requested.length() > 4096) throw new SecurityException();
                    // Never import requested grants. Render only bounded method names and numeric kinds.
                    java.util.Set<String> extras = app.solcrypt.core.SignerChoices.requested(requested);
                    if (!extras.isEmpty()) line(col, "Requested separately, not granted by login:\n" + android.text.TextUtils.join("\n", extras));
                }
                if (sign) {
                    line(col, "Kind " + event.get("kind") + " · created_at " + event.get("created_at"));
                    long publicKind = (Long) event.get("kind");
                    if (publicKind == 3 || publicKind == 10002) {
                        boolean follows = publicKind == 3;
                        int count = 0;
                        for (Object t : Json.arr(event.get("tags"))) if (!"client".equals(Json.arr(t).get(0))) count++;
                        String list = follows ? "follows" : "relays";
                        line(col, count == 0 ? "Empty list. This removes all public " + list + "." :
                                count + " " + list + ". Omitted entries will be removed.");
                        line(col, follows ? "Names are unverified." : "Read and write describe usage. Unmarked relays mean both. No connection is made.");
                        for (Object t : Json.arr(event.get("tags"))) line(col, Json.write(t));
                        line(col, "Content " + Json.write(event.get("content")));
                    } else if (publicKind == 6) {
                        Map<String,Object> note = Json.obj(Json.parse((String)event.get("content")));
                        line(col, "Original author " + note.get("pubkey"));
                        line(col, Json.write(note.get("content")));
                        line(col, "Original signed event " + event.get("content"));
                    } else if (upload) {
                        Map<String,String> f = Nostr.uploadFields(Json.arr(event.get("tags")));
                        line(col, "media".equals(f.get("t")) ? "Media upload with server processing" : "Upload original file");
                        line(col, f.containsKey("server") ? "Server restriction: " + f.get("server") :
                                "Any Blossom server can accept this authorization. No server restriction.");
                        if (f.containsKey("client")) line(col, "Client tag: Amethyst");
                        line(col, "Original file: " + f.get("size") + " bytes");
                        line(col, "SHA-256: " + f.get("x"));
                        line(col, "Reusable until " + java.time.Instant.ofEpochSecond(Long.parseLong(f.get("expiration"))));
                        line(col, "The app supplies this description. SolCrypt cannot see the file.");
                        line(col, Json.write(event.get("content")));
                    } else if (clear) {
                        line(col, "Empty public list. This erases existing social account proofs. Cancel may stop Amethyst from saving your profile.");
                    } else if (profile) {
                        line(col, "Omitted fields may disappear. Links and NIP-05 are unverified.");
                        Map<String,Object> fields = Json.obj(Json.parse((String) event.get("content")));
                        if (fields.containsKey("lud16")) line(col, "Public Lightning address (lud16). Unverified. No payment is authorized.");
                        for (Map.Entry<String,Object> field : fields.entrySet())
                            line(col, field.getKey() + " = " + Json.write(field.getValue()));
                    } else {
                        line(col, Json.write(event.get("content")));
                    }
                    if (!upload && publicKind != 3 && publicKind != 10002) line(col, "Tags " + Json.write(event.get("tags")));
                    Button show = Ui.flat(this, "Show raw event");
                    android.widget.TextView details = Ui.text(this, raw, 16, R.color.text);
                    details.setVisibility(View.GONE);
                    show.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
                        boolean expand = details.getVisibility() == View.GONE;
                        details.setVisibility(expand ? View.VISIBLE : View.GONE);
                        show.setText(expand ? "Hide raw event" : "Show raw event");
                    }});
                    action(col, show);
                    col.addView(details, Ui.matchWrap(this, 8));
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
                boolean optedIn = NostrBio.enabled(this, kid);
                String unavailable = NostrBio.unavailable(this);
                boolean biometric = optedIn && unavailable == null;
                boolean oneTap = !clear && !optedIn && !NostrBio.passwordOnly(this,kid);
                final long ready = SystemClock.elapsedRealtime() + 700;
                authHint = Ui.text(this, oneTap ? "Vault unlocked. Check the requesting app, operation and identity. Each approval is for this request only." : biometric ? "Biometric approvals are on. Review this request before touching the button."
                        : clear ? "Clearing public identity proofs requires your vault password."
                        : unavailable != null ? unavailable + " Use your password for this request."
                        : "Password approval. To enable fingerprints, open SolCrypt → Identities → Nostr identity → Enable biometric approvals.", 16, R.color.text);
                col.addView(authHint, Ui.matchWrap(this, 14));
                prefer = new android.widget.CheckBox(this);
                prefer.setText("Use only the selected identity for this app and operation for 10 minutes or until lock. Always confirm.");
                prefer.setTextColor(getColor(R.color.text));
                prefer.setSaveEnabled(false);
                prefer.setFilterTouchesWhenObscured(true);
                col.addView(prefer, Ui.matchWrap(this, 12));
                biometricActions = Ui.column(this);
                passwordActions = Ui.column(this);
                passwordActions.addView(password, Ui.matchWrap(this, 10));
                java.util.List<String> ordered = repo.vault().nostrKeys();
                if (rule != null) {
                    pinned = rule.preferred;
                    if (!ordered.contains(pinned) || sign && !pinned.equals(current)) {
                        android.widget.Toast.makeText(this, "Identity mismatch. Reset the pin in Settings → Nostr.", android.widget.Toast.LENGTH_LONG).show();
                        throw new SecurityException();
                    }
                    ordered = Collections.singletonList(pinned);
                    line(col, "Pinned identity. Review and confirm again.");
                }
                for (String hex : ordered) {
                    if (sign && !hex.equals(current)) continue;
                    if (oneTap) {
                        identity(biometricActions,hex);
                        Button approve = Ui.button(this,"Approve once",true);
                        approve.setOnClickListener(new View.OnClickListener() {
                            public void onClick(View v) {
                                if (busy || !hasWindowFocus() || !isResumedNow() || SystemClock.elapsedRealtime() < ready) return;
                                busy = true;
                                if (NostrBio.enabled(NostrActivity.this,kid) || NostrBio.passwordOnly(NostrActivity.this,kid)) { reject(); return; }
                                complete(hex,false);
                            }
                        });
                        action(biometricActions,approve);
                    } else if (biometric) {
                        identity(biometricActions, hex);
                        Button auth = Ui.button(this, "Approve once with biometrics", true);
                        auth.setOnClickListener(new View.OnClickListener() {
                            public void onClick(View v) { authenticate(hex); }
                        });
                        action(biometricActions, auth);
                    }
                    identity(passwordActions, hex);
                    button(passwordActions, "Approve once with password", hex, false);
                }
                if (biometric || oneTap) {
                    Button fallback = Ui.flat(this, "Use password or block app");
                    fallback.setOnClickListener(new View.OnClickListener() {
                        public void onClick(View v) { if (!busy) showPassword("Use your vault password for this request."); }
                    });
                    action(biometricActions, fallback);
                    passwordActions.setVisibility(View.GONE);
                    col.addView(biometricActions, Ui.matchWrap(this, 8));
                }
                col.addView(passwordActions, Ui.matchWrap(this, 8));
            }
            Button deny = Ui.flat(this, "Cancel");
            deny.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { decline(); } });
            action(col, deny);
            if (!creating) {
                button(passwordActions, "Block this app with password", null, true);
                Button mute = Ui.flat(this, "Deny this operation for all identities in this app for 10 minutes or until lock");
                mute.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
                    if (busy || !isResumedNow() || !hasWindowFocus() || isFinishing()) return;
                    synchronized (session) {
                        if (session == repo.session() && epoch == session.epoch() && choiceGeneration == session.choices.generation()
                                && SystemClock.elapsedRealtime() < deadline && repo.vault() != null)
                            session.choices.remember(client, scope, null, SystemClock.elapsedRealtime());
                    }
                    decline();
                }});
                action(col, mute);
            }
            timer.postDelayed(new Runnable() { public void run() {
                if (!isFinishing() && !isDestroyed()) {
                    android.widget.Toast.makeText(NostrActivity.this, "Approval expired. Request again in the app.", android.widget.Toast.LENGTH_LONG).show();
                    reject();
                }
            } }, 60000);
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
        action(col, b);
    }

    private void line(LinearLayout col, String text) {
        col.addView(Ui.text(this, text, 17, R.color.text), Ui.matchWrap(this, 14));
    }

    private void action(LinearLayout col, Button b) {
        b.setFilterTouchesWhenObscured(true);
        b.setSingleLine(false);
        b.setMinHeight(Ui.dp(this, 52));
        col.addView(b, Ui.matchWrap(this, 14));
    }

    private void identity(LinearLayout col, String hex) {
        col.addView(Ui.label(this, "Public identity"), Ui.matchWrap(this, 16));
        line(col, Nostr.npub(hex));
        line(col, hex);
    }

    private void showPassword(String reason) {
        biometricActions.setVisibility(View.GONE);
        authHint.setText(reason);
        passwordActions.setVisibility(View.VISIBLE);
    }

    private void authenticate(String key) {
        if (busy || !isResumedNow() || !hasWindowFocus() || isFinishing()) return;
        busy = true;
        password.setText("");
        android.os.CancellationSignal signal = new android.os.CancellationSignal();
        pending = signal;
        try {
            byte[] binding = Json.write(java.util.Arrays.asList(kid, epoch, deadline, client, id, method, key, raw))
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            String operation = socialTitle != null ? socialTitle : upload ? "Authorize file upload" : profile ? "Replace profile" : clear ? "Clear social proofs" :
                    "sign_event".equals(method) ? "Sign public note" : "Share public key";
            NostrBio.ask(this, kid, operation, binding, signal, new NostrBio.Result() {
                public void success(Runnable proof) {
                    if (pending != signal || afterFocus != null) return;
                    // The system prompt can deliver success before it returns window focus.
                    afterFocus = new Runnable() { public void run() {
                        if (pending != signal) return;
                        pending = null;
                        try {
                            proof.run();
                            complete(key, false);
                        } catch (RuntimeException e) { reject(); }
                    }};
                    timer.postDelayed(new Runnable() {
                        public void run() { if (pending == signal) reject(); }
                    }, 2000);
                    finishPrompt();
                }
                public void failed() { if (pending == signal) reject(); }
                public void cancel() { if (pending == signal) decline(); }
                public void password() {
                    if (pending != signal) return;
                    cancelPrompt();
                    busy = false;
                    showPassword(NostrBio.enabled(NostrActivity.this, kid)
                            ? "Biometrics locked or unavailable. Use your vault password."
                            : "Biometric key invalid. Use your password and re-enable approvals in Identities.");
                }
            });
        } catch (RuntimeException e) { reject(); }
    }

    private void finishPrompt() {
        if (afterFocus == null || !isResumedNow() || !hasWindowFocus()) return;
        Runnable once = afterFocus;
        afterFocus = null;
        once.run();
    }

    private void cancelPrompt() {
        android.os.CancellationSignal signal = pending;
        afterFocus = null;
        pending = null;
        if (signal != null) signal.cancel();
    }

    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (focus) finishPrompt();
    }

    @Override protected void onPause() {
        super.onPause();
        if (!creating && busy) reject();
    }

    @Override public boolean dispatchTouchEvent(android.view.MotionEvent event) {
        if ((event.getFlags() & (android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED |
                android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) != 0) {
            reject();
            return true;
        }
        return super.dispatchTouchEvent(event);
    }

    private void complete(String key, boolean block) {
        try {
            synchronized (session) {
                if (isFinishing() || isDestroyed() || !isResumedNow() || !hasWindowFocus()
                        || session != repo.session() || epoch != session.epoch() || repo.vault() == null
                        || !kid.equals(session.keyring().id) || SystemClock.elapsedRealtime() >= deadline) throw new SecurityException();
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
                if (choiceGeneration != session.choices.generation() || !client.equals(caller()) || Nostr.blocked(repo.vault(), client)) throw new SecurityException();
                if (block) {
                    repo.commit(Collections.singletonList(Nostr.block(repo.vault(), client)));
                    decline();
                    return;
                }
                if (pinned != null && !pinned.equals(key) || !repo.vault().nostrKeys().contains(key)) throw new SecurityException();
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
                if (prefer.isChecked()) session.choices.remember(client, scope, key, SystemClock.elapsedRealtime());
                setResult(RESULT_OK, out);
                finish();
            }
        } catch (Exception | LinkageError e) { reject(); }
    }

    private void decline() { finishRequest(true); }
    private void reject() { finishRequest(false); }

    private void finishRequest(boolean userDenied) {
        cancelPrompt();
        if (!isFinishing() && !isDestroyed()) {
            Intent response = new Intent().putExtra("id", id);
            // Amethyst 1.22.2 ignores non-OK activity results. Quartz dispatches
            // an ID without a signature as ReceivedButCouldNotPerform.
            boolean quartz = client != null && client.startsWith("android:com.vitorpamplona.amethyst:");
            if (userDenied) response.putExtra("rejected", true);
            setResult(userDenied || quartz ? RESULT_OK : RESULT_CANCELED, response);
            finish();
        }
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        reject(); // Never reuse approval UI across SINGLE_TOP requests.
    }

    @Override boolean touchOnResume() { return creating; }
    @Override void backToMain() { reject(); }
    @Override public void onBackPressed() { decline(); }
    @Override protected void onDestroy() { cancelPrompt(); timer.removeCallbacksAndMessages(null); super.onDestroy(); }
}
